//! Permutation tests of policies (roadmap item 21). Each test builds a
//! model tenant (`crate::sim`) that holds many variants of one kind of
//! rule or object, and runs `export`, `diff`, and `import --apply` against
//! it as a user would. The variants change one factor of a base value at a
//! time, plus a fixed number of combinations drawn from a seeded
//! generator, because the full product of all factors is far too large.
//! "Item 21 findings" in CLAUDE.md lists the factors and what was found.

use crate::client::{self, Collection, FolderIn, ScmClient};
use crate::diff::{self, Snapshot};
use crate::error::Result;
use crate::export::{self, Pulled, Purpose, Wanted};
use crate::http::Method;
use crate::import::{self, Consent, Limits, Mode, Op};
use crate::json::{json, Map, Value};
use crate::scratch::Scratch;
use crate::sim::{Home, Obj, Sim};
use crate::snapshot;
use std::collections::BTreeMap;
use std::path::Path;

const TSG: &str = "1234567890";
const SNIPPET: &str = "snip";
/// How many leaves of one object the change check goes through.
const ROUNDS: usize = 12;

/// xorshift64*, seeded with a constant, so every run draws the same
/// values.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

fn connect_to(sim: &Sim) -> impl FnMut(&str) -> Result<(ScmClient, String)> + '_ {
    |_| Ok((sim.client(), TSG.to_string()))
}

fn export_to(sim: &Sim, out: &Path) {
    let mut client = sim.client();
    export::export_of(&mut client, TSG, out, &[], &[]).expect("the export works");
}

/// The output of `diff <dir> tenant:x`, where the tenant is `sim`.
fn diff_of(dir: &Path, sim: &Sim) -> String {
    diff_with(dir, sim, &[])
}

/// As `diff_of`, with `--snippet` for each name in `snippets`.
fn diff_with(dir: &Path, sim: &Sim, snippets: &[String]) -> String {
    let mut out = Vec::new();
    let result = diff::run_in(
        dir.to_str().unwrap(),
        "tenant:x",
        &[],
        &[],
        snippets,
        &mut connect_to(sim),
        &mut out,
    );
    let text = String::from_utf8(out).unwrap();
    result.unwrap_or_else(|e| panic!("diff failed: {e:?}\n{text}"));
    text
}

struct Imported {
    result: Result<()>,
    out: String,
    notices: String,
}

impl Imported {
    fn notes(&self) -> Vec<&str> {
        self.out.lines().filter(|l| l.starts_with("? ")).collect()
    }

    fn summary(&self) -> &str {
        self.out
            .lines()
            .rev()
            .find(|l| l.starts_with("plan: ") || l.starts_with("nothing to do"))
            .unwrap_or("")
    }
}

/// The record of the secrets of `missing-secrets.yaml` that an apply sent
/// (`sent-secrets.yaml`), against the model.
mod sent_secrets;

/// Review of the record of sent secrets (release review 5).
mod rev5b;

/// Review of the fixes after release reviews 4 and 5.
mod rev6b;

/// Review of the fixes after release review 6.
mod rev7;

/// Runs `import --tenant x --from <dir>`, with `--apply --yes` when
/// `apply` is set.
/// Makes a file of secrets a test wrote readable by its owner alone, as
/// an import requires of it.
fn private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn import_into(sim: &Sim, from: &Path, apply: bool) -> Imported {
    import_with(sim, from, apply, &[])
}

/// As `import_into`, with `--snippet` for each name in `snippets`.
fn import_with(sim: &Sim, from: &Path, apply: bool, snippets: &[String]) -> Imported {
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let limits = Limits {
        map_folders: &[],
        collections: &[],
        snippets,
        with_predefined: false,
        override_inherited: false,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
    };
    let mode = match apply {
        true => Mode::Apply(Consent::Yes),
        false => Mode::DryRun,
    };
    let result = import::run_for(
        "x",
        from.to_str().unwrap(),
        &limits,
        mode,
        &mut connect_to(sim),
        &mut out,
        &mut notices,
    );
    Imported {
        result,
        out: String::from_utf8(out).unwrap(),
        notices: String::from_utf8(notices).unwrap(),
    }
}

/// Every file of a snapshot by its relative path, without the one line
/// of the manifest that holds the time of the export.
fn files_of(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, found: &mut BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, found);
                continue;
            }
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let mut bytes = std::fs::read(&path).unwrap();
            if name == "manifest.yaml" {
                let text = String::from_utf8(bytes).unwrap();
                let kept: Vec<&str> = text
                    .lines()
                    .filter(|l| !l.starts_with("exported_at:"))
                    .collect();
                bytes = kept.join("\n").into_bytes();
            }
            found.insert(name, bytes);
        }
    }
    let mut found = BTreeMap::new();
    walk(dir, dir, &mut found);
    found
}

fn pull(sim: &Sim, purpose: Purpose) -> Pulled {
    let wanted = Wanted::for_export(client::default_collections().collect());
    export::pull(&mut sim.client(), TSG, &[], &wanted, purpose).expect("the pull works")
}

// ---------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------

fn strs(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|s| Value::from(*s)).collect())
}

/// `base` with the value at the dotted `path` set, or removed when
/// `value` is `Null`.
fn with(base: &Value, path: &str, value: Value) -> Value {
    fn set(at: &mut Map, parts: &[&str], value: Value) {
        match parts {
            [last] => {
                match value {
                    Value::Null => at.remove(*last),
                    value => at.insert(last.to_string(), value),
                };
            }
            [first, rest @ ..] => {
                let next = at
                    .entry(first.to_string())
                    .or_insert_with(|| Value::from(Map::new()));
                if !matches!(next, Value::Object(_)) {
                    *next = Value::from(Map::new());
                }
                set(next.as_object_mut().unwrap(), rest, value);
            }
            [] => {}
        }
    }
    let mut out = base.clone();
    let parts: Vec<&str> = path.split('.').collect();
    set(out.as_object_mut().unwrap(), &parts, value);
    out
}

fn named(value: &Value, name: &str) -> Value {
    with(value, "name", Value::from(name))
}

/// Strings the YAML emitter must quote or escape, and some it need not.
const HOSTILE: &[&str] = &[
    "yes",
    "null",
    "~",
    "1e5",
    "0x1f",
    "80,443",
    "10.0.0.1",
    " leading space",
    "trailing space ",
    "key: value",
    "text #comment",
    "- dash",
    "[flow]",
    "{flow}",
    "'single' \"double\" back\\slash",
    "line one\nline two\r\n\ttabbed",
    "caf\u{e9} \u{4e2d}\u{6587} \u{1f600}",
    "bidi \u{202e}reversed\u{202c} mark\u{200f}",
    "control \u{1}\u{7f}\u{85}\u{2028}\u{2029}\u{feff}",
    "",
    "<secret not exported>",
    "2026-12-13T10:00:00Z",
    "...",
    "<<",
    "=",
    "@at `tick` %percent &anchor *alias !tag |pipe >fold",
];

/// One factor of a value: the dotted path of a field and the values it
/// takes. `Null` stands for "absent".
type Factor = (&'static str, Vec<Value>);

/// One variant per value of each factor, the other factors as in `base`,
/// then `combos` variants in which every factor takes a drawn value.
fn variants(
    prefix: &str,
    base: &Value,
    factors: &[Factor],
    combos: usize,
    rng: &mut Rng,
) -> Vec<Value> {
    let mut found = vec![base.clone()];
    for (path, values) in factors {
        for value in values {
            let variant = with(base, path, value.clone());
            if !found.contains(&variant) {
                found.push(variant);
            }
        }
    }
    for _ in 0..combos {
        let mut variant = base.clone();
        for (path, values) in factors {
            variant = with(&variant, path, values[rng.below(values.len())].clone());
        }
        found.push(variant);
    }
    found
        .iter()
        .enumerate()
        .map(|(i, v)| named(v, &format!("{prefix}-{i:03}")))
        .collect()
}

fn bools() -> Vec<Value> {
    vec![Value::from(true), Value::from(false)]
}

fn hostile() -> Vec<Value> {
    HOSTILE.iter().map(|s| Value::from(*s)).collect()
}

/// Member lists of a field that names objects of `kinds`: `any`, one
/// object of each place a rule of this home can name, several in an order
/// that is not sorted, and a literal that is no object.
fn members(kinds: &[&str], homes: &[&str], literal: &str) -> Vec<Value> {
    let mut found = vec![strs(&["any"]), strs(&[literal])];
    let mut all = Vec::new();
    for kind in kinds {
        for home in homes {
            let name = format!("{kind}-{home}");
            found.push(strs(&[&name]));
            all.push(name);
        }
    }
    all.reverse();
    all.push(literal.to_string());
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    found.push(strs(&refs));
    found
}

/// The values of a field that names one object of `kind`.
fn one_of(kind: &str, homes: &[&str]) -> Vec<Value> {
    let mut found = vec![Value::Null];
    found.extend(homes.iter().map(|h| Value::from(format!("{kind}-{h}"))));
    found
}

// ---------------------------------------------------------------------
// The objects rules refer to
// ---------------------------------------------------------------------

/// One object of every kind a rule can name, for the place `home` (the
/// suffix of each name), in an order in which every object comes after
/// the ones it names.
fn pool(home: &str) -> Vec<(&'static str, Value)> {
    let n = |kind: &str| format!("{kind}-{home}");
    vec![
        ("tags", json!({"name": (n("tag")), "color": "Red"})),
        ("tags", json!({"name": (n("mtag")), "color": "Blue"})),
        (
            "addresses",
            json!({"name": (n("addr")), "ip_netmask": "192.0.2.1/32"}),
        ),
        (
            "addresses",
            json!({"name": (n("maddr")), "fqdn": "member.example", "tag": [(n("mtag"))]}),
        ),
        (
            "variables",
            json!({"name": (format!("$var-{home}")), "type": "fqdn", "value": "variable.example"}),
        ),
        (
            "addresses",
            json!({"name": (n("vaddr")), "fqdn": (format!("$var-{home}"))}),
        ),
        (
            "address-groups",
            json!({"name": (n("ag")), "static": [(n("maddr"))]}),
        ),
        (
            "services",
            json!({"name": (n("svc")), "protocol": {"tcp": {"port": "8080"}}}),
        ),
        (
            "services",
            json!({"name": (n("msvc")), "protocol": {"udp": {"port": "53"}}}),
        ),
        (
            "service-groups",
            json!({"name": (n("sg")), "members": [(n("msvc"))]}),
        ),
        (
            "regions",
            json!({"name": (n("reg")), "address": ["198.51.100.0/24"]}),
        ),
        (
            "schedules",
            json!({"name": (n("sch")), "schedule_type": {"recurring": {"daily": ["08:00-17:00"]}}}),
        ),
        (
            "application-filters",
            json!({"name": (n("apf")), "risk": [5]}),
        ),
        (
            "application-filters",
            json!({"name": (n("mapf")), "risk": [1]}),
        ),
        (
            "application-groups",
            json!({"name": (n("apg")), "members": ["ssl", (n("mapf"))]}),
        ),
        (
            "external-dynamic-lists",
            json!({"name": (n("edl")), "type": {"ip": {"url": "https://lists.example/ip.txt", "recurring": {"hourly": {}}}}}),
        ),
        (
            "url-categories",
            json!({"name": (n("urlc")), "type": "URL List", "list": ["example.com/"]}),
        ),
        (
            "url-categories",
            json!({"name": (n("murlc")), "type": "URL List", "list": ["member.example/"]}),
        ),
        (
            "hip-objects",
            json!({"name": (n("hipo")), "host_info": {"criteria": {"os": {"contains": {"Microsoft": "All"}}}}}),
        ),
        (
            "hip-profiles",
            json!({"name": (n("hip")), "match": (format!("'{}'", n("hipo")))}),
        ),
        (
            "dynamic-user-groups",
            json!({"name": (n("dug")), "filter": (format!("'{}'", n("mtag")))}),
        ),
        (
            "certificate-profiles",
            json!({"name": (n("cp")), "ca_certificates": [{"name": "a-certificate"}]}),
        ),
        (
            "syslog-server-profiles",
            json!({"name": (n("syslog")), "server": [{"name": "s", "server": "192.0.2.5"}]}),
        ),
        (
            "http-server-profiles",
            json!({"name": (n("http")), "server": [{"name": "h", "address": "192.0.2.6"}]}),
        ),
        (
            "log-forwarding-profiles",
            json!({"name": (n("lfp")), "match_list": [{"name": "all", "log_type": "traffic", "filter": "All Logs"}]}),
        ),
        ("zone-protection-profiles", json!({"name": (n("zpp"))})),
        (
            "tunnel-interfaces",
            json!({"name": (n("if")), "comment": "an interface"}),
        ),
        (
            "zones",
            json!({"name": (n("zone")), "network": {"layer3": []}}),
        ),
        (
            "network_packet_broker_profiles",
            json!({"name": (n("npbp"))}),
        ),
        ("sdwan-path-quality-profiles", json!({"name": (n("sdpq"))})),
        ("sdwan-saas-quality-profiles", json!({"name": (n("sdsq"))})),
        (
            "sdwan-error-correction-profiles",
            json!({"name": (n("sdec"))}),
        ),
        (
            "sdwan-traffic-distribution-profiles",
            json!({"name": (n("sdtd")), "traffic_distribution": "Best Available Path"}),
        ),
        ("anti-spyware-profiles", json!({"name": (n("as"))})),
        (
            "vulnerability-protection-profiles",
            json!({"name": (n("vp"))}),
        ),
        ("wildfire-anti-virus-profiles", json!({"name": (n("wf"))})),
        ("dns-security-profiles", json!({"name": (n("dns"))})),
        ("file-blocking-profiles", json!({"name": (n("fb"))})),
        (
            "url-access-profiles",
            json!({"name": (n("ua")), "block": [(n("murlc"))]}),
        ),
        ("decryption-profiles", json!({"name": (n("dp"))})),
        (
            "dos-protection-profiles",
            json!({"name": (n("dosp")), "type": "aggregate"}),
        ),
        (
            "profile-groups",
            json!({
                "name": (n("pg")),
                "spyware": [(n("as"))],
                "vulnerability": [(n("vp"))],
                "virus_and_wildfire_analysis": [(n("wf"))],
                "dns_security": [(n("dns"))],
                "file_blocking": [(n("fb"))],
                "url_filtering": [(n("ua"))]
            }),
        ),
    ]
}

/// The suffixes of the pool objects by the place that defines them.
const PLACES: &[(&str, &str)] = &[("inh", "All"), ("loc", "Mid"), ("snp", SNIPPET)];

fn home_of(suffix: &str) -> Home {
    match suffix {
        "inh" => Home::folder("All"),
        "loc" => Home::folder("Mid"),
        "low" => Home::folder("Leaf"),
        _ => Home::snippet(SNIPPET),
    }
}

/// A tenant with the folders `All` above `Mid` above `Leaf`, `Side` next
/// to `Mid`, a custom snippet, and the pool objects in `All`, `Mid`, and
/// the snippet. The snippet is not attached yet.
fn world() -> Sim {
    let sim = Sim::new(&[
        ("All", ""),
        ("Mid", "All"),
        ("Leaf", "Mid"),
        ("Side", "All"),
    ]);
    sim.add_snippet(SNIPPET);
    for (suffix, _) in PLACES {
        for (collection, value) in pool(suffix) {
            sim.know([value["name"].as_str().unwrap().to_string()]);
            sim.seed(collection, home_of(suffix), &value);
        }
    }
    sim
}

// ---------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Seg {
    Key(String),
    Index(usize),
}

/// The paths of the leaves of `value`: scalars, and empty arrays and
/// objects.
fn leaves(value: &Value, at: &mut Vec<Seg>, found: &mut Vec<Vec<Seg>>) {
    match value {
        Value::Object(fields) if !fields.is_empty() => {
            for (key, v) in fields {
                if at.is_empty() && key == "name" {
                    continue;
                }
                at.push(Seg::Key(key.clone()));
                leaves(v, at, found);
                at.pop();
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (i, v) in items.iter().enumerate() {
                at.push(Seg::Index(i));
                leaves(v, at, found);
                at.pop();
            }
        }
        _ => found.push(at.clone()),
    }
}

fn change_at(value: &mut Value, path: &[Seg]) {
    let Some((first, rest)) = path.split_first() else {
        *value = match &*value {
            Value::String(s) => Value::from(format!("{s}~")),
            Value::Bool(b) => Value::from(!b),
            Value::Number(n) if n.to_string() == "41" => Value::from(43u64),
            Value::Number(_) => Value::from(41u64),
            Value::Null => Value::from("was null"),
            Value::Array(_) => strs(&["was empty"]),
            Value::Object(_) => json!({"was": "empty"}),
        };
        return;
    };
    let next = match (first, value) {
        (Seg::Key(k), Value::Object(fields)) => fields.get_mut(k),
        (Seg::Index(i), Value::Array(items)) => items.get_mut(*i),
        _ => None,
    };
    change_at(next.expect("the path exists"), rest);
}

/// The number of listings an export holds an object in: one for each
/// folder that lists it, and for an object of a snippet also the snippet.
fn copies(sim: &Sim, o: &Obj) -> usize {
    let rule = client::all_collections().any(|c| c.path == o.path && c.rulebase().is_some());
    match (&o.home, rule) {
        (Home::Snippet(_), true) => 1,
        (Home::Snippet(_), false) => 1 + sim.folders_seeing(&o.home).len(),
        (Home::Folder(_), _) => sim.folders_seeing(&o.home).len(),
    }
}

fn lines_with<'t>(text: &'t str, start: &str) -> Vec<&'t str> {
    text.lines().filter(|l| l.starts_with(start)).collect()
}

/// Checks a write request against what the registry says a write holds.
fn check_writes(sim: &Sim) {
    for w in sim.written() {
        assert!((200..300).contains(&w.status), "refused: {w:?}");
        let path = w.url.split('?').next().unwrap();
        if path.contains("/config/setup/v1/") && !path.contains("/variables")
            || path.ends_with(":move")
        {
            continue;
        }
        let Some(body) = &w.body else {
            assert_eq!(w.method, Method::Delete, "{w:?}");
            continue;
        };
        let c: &Collection = client::all_collections()
            .find(|c| path.contains(c.path))
            .expect("a registry path");
        let fields = body.as_object().expect("a body is an object");
        for key in snapshot::STRIP_KEYS.iter().chain(c.canon.strip) {
            assert!(!snapshot::holds_strip_key(body, key), "{key} in {w:?}");
        }
        let containers = ["folder", "snippet", "device"]
            .iter()
            .filter(|k| fields.contains_key(**k))
            .count();
        match c.write.folder_in {
            FolderIn::Body => assert_eq!(containers, 1, "{w:?}"),
            _ => assert_eq!(containers, 0, "{w:?}"),
        }
        assert!(!snapshot::has_secret_field(body, c.secret.paths), "{w:?}");
        if c.rulebase().is_some() && w.method == Method::Post {
            assert!(w.url.contains("position="), "{w:?}");
        }
    }
}

/// What a scenario is allowed to leave out of an import.
#[derive(Default)]
struct Allow {
    /// Parts of the `?` notes that may appear in the plan for an empty
    /// tenant. Any other note fails the test.
    notes: Vec<&'static str>,
    /// The same for the import into a tenant whose rules are in another
    /// order.
    scrambled: Vec<&'static str>,
}

/// The lines of a diff or plan that are no body.
fn brief(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| {
            !l.starts_with(' ') && !l.starts_with('+') && !l.starts_with('-') && !l.starts_with('@')
        })
        .take(40)
        .collect();
    lines.join("\n")
}

/// Export and diff: what is written reads back, the listing order does
/// not matter, the snapshot matches its tenant, and a changed leaf of an
/// object is one `M` line per listing of the object.
fn check_reads(name: &str, sim: &Sim) {
    let dir = Scratch::new(&format!("permute-{name}-reads-a"));
    let again = Scratch::new(&format!("permute-{name}-reads-b"));
    export_to(sim, &dir);

    let pulled = pull(sim, Purpose::Export { previous: None });
    for (folder, collection, items) in &pulled.files {
        let read = snapshot::read_collection(&dir.join(folder), collection).unwrap();
        assert_eq!(
            &read, items,
            "{name}: {folder}/{collection} does not read back"
        );
    }

    let shuffled = sim.fork();
    shuffled.edit(|objects| {
        let mut rng = Rng(0x5eed_0000_0000_0001);
        let is_rule =
            |o: &Obj| client::all_collections().any(|c| c.path == o.path && c.is_ordered());
        let slots: Vec<usize> = (0..objects.len())
            .filter(|i| !is_rule(&objects[*i]))
            .collect();
        let mut order = slots.clone();
        rng.shuffle(&mut order);
        let moved: Vec<Obj> = order.iter().map(|i| objects[*i].clone()).collect();
        for (slot, o) in slots.into_iter().zip(moved) {
            objects[slot] = o;
        }
        for o in objects.iter_mut() {
            let sets = client::all_collections()
                .find(|c| c.path == o.path)
                .map(|c| c.canon.sets);
            for set in sets.unwrap_or_default() {
                if let Some(Value::Array(members)) = o.value.get_mut(*set) {
                    members.reverse();
                }
            }
        }
    });
    export_to(&shuffled, &again);
    let (first, second) = (files_of(&dir), files_of(&again));
    assert_eq!(
        first.keys().collect::<Vec<_>>(),
        second.keys().collect::<Vec<_>>()
    );
    for (file, bytes) in &first {
        assert!(
            bytes == &second[file],
            "{name}: {file} depends on the listing order"
        );
    }

    let text = diff_of(&dir, sim);
    assert!(text.ends_with("\nno differences\n"), "{name}: {text}");

    // An object with more leaves than there are rounds has a spread of
    // them changed.
    let objects: Vec<Obj> = sim.objects().into_iter().filter(|o| !o.marker).collect();
    let leaves_of = |o: &Obj| {
        let mut found = Vec::new();
        leaves(&Value::from(o.value.clone()), &mut Vec::new(), &mut found);
        found
    };
    let most = objects
        .iter()
        .map(|o| leaves_of(o).len())
        .max()
        .unwrap_or(0);
    let rounds = most.min(ROUNDS);
    let held = Snapshot::pulled("snap", pulled);
    for round in 0..rounds {
        let changed = sim.fork();
        let mut expected = 0;
        let mut names = Vec::new();
        changed.edit(|stored| {
            // A changed secret cannot be seen: both sides hold the
            // placeholder.
            for o in stored
                .iter_mut()
                .filter(|o| !o.marker && !o.name().ends_with("-secret"))
            {
                let found = leaves_of(o);
                let at = match found.len() > rounds {
                    true => round * found.len() / rounds,
                    false => round,
                };
                let Some(path) = found.get(at) else { continue };
                let mut value = Value::from(o.value.clone());
                change_at(&mut value, path);
                o.value = value.as_object().unwrap().clone();
                expected += copies(sim, o);
                names.push(format!("{} {path:?}", o.name()));
            }
        });
        let other = Snapshot::pulled("tenant:x", pull(&changed, Purpose::Diff));
        let text = diff::render(&diff::compare(&held, &other, &[]).unwrap());
        let modified = lines_with(&text, "M ").len();
        let rest: Vec<&str> = text
            .lines()
            .filter(|l| ["A ", "D ", "O ", "? "].iter().any(|s| l.starts_with(s)))
            .collect();
        assert!(
            modified == expected && rest.is_empty(),
            "{name}, round {round}: {modified} modified, expected {expected}; other lines {rest:?}\n\
             changed: {names:?}\n{}",
            lines_with(&text, "M ").join("\n")
        );
    }
}

/// The `A`, `M`, `D`, `O`, and `?` lines of a diff, without the lines
/// that start with one of `allowed` and hold `about`.
fn unexplained<'t>(text: &'t str, allowed: &[&str], about: &str) -> Vec<&'t str> {
    text.lines()
        .filter(|l| {
            ["A ", "M ", "D ", "O ", "? "]
                .iter()
                .any(|s| l.starts_with(s))
        })
        .filter(|l| !(allowed.iter().any(|s| l.starts_with(s)) && l.contains(about)))
        .collect()
}

fn failed(name: &str, what: &str, run: &Imported) -> ! {
    let report: Vec<&str> = run
        .out
        .lines()
        .filter(|l| {
            ["FAILED", "UNKNOWN", "UNREAD", "applied "]
                .iter()
                .any(|s| l.starts_with(s))
        })
        .collect();
    panic!(
        "{name}: {what}: {:?}\n{}\n{}\n{}",
        run.result,
        run.notes().join("\n"),
        report.join("\n"),
        run.notices
    )
}

/// Import: the snapshot goes into a tenant that has the folders and the
/// snippet and no object, and the tenant then matches it; the snapshot of
/// that empty tenant goes into the full one, which is empty afterwards.
/// The model refuses a create that names a missing object and a delete of
/// an object that is still named, so a wrong order fails the run.
fn check_import(name: &str, sim: &Sim, allow: &Allow) {
    let dir = Scratch::new(&format!("permute-{name}-import"));
    export_to(sim, &dir);
    let target = sim.emptied();
    let run = import_into(&target, &dir, true);
    if run.result.is_err() {
        failed(name, "the import failed", &run);
    }
    for note in run.notes() {
        assert!(
            allow.notes.iter().any(|part| note.contains(part)),
            "{name}: unexpected note: {note}"
        );
    }
    check_writes(&target);
    if run.notes().is_empty() {
        let text = diff_of(&dir, &target);
        assert!(
            text.ends_with("\nno differences\n"),
            "{name}: after the import: {}",
            text.lines()
                .filter(|l| !l.starts_with(' '))
                .take(40)
                .collect::<Vec<_>>()
                .join("\n")
        );
        let rerun = import_into(&target, &dir, false);
        assert_eq!(
            rerun.summary(),
            "nothing to do: the tenant matches the snapshot",
            "{name}"
        );
        // An export of the target is the snapshot again, byte for byte.
        let back = Scratch::new(&format!("permute-{name}-back"));
        export_to(&target, &back);
        let (first, second) = (files_of(&dir), files_of(&back));
        assert_eq!(
            first.keys().collect::<Vec<_>>(),
            second.keys().collect::<Vec<_>>(),
            "{name}"
        );
        for (file, bytes) in &first {
            assert!(
                bytes == &second[file],
                "{name}: {file} differs after the import"
            );
        }
    } else {
        // Only an object a note is about may differ.
        let text = diff_of(&dir, &target);
        let other = unexplained(&text, &["D "], "-secret");
        assert!(
            other.is_empty(),
            "{name}: after the import with notes: {other:#?}"
        );
    }

    // Into a copy of the tenant in which a leaf of every object differs.
    for round in [0, 5] {
        let changed = sim.fork();
        changed.edit(|stored| {
            for o in stored.iter_mut().filter(|o| !o.marker) {
                let mut value = Value::from(o.value.clone());
                let mut found = Vec::new();
                leaves(&value, &mut Vec::new(), &mut found);
                if let Some(path) = found.get(round % found.len().max(1)) {
                    change_at(&mut value, path);
                    o.value = value.as_object().unwrap().clone();
                }
            }
        });
        let run = import_into(&changed, &dir, true);
        if run.result.is_err() {
            failed(name, "the update run failed", &run);
        }
        assert!(
            run.notes().is_empty(),
            "{name}: update run: {:?}",
            run.notes()
        );
        assert!(
            !run.summary().contains(" 0 to update"),
            "{name}: {}",
            run.summary()
        );
        check_writes(&changed);
        let text = diff_of(&dir, &changed);
        assert!(
            text.ends_with("\nno differences\n"),
            "{name}: after the updates: {}",
            brief(&text)
        );
    }

    // Into a copy that lacks a third of the objects, holds others of its
    // own, and has the rules of `Mid` in another order.
    let scrambled = sim.fork();
    scrambled.know(["extra-tag", "extra-addr"].map(String::from));
    scrambled.seed("tags", Home::folder("Mid"), &json!({"name": "extra-tag"}));
    scrambled.seed(
        "addresses",
        Home::folder("Mid"),
        &json!({"name": "extra-addr", "fqdn": "extra.example", "tag": ["extra-tag"]}),
    );
    scrambled.seed(
        "address-groups",
        Home::folder("Leaf"),
        &json!({"name": "extra-group", "static": ["extra-addr"], "tag": ["extra-tag"]}),
    );
    scrambled.edit(|stored| {
        let mut rng = Rng(0x5c8a_0000_0000_0001);
        stored.retain(|o| o.marker || o.name().starts_with("extra-") || rng.below(3) != 0);
        let is_rule =
            |o: &Obj| client::all_collections().any(|c| c.path == o.path && c.is_ordered());
        let slots: Vec<usize> = (0..stored.len())
            .filter(|i| {
                is_rule(&stored[*i]) && !stored[*i].marker && stored[*i].home == Home::folder("Mid")
            })
            .collect();
        let mut order = slots.clone();
        rng.shuffle(&mut order);
        let moved: Vec<Obj> = order.iter().map(|i| stored[*i].clone()).collect();
        for (slot, o) in slots.into_iter().zip(moved) {
            stored[slot] = o;
        }
    });
    let run = import_into(&scrambled, &dir, true);
    if run.result.is_err() {
        failed(name, "the import into the scrambled tenant failed", &run);
    }
    for note in run.notes() {
        assert!(
            allow.scrambled.iter().any(|part| note.contains(part)),
            "{name}: unexpected note for the scrambled tenant: {note}"
        );
    }
    check_writes(&scrambled);
    let text = diff_of(&dir, &scrambled);
    if run.notes().is_empty() {
        assert!(
            text.ends_with("\nno differences\n"),
            "{name}: after the scrambled import: {}",
            brief(&text)
        );
    } else {
        // The notes are about rule order and the object with a secret.
        let other: Vec<&str> = unexplained(&text, &["D "], "-secret")
            .into_iter()
            .filter(|l| !l.starts_with("O "))
            .collect();
        assert!(
            other.is_empty(),
            "{name}: after the scrambled import with notes: {other:#?}"
        );
    }

    let none = Scratch::new(&format!("permute-{name}-none"));
    export_to(&sim.emptied(), &none);
    let full = sim.fork();
    let run = import_into(&full, &none, true);
    if run.result.is_err() {
        failed(name, "the delete run failed", &run);
    }
    check_writes(&full);
    let left: Vec<String> = full
        .objects()
        .iter()
        .filter(|o| !o.marker)
        .map(|o| o.name().to_string())
        .collect();
    assert!(
        left.is_empty(),
        "{name}: left after the delete run: {left:?}"
    );
    for note in run.notes() {
        assert!(
            allow.notes.iter().any(|part| note.contains(part)),
            "{name}: unexpected note in the delete run: {note}"
        );
    }
}

fn without_ids(mut pulled: Pulled) -> Pulled {
    pulled.ids = Default::default();
    pulled.tree = Default::default();
    pulled
}

fn copy_of(manifest: &snapshot::Manifest, files: &[(String, &'static str, Vec<Value>)]) -> Pulled {
    Pulled {
        device_scoped: Vec::new(),
        manifest: manifest.clone(),
        files: files.to_vec(),
        ids: Default::default(),
        tree: Default::default(),
        warnings: Vec::new(),
        tenant_warnings: Vec::new(),
        refused_parents: Vec::new(),
        unread: Default::default(),
        unserved: Default::default(),
        left_out: Default::default(),
    }
}

/// The delete check of the planner against the model. First every
/// object that nothing names is removed from the snapshot alone, and the
/// plan must be that one delete. Then, for each rule alone in the tenant,
/// each object the rule names (the name of a visible object in any
/// string of the rule) is removed from the snapshot, and the plan must
/// fail and name the rule.
fn check_deletes(name: &str, sim: &Sim) {
    check_deletes_of(name, sim, &|c, _| c.rulebase().is_some())
}

/// As `check_deletes`, where `variant` says which items are the ones
/// that name others: each is left alone in the tenant in turn.
fn check_deletes_of(name: &str, sim: &Sim, variant: &dyn Fn(&Collection, &str) -> bool) {
    // Only the collections that hold an object are read, which keeps a
    // plan fast; the tenant-level config is read with them.
    let mut names: Vec<String> = Vec::new();
    for o in sim.objects() {
        for c in client::all_collections().filter(|c| c.path == o.path) {
            if !names.iter().any(|n| n == c.name) {
                names.push(c.name.to_string());
            }
        }
    }
    let wanted = Wanted {
        collections: client::select_collections(&names).unwrap(),
        tenant_level: true,
        snippets: None,
        tenant_with_folders: false,
        only_snippets: Vec::new(),
        parents: std::collections::BTreeMap::new(),
        exact_folders: false,
        predefined: true,
    };
    let read_for = |purpose: Purpose| {
        export::pull(&mut sim.client(), TSG, &[], &wanted, purpose).expect("the pull works")
    };
    let held = without_ids(read_for(Purpose::Export { previous: None }));
    let mut read = read_for(Purpose::Import);
    let ids = std::mem::take(&mut read.ids);
    let tree = std::mem::take(&mut read.tree);
    let read = without_ids(read);
    let is_variant =
        |o: &Obj| client::all_collections().any(|c| c.path == o.path && variant(c, o.name()));
    let objects: Vec<Obj> = sim.objects().into_iter().filter(|o| !o.marker).collect();
    let is_it = |o: &Obj, item: &Value| {
        let snippet = match &o.home {
            Home::Snippet(s) => Some(s.as_str()),
            Home::Folder(_) => None,
        };
        item["name"] == o.name()
            && item.get("snippet").and_then(Value::as_str) == snippet
            && match &o.home {
                Home::Folder(f) => item["folder"] == f.as_str(),
                Home::Snippet(_) => true,
            }
    };
    // The files of a side without the object `gone`, and with no rule
    // but `only` when that is given.
    let files_for = |side: &Pulled, gone: Option<&Obj>, only: Option<&Obj>| {
        side.files
            .iter()
            .map(|(dir, collection, items)| {
                let Some((_, c)) =
                    client::collection_named(collection).filter(|_| !dir.starts_with("tenant/"))
                else {
                    return (dir.clone(), *collection, items.clone());
                };
                let kept = items
                    .iter()
                    .filter(|i| !gone.is_some_and(|o| o.path == c.path && is_it(o, i)))
                    .filter(|i| {
                        let item = i["name"].as_str().unwrap_or_default();
                        let marker = c.rulebase().is_some() && item == SNIPPET;
                        marker
                            || !variant(c, item)
                            || only.is_none_or(|r| r.path == c.path && item == r.name())
                    })
                    .cloned()
                    .collect();
                (dir.clone(), *collection, kept)
            })
            .collect::<Vec<_>>()
    };

    let live = Snapshot::pulled("tenant:x", copy_of(&read.manifest, &read.files));
    let mut tried = 0;
    for o in objects.iter() {
        let c = client::all_collections()
            .find(|c| c.path == o.path)
            .unwrap();
        if c.rulebase().is_some() || !sim.referrers_of(&o.id).is_empty() {
            continue;
        }
        // Of the variants, every tenth is tried.
        tried += 1;
        if is_variant(o) && tried % 10 != 0 {
            continue;
        }
        let c = client::all_collections()
            .find(|c| c.path == o.path)
            .unwrap();
        let snap = Snapshot::pulled(
            "snap",
            copy_of(&held.manifest, &files_for(&held, Some(o), None)),
        );
        let plan = import::plan_in(&live, &snap, &ids, &tree, Some(&[c])).unwrap_or_else(|e| {
            panic!(
                "{name}: nothing names {} {}, and its delete is refused: {e}",
                c.name,
                o.name()
            )
        });
        let deletes = plan
            .ops
            .iter()
            .filter(|op| matches!(op, Op::Delete { at, .. } if at.name == o.name() && at.collection == c.name))
            .count();
        assert_eq!(
            (deletes, plan.ops.len()),
            (1, 1),
            "{name}: {} {}: {:?}",
            c.name,
            o.name(),
            plan.notes
        );
    }

    // One check for each field of a rule of one place that names one
    // object: the variant with several members repeats the fields of the
    // variants with one.
    let mut seen = std::collections::BTreeSet::new();
    let mut pairs = 0;
    for rule in objects.iter().filter(|o| is_variant(o)) {
        let mut found = Vec::new();
        leaves(
            &Value::from(rule.value.clone()),
            &mut Vec::new(),
            &mut found,
        );
        let mut named = sim.named_by(&rule.id);
        named.retain(|o| {
            let mut fresh = false;
            for path in &found {
                let mut at = &Value::from(rule.value.clone());
                let mut keys = Vec::new();
                for seg in path {
                    at = match seg {
                        Seg::Key(k) => {
                            keys.push(k.as_str());
                            &at[k.as_str()]
                        }
                        Seg::Index(i) => &at[*i],
                    };
                }
                if *at == o.name() {
                    fresh |= seen.insert((
                        rule.path,
                        rule.post,
                        rule.home.clone(),
                        keys.join("."),
                        o.name().to_string(),
                    ));
                }
            }
            fresh
        });
        if named.is_empty() {
            continue;
        }
        let live = Snapshot::pulled(
            "tenant:x",
            copy_of(&read.manifest, &files_for(&read, None, Some(rule))),
        );
        for o in &named {
            let c = client::all_collections()
                .find(|c| c.path == o.path)
                .unwrap();
            let files = files_for(&held, Some(o), Some(rule));
            let snap = Snapshot::pulled("snap", copy_of(&held.manifest, &files));
            pairs += 1;
            match import::plan_in(&live, &snap, &ids, &tree, Some(&[c])) {
                Ok(plan) => panic!(
                    "{name}: the rule {} names {} {} ({}), and its delete is planned: {:?} {:?}",
                    rule.name(),
                    c.name,
                    o.name(),
                    Value::from(rule.value.clone()),
                    plan.ops.len(),
                    plan.notes
                ),
                Err(e) => assert!(
                    format!("{e:?}").contains(rule.name()),
                    "{name}: the refusal for {} does not name the rule {}: {e:?}",
                    o.name(),
                    rule.name()
                ),
            }
        }
    }
    assert!(pairs > 0, "{name}: no variant names an object");
}

// ---------------------------------------------------------------------
// Rulebases
// ---------------------------------------------------------------------

const ADDRESS_KINDS: &[&str] = &["addr", "ag", "reg", "edl"];
const HOMES: &[&str] = &["loc", "inh", "snp"];

fn security_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let base = json!({
        "action": "allow",
        "from": ["any"],
        "to": ["any"],
        "source": ["any"],
        "destination": ["any"],
        "source_user": ["any"],
        "application": ["any"],
        "service": ["any"],
        "category": ["any"]
    });
    let factors: Vec<Factor> = vec![
        (
            "action",
            ["deny", "drop", "reset-client", "reset-server", "reset-both"]
                .map(Value::from)
                .to_vec(),
        ),
        ("disabled", bools()),
        ("negate_source", bools()),
        ("negate_destination", bools()),
        ("description", hostile()),
        ("tag", members(&["tag"], homes, "no-such-tag")[2..].to_vec()),
        ("from", members(&["zone"], homes, "trust")),
        ("to", members(&["zone"], homes, "untrust")),
        ("source", members(ADDRESS_KINDS, homes, "10.0.0.0/8")),
        ("destination", members(ADDRESS_KINDS, homes, "example.com")),
        ("source_user", members(&["dug"], homes, "known-user")),
        (
            "service",
            members(&["svc", "sg"], homes, "application-default"),
        ),
        (
            "application",
            members(&["apg", "apf"], homes, "web-browsing"),
        ),
        ("category", members(&["urlc", "edl"], homes, "malware")),
        ("source_hip", members(&["hip"], homes, "no-hip")),
        ("destination_hip", members(&["hip"], homes, "no-hip")),
        ("schedule", one_of("sch", homes)),
        ("log_setting", one_of("lfp", homes)),
        ("log_start", bools()),
        ("log_end", bools()),
        (
            "profile_setting.group",
            members(&["pg"], homes, "best-practice")[1..].to_vec(),
        ),
        (
            "tenant_restrictions",
            vec![strs(&["any"]), strs(&["b", "a"])],
        ),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0x5ec0_0000_0000_0001),
    )
}

fn texts(values: &[&str]) -> Vec<Value> {
    values.iter().map(|v| Value::from(*v)).collect()
}

fn decryption_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let base = json!({
        "action": "decrypt",
        "type": {"ssl_forward_proxy": {}},
        "from": ["any"],
        "to": ["any"],
        "source": ["any"],
        "destination": ["any"],
        "source_user": ["any"],
        "service": ["any"],
        "category": ["any"]
    });
    let factors: Vec<Factor> = vec![
        ("action", texts(&["no-decrypt"])),
        (
            "type",
            vec![
                json!({"ssl_inbound_inspection": {"certificates": ["a-certificate"]}}),
                json!({"ssl_inbound_inspection": {"certificates": ["b-certificate", "a-certificate"]}}),
            ],
        ),
        ("profile", one_of("dp", homes)),
        ("disabled", bools()),
        ("negate_source", bools()),
        ("negate_destination", bools()),
        ("log_fail", bools()),
        ("log_success", bools()),
        ("log_setting", one_of("lfp", homes)),
        ("description", hostile()),
        ("tag", members(&["tag"], homes, "no-such-tag")[2..].to_vec()),
        ("from", members(&["zone"], homes, "trust")),
        ("to", members(&["zone"], homes, "untrust")),
        ("source", members(ADDRESS_KINDS, homes, "10.0.0.0/8")),
        ("destination", members(ADDRESS_KINDS, homes, "example.com")),
        ("source_user", members(&["dug"], homes, "known-user")),
        ("service", members(&["svc", "sg"], homes, "service-https")),
        (
            "category",
            members(&["urlc", "edl"], homes, "financial-services"),
        ),
        ("source_hip", members(&["hip"], homes, "no-hip")),
        ("destination_hip", members(&["hip"], homes, "no-hip")),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0xdec0_0000_0000_0001),
    )
}

fn authentication_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let base = json!({
        "from": ["any"],
        "to": ["any"],
        "source": ["any"],
        "destination": ["any"],
        "service": ["service-http"]
    });
    let factors: Vec<Factor> = vec![
        (
            "authentication_enforcement",
            texts(&[
                "default-web-form",
                "default-no-captive-portal",
                "default-browser-challenge",
            ]),
        ),
        (
            "timeout",
            vec![Value::from(1u64), Value::from(60u64), Value::from(1440u64)],
        ),
        ("log_authentication_timeout", bools()),
        ("log_setting", one_of("lfp", homes)),
        ("group_tag", one_of("tag", homes)),
        ("disabled", bools()),
        ("negate_source", bools()),
        ("negate_destination", bools()),
        ("description", hostile()),
        ("tag", members(&["tag"], homes, "no-such-tag")[2..].to_vec()),
        ("from", members(&["zone"], homes, "trust")),
        ("to", members(&["zone"], homes, "untrust")),
        ("source", members(ADDRESS_KINDS, homes, "10.0.0.0/8")),
        ("destination", members(ADDRESS_KINDS, homes, "example.com")),
        ("source_user", members(&["dug"], homes, "known-user")),
        ("service", members(&["svc", "sg"], homes, "service-https")),
        (
            "category",
            members(&["urlc", "edl"], homes, "financial-services"),
        ),
        ("source_hip", members(&["hip"], homes, "no-hip")),
        ("destination_hip", members(&["hip"], homes, "no-hip")),
        ("hip_profiles", members(&["hip"], homes, "no-hip")),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0xa07e_0000_0000_0001),
    )
}

fn app_override_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let base = json!({
        "application": "ssl",
        "port": "8443",
        "protocol": "tcp",
        "from": ["any"],
        "to": ["any"],
        "source": ["any"],
        "destination": ["any"]
    });
    let factors: Vec<Factor> = vec![
        ("protocol", texts(&["udp"])),
        ("port", texts(&["80,443", "1-65535", "0"])),
        ("application", one_of("apg", homes)[1..].to_vec()),
        ("group_tag", one_of("tag", homes)),
        ("disabled", bools()),
        ("negate_source", bools()),
        ("negate_destination", bools()),
        ("description", hostile()),
        ("tag", members(&["tag"], homes, "no-such-tag")[2..].to_vec()),
        ("from", members(&["zone"], homes, "trust")),
        ("to", members(&["zone"], homes, "untrust")),
        ("source", members(ADDRESS_KINDS, homes, "10.0.0.0/8")),
        ("destination", members(ADDRESS_KINDS, homes, "example.com")),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0xa990_0000_0000_0001),
    )
}

fn qos_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let base = json!({"action": {"class": "1"}});
    let codepoint = |kind: Value| json!({"codepoints": [{"name": "c", "type": kind}]});
    let factors: Vec<Factor> = vec![
        ("action.class", texts(&["2", "3", "4", "5", "6", "7", "8"])),
        ("description", hostile()),
        ("disabled", bools()),
        ("schedule", one_of("sch", homes)),
        (
            "dscp_tos",
            vec![
                codepoint(json!({"ef": {}})),
                codepoint(json!({"af": {"codepoint": "af11"}})),
                codepoint(json!({"cs": {"codepoint": "cs0"}})),
                codepoint(json!({"tos": {"codepoint": "cs0"}})),
                codepoint(
                    json!({"custom": {"codepoint": {"binary_value": "101010", "codepoint_name": "x"}}}),
                ),
            ],
        ),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0x0905_0000_0000_0001),
    )
}

fn nat_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let h = homes[0];
    let base = json!({
        "nat_type": "ipv4",
        "from": ["any"],
        "to": [(format!("zone-{h}"))],
        "source": ["any"],
        "destination": ["any"],
        "service": "any"
    });
    let addr = |kind: &str, home: &str| format!("{kind}-{home}");
    let mut source_translation = vec![
        json!({"dynamic_ip_and_port": {"interface_address": {"interface": (addr("if", h))}}}),
        json!({"dynamic_ip_and_port": {"interface_address": {"interface": (addr("if", h)), "ip": "192.0.2.9"}}}),
        json!({"dynamic_ip_and_port": {"interface_address": {"interface": "ethernet1/1", "floating_ip": "192.0.2.10"}}}),
        json!({"dynamic_ip": {"translated_address": ["192.0.2.11", "192.0.2.10"]}}),
        json!({"static_ip": {"translated_address": "192.0.2.12", "bi_directional": "yes"}}),
        json!({"static_ip": {"translated_address": "192.0.2.12", "bi_directional": "no"}}),
    ];
    let mut destination_translation = vec![
        json!({"translated_address": "192.0.2.20"}),
        json!({"translated_address": "192.0.2.20", "translated_port": 8080}),
        json!({"translated_address": "192.0.2.20", "dns_rewrite": {"direction": "reverse"}}),
        json!({"translated_address": "192.0.2.20", "dns_rewrite": {"direction": "forward"}}),
    ];
    let mut dynamic = Vec::new();
    for home in homes {
        source_translation.extend([
            json!({"dynamic_ip_and_port": {"translated_address": [(addr("ag", home)), (addr("addr", home))]}}),
            json!({"dynamic_ip": {"translated_address": [(addr("addr", home))]}}),
            json!({"dynamic_ip": {
                "translated_address": [(addr("addr", home))],
                "fallback": {"translated_address": [(addr("ag", home))]}
            }}),
            json!({"dynamic_ip": {
                "translated_address": ["192.0.2.13"],
                "fallback": {"interface_address": {"interface": (addr("if", home)), "ip": "192.0.2.14"}}
            }}),
            json!({"static_ip": {"translated_address": (addr("addr", home))}}),
        ]);
        destination_translation
            .push(json!({"translated_address": (addr("addr", home)), "translated_port": 443}));
        for distribution in [
            "round-robin",
            "source-ip-hash",
            "ip-modulo",
            "ip-hash",
            "least-sessions",
        ] {
            dynamic.push(
                json!({"translated_address": (addr("ag", home)), "distribution": distribution}),
            );
        }
    }
    let factors: Vec<Factor> = vec![
        ("nat_type", texts(&["nat64", "nptv6"])),
        (
            "active_active_device_binding",
            texts(&["primary", "both", "0", "1"]),
        ),
        ("to_interface", one_of("if", homes)),
        (
            "service",
            [one_of("svc", homes), texts(&["service-http"])].concat()[1..].to_vec(),
        ),
        ("source_translation", source_translation),
        ("destination_translation", destination_translation),
        ("dynamic_destination_translation", dynamic),
        ("disabled", bools()),
        ("description", hostile()),
        ("tag", members(&["tag"], homes, "no-such-tag")[2..].to_vec()),
        ("from", members(&["zone"], homes, "trust")),
        ("to", members(&["zone"], homes, "untrust")[1..].to_vec()),
        ("source", members(ADDRESS_KINDS, homes, "10.0.0.0/8")),
        ("destination", members(ADDRESS_KINDS, homes, "example.com")),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0x0a70_0000_0000_0001),
    )
}

fn pbf_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let h = homes[0];
    let base = json!({
        "from": {"zone": [(format!("zone-{h}"))]},
        "source": ["any"],
        "destination": ["any"],
        "service": ["any"],
        "application": ["any"],
        "action": {"no_pbf": {}}
    });
    let mut from = Vec::new();
    let mut action = vec![
        json!({"discard": {}}),
        json!({"forward": {"egress_interface": "ethernet1/2", "nexthop": {"ip_address": "192.0.2.1"}}}),
        json!({"forward": {"egress_interface": "ethernet1/2", "nexthop": {"fqdn": "next.example"}}}),
        json!({"forward": {
            "egress_interface": "ethernet1/2",
            "monitor": {"profile": "default", "disable_if_unreachable": true, "ip_address": "192.0.2.2"}
        }}),
    ];
    for home in homes {
        from.push(json!({"zone": [(format!("zone-{home}")), "trust"]}));
        from.push(json!({"interface": [(format!("if-{home}"))]}));
        action.push(json!({"forward": {"egress_interface": (format!("if-{home}"))}}));
    }
    let factors: Vec<Factor> = vec![
        ("from", from),
        ("action", action),
        (
            "enforce_symmetric_return",
            vec![
                json!({"enabled": false}),
                json!({"enabled": true, "nexthop_address_list": [{"name": "192.0.2.3"}, {"name": "192.0.2.1"}]}),
            ],
        ),
        ("schedule", one_of("sch", homes)),
        ("disabled", bools()),
        ("description", hostile()),
        ("tag", members(&["tag"], homes, "no-such-tag")[2..].to_vec()),
        ("source", members(ADDRESS_KINDS, homes, "10.0.0.0/8")),
        ("destination", members(ADDRESS_KINDS, homes, "example.com")),
        ("source_user", members(&["dug"], homes, "known-user")),
        ("service", members(&["svc", "sg"], homes, "service-https")),
        (
            "application",
            members(&["apg", "apf"], homes, "web-browsing"),
        ),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0x0bf0_0000_0000_0001),
    )
}

fn dos_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let h = homes[0];
    let base = json!({
        "from": {"zone": [(format!("zone-{h}"))]},
        "to": {"zone": [(format!("zone-{h}"))]},
        "source": ["any"],
        "destination": ["any"],
        "service": ["any"],
        "action": {"deny": {}},
        "protection": {}
    });
    let mut places = Vec::new();
    let mut protection = Vec::new();
    for home in homes {
        places.push(json!({"zone": ["untrust", (format!("zone-{home}"))]}));
        places.push(json!({"interface": [(format!("if-{home}"))]}));
        places.push(strs(&[&format!("zone-{home}")]));
        let profile = format!("dosp-{home}");
        protection.push(json!({"aggregate": {"profile": (profile.clone())}}));
        for criteria in ["source-ip-only", "destination-ip-only", "src-dest-ip-both"] {
            protection.push(json!({"classified": {
                "profile": (profile.clone()),
                "classification-criteria": {"address": criteria}
            }}));
        }
        protection.push(json!({
            "aggregate": {"profile": (profile.clone())},
            "classified": {"profile": (profile.clone())}
        }));
    }
    let factors: Vec<Factor> = vec![
        ("action", vec![json!({"allow": {}}), json!({"protect": {}})]),
        ("protection", protection),
        ("from", places.clone()),
        ("to", places),
        ("schedule", one_of("sch", homes)),
        ("log_setting", one_of("lfp", homes)),
        ("disabled", bools()),
        ("description", hostile()),
        ("tag", members(&["tag"], homes, "no-such-tag")[2..].to_vec()),
        ("source", members(ADDRESS_KINDS, homes, "10.0.0.0/8")),
        ("destination", members(ADDRESS_KINDS, homes, "example.com")),
        ("source_user", members(&["dug"], homes, "known-user")),
        ("service", members(&["svc", "sg"], homes, "service-https")),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0x0d05_0000_0000_0001),
    )
}

fn sdwan_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let h = homes[0];
    let base = json!({
        "from": ["any"],
        "to": ["any"],
        "source": ["any"],
        "source_user": ["any"],
        "destination": ["any"],
        "application": ["any"],
        "service": ["any"],
        "path_quality_profile": (format!("sdpq-{h}")),
        "action": {"traffic_distribution_profile": (format!("sdtd-{h}"))}
    });
    let factors: Vec<Factor> = vec![
        ("path_quality_profile", one_of("sdpq", homes)[1..].to_vec()),
        ("saas_quality_profile", one_of("sdsq", homes)),
        ("error_correction_profile", one_of("sdec", homes)),
        (
            "action.traffic_distribution_profile",
            one_of("sdtd", homes)[1..].to_vec(),
        ),
        ("disabled", bools()),
        ("negate_source", bools()),
        ("negate_destination", bools()),
        ("description", hostile()),
        ("tag", members(&["tag"], homes, "no-such-tag")[2..].to_vec()),
        ("from", members(&["zone"], homes, "trust")),
        ("to", members(&["zone"], homes, "untrust")),
        ("source", members(ADDRESS_KINDS, homes, "10.0.0.0/8")),
        ("destination", members(ADDRESS_KINDS, homes, "example.com")),
        ("source_user", members(&["dug"], homes, "known-user")),
        ("service", members(&["svc", "sg"], homes, "service-https")),
        (
            "application",
            members(&["apg", "apf"], homes, "web-browsing"),
        ),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0x5d0a_0000_0000_0001),
    )
}

fn packet_broker_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let h = homes[0];
    let base = json!({"action": {"packet_broker_profile": (format!("npbp-{h}"))}});
    let factors: Vec<Factor> = vec![
        (
            "action.packet_broker_profile",
            one_of("npbp", homes)[1..].to_vec(),
        ),
        ("traffic_type.non_tls", bools()),
        ("traffic_type.tls_encrypted", bools()),
        ("traffic_type.tls_decrypted", bools()),
        ("group_tag", one_of("tag", homes)),
        ("disabled", bools()),
        ("negate_source", bools()),
        ("negate_destination", bools()),
        ("description", hostile()),
        ("tag", members(&["tag"], homes, "no-such-tag")[2..].to_vec()),
        ("from", members(&["zone"], homes, "trust")),
        ("to", members(&["zone"], homes, "untrust")),
        ("source", members(ADDRESS_KINDS, homes, "10.0.0.0/8")),
        ("destination", members(ADDRESS_KINDS, homes, "example.com")),
        ("source_user", members(&["dug"], homes, "known-user")),
        ("service", members(&["svc", "sg"], homes, "service-https")),
        (
            "application",
            members(&["apg", "apf"], homes, "web-browsing"),
        ),
        ("source_hip", members(&["hip"], homes, "no-hip")),
        ("destination_hip", members(&["hip"], homes, "no-hip")),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0x0b0c_0000_0000_0001),
    )
}

type Rules = fn(&str, &[&str], usize) -> Vec<Value>;

/// A tenant that holds the variants of one rulebase: in both rulebases of
/// `Mid`, and a few in `All`, in `Leaf`, and in the snippet. In a
/// rulebase the API can move rules in, the marker of the snippet sits in
/// the middle of the rules of `Mid`; in any other it sits above them,
/// because a created rule lands below the marker and cannot be moved.
fn rulebase_world(collection: &'static str, rules: Rules, combos: usize) -> Sim {
    let sim = world();
    let (_, c) = client::collection_named(collection).unwrap();
    if !c.is_movable() {
        sim.attach("Mid", SNIPPET);
    }
    let post = format!("{collection}-post");
    let all = rules("mid", HOMES, combos);
    for (i, rule) in all.iter().enumerate() {
        if c.is_movable() && i == all.len() / 2 {
            sim.attach("Mid", SNIPPET);
        }
        let to = if i % 7 == 6 {
            post.as_str()
        } else {
            collection
        };
        sim.seed(to, Home::folder("Mid"), rule);
    }
    for rule in rules("up", &["inh"], 2).iter().step_by(9) {
        sim.seed(collection, Home::folder("All"), rule);
    }
    for rule in rules("low", HOMES, 2).iter().step_by(9) {
        sim.seed(collection, Home::folder("Leaf"), rule);
    }
    for rule in rules("snp", &["snp"], 2).iter().step_by(9) {
        sim.seed(collection, Home::snippet(SNIPPET), rule);
    }
    sim
}

macro_rules! rulebase_tests {
    ($module:ident, $collection:literal, $rules:ident) => {
        mod $module {
            use super::*;

            #[test]
            fn export_and_diff() {
                check_reads(
                    stringify!($module),
                    &rulebase_world($collection, $rules, 12),
                );
            }

            #[test]
            fn import_and_delete() {
                let sim = rulebase_world($collection, $rules, 12);
                let movable = client::collection_named($collection)
                    .unwrap()
                    .1
                    .is_movable();
                let allow = Allow {
                    notes: Vec::new(),
                    scrambled: match movable {
                        true => Vec::new(),
                        false => vec!["the API has no working move request for this rulebase"],
                    },
                };
                check_import(stringify!($module), &sim, &allow);
            }

            #[test]
            fn delete_checks() {
                check_deletes(stringify!($module), &rulebase_world($collection, $rules, 0));
            }
        }
    };
}

rulebase_tests!(security, "security-rules", security_rules);
rulebase_tests!(decryption, "decryption-rules", decryption_rules);
rulebase_tests!(authentication, "authentication-rules", authentication_rules);
rulebase_tests!(app_override, "app-override-rules", app_override_rules);
rulebase_tests!(qos, "qos-policy-rules", qos_rules);
rulebase_tests!(nat, "nat-rules", nat_rules);
rulebase_tests!(pbf, "pbf-rules", pbf_rules);
rulebase_tests!(dos_protection, "dos-protection-rules", dos_rules);
rulebase_tests!(sdwan, "sdwan-rules", sdwan_rules);
rulebase_tests!(
    packet_broker,
    "network_packet_broker_rules",
    packet_broker_rules
);

/// Web security rules (the kind a post rulebase of Prisma Access holds),
/// with an `action`, so each is a full rule and no stub.
fn web_security_rules(prefix: &str, homes: &[&str], combos: usize) -> Vec<Value> {
    let base = json!({
        "action": "allow",
        "policy_type": "Internet",
        "from": ["any"],
        "to": ["any"],
        "source": ["any"],
        "source_user": ["any"]
    });
    let entries = |kinds: &[&str], literal: &str, key: &str, value: &str| -> Vec<Value> {
        let mut found = vec![json!([{"name": literal}])];
        let mut all = Vec::new();
        for kind in kinds {
            for home in homes {
                let name = format!("{kind}-{home}");
                let mut entry = Map::new();
                entry.insert("name".to_string(), Value::from(name.as_str()));
                entry.insert(key.to_string(), Value::from(value));
                found.push(Value::Array(vec![Value::from(entry.clone())]));
                all.push(Value::from(entry));
            }
        }
        all.reverse();
        all.push(json!({"name": literal}));
        found.push(Value::Array(all));
        found
    };
    let factors: Vec<Factor> = vec![
        (
            "block_url_category",
            members(&["urlc", "edl"], homes, "malware"),
        ),
        (
            "allow_url_category",
            entries(&["urlc", "edl"], "news", "decryption", "enabled"),
        ),
        (
            "block_web_application",
            members(&["apg", "apf"], homes, "web-browsing"),
        ),
        (
            "allow_web_application",
            entries(&["apg", "apf"], "ssl", "type", "group"),
        ),
        ("disabled", bools()),
        ("description", hostile()),
    ];
    variants(
        prefix,
        &base,
        &factors,
        combos,
        &mut Rng(0x0eb0_0000_0000_0001),
    )
}

rulebase_tests!(web_security, "security-rules", web_security_rules);

// ---------------------------------------------------------------------
// Rule order
// ---------------------------------------------------------------------

fn permutations(items: &[&'static str]) -> Vec<Vec<&'static str>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut found = Vec::new();
    for (i, first) in items.iter().enumerate() {
        let mut rest = items.to_vec();
        rest.remove(i);
        for mut tail in permutations(&rest) {
            tail.insert(0, first);
            found.push(tail);
        }
    }
    found
}

/// The marker of the snippet in a list of rule names.
const MARKER: &str = SNIPPET;

/// A tenant whose folder `Mid` holds the rules `order` in one rulebase,
/// with the snippet attached at the place of `MARKER` when that is in the
/// list. `All` and `Leaf` hold one rule each, so the listing of `Leaf` has
/// three blocks.
fn ordered_world(collection: &'static str, base: &Value, order: &[&str]) -> Sim {
    let sim = Sim::new(&[("All", ""), ("Mid", "All"), ("Leaf", "Mid")]);
    sim.add_snippet(SNIPPET);
    sim.seed(collection, Home::folder("All"), &named(base, "up"));
    for name in order {
        match *name == MARKER {
            true => sim.attach("Mid", SNIPPET),
            false => sim.seed(collection, Home::folder("Mid"), &named(base, name)),
        }
    }
    sim.seed(collection, Home::folder("Leaf"), &named(base, "low"));
    sim
}

/// Imports the rule order `wanted` into a tenant that holds `present`,
/// and checks what the tenant holds afterwards. A rulebase the API moves
/// rules in must end in the wanted order with no note. In any other no
/// move is planned, a created rule lands below the rules of its folder,
/// and the plan has a note exactly when that is not the wanted order.
fn reorder(
    collection: &'static str,
    base: &Value,
    present: &[&'static str],
    wanted: &[&'static str],
) {
    let (_, c) = client::collection_named(collection).unwrap();
    let names = [
        collection.to_string(),
        c.other_rulebase().unwrap().name.to_string(),
    ];
    let reading = Wanted {
        collections: client::select_collections(&names).unwrap(),
        tenant_level: false,
        snippets: None,
        tenant_with_folders: false,
        only_snippets: Vec::new(),
        parents: std::collections::BTreeMap::new(),
        exact_folders: false,
        predefined: true,
    };
    let source = ordered_world(collection, base, wanted);
    let target = ordered_world(collection, base, present);
    let case = format!("{collection}: {present:?} to {wanted:?}");
    let read = |sim: &Sim, purpose: Purpose| {
        export::pull(&mut sim.client(), TSG, &[], &reading, purpose)
            .unwrap_or_else(|e| panic!("{case}: {e:?}"))
    };
    let held = read(&source, Purpose::Export { previous: None });
    let plan_for = |sim: &Sim| {
        let snap = Snapshot::pulled("snap", copy_of(&held.manifest, &held.files));
        let mut live = read(sim, Purpose::Import);
        let ids = std::mem::take(&mut live.ids);
        let tree = std::mem::take(&mut live.tree);
        let live = Snapshot::pulled("tenant:x", live);
        import::plan_in(&live, &snap, &ids, &tree, Some(&reading.collections))
            .unwrap_or_else(|e| panic!("{case}: {e:?}"))
    };
    let plan = plan_for(&target);
    let applied = import::execute(&plan, &mut target.client(), &mut Vec::new());
    assert!(
        applied.failure.is_none(),
        "{case}: {:?}\n{}",
        applied.failure,
        import::render(&plan)
    );
    check_writes(&target);
    let home = Home::folder("Mid");
    let (after, goal) = (
        target.order(collection, &home),
        source.order(collection, &home),
    );
    let moves = plan
        .ops
        .iter()
        .filter(|op| matches!(op, Op::Move { .. }))
        .count();
    if c.is_movable() {
        assert_eq!(after, goal, "{case}\n{}", import::render(&plan));
        assert!(plan.notes.is_empty(), "{case}: {:?}", plan.notes);
        assert!(moves <= wanted.len(), "{case}: {moves} moves");
        let again = plan_for(&target);
        assert!(
            again.ops.is_empty() && again.notes.is_empty(),
            "{case}: {}",
            import::render(&again)
        );
    } else {
        // Without a move request the rules that are in the way are
        // deleted and created again. Only where that cannot give the
        // order (a marker between the rules) the order is left, with a
        // note.
        assert_eq!(moves, 0, "{case}");
        let left = |n: &String| n.contains("the order is left as it is");
        assert_eq!(
            plan.notes.iter().any(left),
            after != goal,
            "{case}: the tenant holds {after:?}; notes {:?}",
            plan.notes
        );
        assert!(plan.notes.iter().all(left), "{case}: {:?}", plan.notes);
        // Where the order is left, no rule is deleted for it, and where it
        // is reached, no more rules are sent again than the tenant held.
        let deletes = plan
            .ops
            .iter()
            .filter(|op| matches!(op, Op::Delete { .. }))
            .count();
        if after != goal {
            assert_eq!(deletes, 0, "{case}\n{}", import::render(&plan));
        }
        assert!(deletes <= present.len(), "{case}: {deletes} deletes");
        if after == goal {
            let second = plan_for(&target);
            assert!(
                second.ops.is_empty() && second.notes.is_empty(),
                "{case}: {}",
                import::render(&second)
            );
        }
    }
}

/// Review of item 64: the plan for `present` to `wanted` in `Mid`, applied
/// to the model tenant. Gives the plan, the order the tenant holds
/// afterwards, and the order wanted.
fn rev64_applied(
    collection: &'static str,
    base: &Value,
    present: &[&'static str],
    wanted: &[&'static str],
) -> (import::Plan, Vec<String>, Vec<String>, Vec<String>) {
    let (_, c) = client::collection_named(collection).unwrap();
    let names = [
        collection.to_string(),
        c.other_rulebase().unwrap().name.to_string(),
    ];
    let reading = Wanted {
        collections: client::select_collections(&names).unwrap(),
        tenant_level: false,
        snippets: None,
        tenant_with_folders: false,
        only_snippets: Vec::new(),
        parents: std::collections::BTreeMap::new(),
        exact_folders: false,
        predefined: true,
    };
    let source = ordered_world(collection, base, wanted);
    let target = ordered_world(collection, base, present);
    let held = export::pull(
        &mut source.client(),
        TSG,
        &[],
        &reading,
        Purpose::Export { previous: None },
    )
    .unwrap();
    let snap = Snapshot::pulled("snap", copy_of(&held.manifest, &held.files));
    let mut live = export::pull(&mut target.client(), TSG, &[], &reading, Purpose::Import).unwrap();
    let ids = std::mem::take(&mut live.ids);
    let tree = std::mem::take(&mut live.tree);
    let live = Snapshot::pulled("tenant:x", live);
    let plan = import::plan_in(&live, &snap, &ids, &tree, Some(&reading.collections)).unwrap();
    let home = Home::folder("Mid");
    let before = target.order(collection, &home);
    let applied = import::execute(&plan, &mut target.client(), &mut Vec::new());
    assert!(applied.failure.is_none(), "{:?}", applied.failure);
    (
        plan,
        before,
        target.order(collection, &home),
        source.order(collection, &home),
    )
}

/// Review of item 64. Where deleting and creating rules again cannot give
/// the snapshot's order (the marker of a snippet is in the way), the plan
/// says that the order is left as it is. It must then leave the rules
/// alone: a rule that is deleted and created again lands below the marker,
/// so it is evaluated after the rules of the snippet where it was
/// evaluated before them, and the order the user asked for is still not
/// there.
#[test]
fn rev64_bug_an_order_that_is_left_as_it_is_deletes_no_rule() {
    let base = nat_rules("r", &["inh"], 0).remove(0);
    let (plan, before, after, goal) =
        rev64_applied("nat-rules", &base, &["a", "b", MARKER], &["b", "a", MARKER]);
    assert_ne!(after, goal, "the marker cannot be passed");
    assert!(
        plan.notes
            .iter()
            .any(|n| n.contains("the order is left as it is")),
        "{:?}",
        plan.notes
    );
    let deletes = plan
        .ops
        .iter()
        .filter(|op| matches!(op, Op::Delete { .. }))
        .count();
    assert_eq!(
        (deletes, &after),
        (0, &before),
        "the plan says the order is left as it is, and it deleted and created rules: the \
         tenant held {before:?}, holds {after:?}, and {goal:?} was wanted\n{}",
        import::render(&plan)
    );
}

/// Every order of the rules `rules` against every order of them, and
/// against every order of them without `b`, which the import then
/// creates.
fn reorder_all(collection: &'static str, base: &Value, rules: &[&'static str]) {
    let fewer: Vec<&'static str> = rules.iter().copied().filter(|r| *r != "b").collect();
    for wanted in permutations(rules) {
        for present in permutations(rules) {
            reorder(collection, base, &present, &wanted);
        }
        for present in permutations(&fewer) {
            reorder(collection, base, &present, &wanted);
        }
    }
}

macro_rules! order_tests {
    ($module:ident, $collection:literal, $rules:ident) => {
        mod $module {
            use super::*;

            fn base() -> Value {
                $rules("r", &["inh"], 0).remove(0)
            }

            #[test]
            fn three_rules() {
                reorder_all($collection, &base(), &["a", "b", "c"]);
            }

            #[test]
            fn three_rules_in_the_post_rulebase() {
                reorder_all(concat!($collection, "-post"), &base(), &["a", "b", "c"]);
            }
        }
    };
}

order_tests!(security_order, "security-rules", security_rules);
order_tests!(decryption_order, "decryption-rules", decryption_rules);
order_tests!(
    authentication_order,
    "authentication-rules",
    authentication_rules
);
order_tests!(app_override_order, "app-override-rules", app_override_rules);
order_tests!(qos_order, "qos-policy-rules", qos_rules);
order_tests!(nat_order, "nat-rules", nat_rules);
order_tests!(pbf_order, "pbf-rules", pbf_rules);
order_tests!(dos_protection_order, "dos-protection-rules", dos_rules);
order_tests!(sdwan_order, "sdwan-rules", sdwan_rules);
order_tests!(
    packet_broker_order,
    "network_packet_broker_rules",
    packet_broker_rules
);

/// The marker of a snippet between the rules, for two rulebases the API
/// moves rules in and two it does not: the planner asks only whether a
/// rulebase has a move request, so the others add nothing.
#[test]
fn three_rules_and_a_marker_in_every_order() {
    let cases: [(&'static str, Rules); 4] = [
        ("security-rules", security_rules),
        ("decryption-rules", decryption_rules),
        ("nat-rules", nat_rules),
        ("dos-protection-rules", dos_rules),
    ];
    std::thread::scope(|scope| {
        for (collection, rules) in cases {
            scope.spawn(move || {
                let base = rules("r", &["inh"], 0).remove(0);
                reorder_all(collection, &base, &["a", "b", "c", MARKER]);
            });
        }
    });
}

#[test]
fn four_rules_in_every_order() {
    let base = authentication_rules("r", &["inh"], 0).remove(0);
    reorder_all("authentication-rules", &base, &["a", "b", "c", "d"]);
}

// ---------------------------------------------------------------------
// Objects
// ---------------------------------------------------------------------

/// As `variants`, with further base values: each is a variant of its
/// own, and the factors apply to the first.
fn kinds(prefix: &str, bases: Vec<Value>, factors: &[Factor], rng: &mut Rng) -> Vec<Value> {
    let mut found = variants(prefix, &bases[0], factors, 4, rng);
    for base in &bases[1..] {
        found.push(named(base, &format!("{prefix}-{:03}", found.len())));
    }
    found
}

fn numbers() -> Vec<Value> {
    [
        "0",
        "1",
        "-1",
        "65535",
        "4294967296",
        "18446744073709551616",
        "1.5",
        "-0.0",
        "1e5",
        "1E+2",
        "1.5e+5",
        "2.50",
    ]
    .iter()
    .map(|n| crate::json::parse(n).unwrap())
    .collect()
}

/// Variants of every kind of object a rule can name, for the folder
/// `Mid`. Each names only pool objects.
fn object_variants() -> Vec<(&'static str, Value)> {
    let homes = HOMES;
    let rng = &mut Rng(0x0b1e_0000_0000_0001);
    let tags = members(&["mtag"], homes, "no-such-tag")[2..].to_vec();
    // Every kind gets four of the hostile strings, each kind others.
    let mut turn = 0;
    let mut some_hostile = || -> Vec<Value> {
        turn += 4;
        (0..4)
            .map(|i| Value::from(HOSTILE[(turn + i) % HOSTILE.len()]))
            .collect()
    };
    let mut found: Vec<(&'static str, Value)> = Vec::new();
    let mut add = |collection: &'static str, values: Vec<Value>| {
        found.extend(values.into_iter().map(|v| (collection, v)));
    };
    add(
        "tags",
        kinds(
            "tagv",
            vec![json!({})],
            &[
                (
                    "color",
                    texts(&[
                        "Red",
                        "Light Green",
                        "Blue Gray",
                        "Olive",
                        "Azure Blue",
                        "color1",
                    ]),
                ),
                ("comments", hostile()),
            ],
            rng,
        ),
    );
    add(
        "addresses",
        kinds(
            "addrv",
            vec![
                json!({"ip_netmask": "192.0.2.0/24"}),
                json!({"ip_netmask": "2001:db8::/32"}),
                json!({"ip_netmask": "192.0.2.7"}),
                json!({"ip_range": "192.0.2.1-192.0.2.9"}),
                json!({"ip_wildcard": "10.0.0.0/0.0.255.0"}),
                json!({"fqdn": "host.example.com"}),
                json!({"fqdn": "$a-variable"}),
            ],
            &[("description", some_hostile()), ("tag", tags.clone())],
            rng,
        ),
    );
    add(
        "address-groups",
        kinds(
            "agv",
            vec![
                json!({"static": ["maddr-loc"]}),
                json!({"static": ["maddr-snp", "maddr-inh", "ag-loc", "maddr-loc"]}),
                json!({"dynamic": {"filter": "'mtag-loc' and 'mtag-inh' or not 'x'"}}),
            ],
            &[("description", some_hostile()), ("tag", tags.clone())],
            rng,
        ),
    );
    add(
        "services",
        kinds(
            "svcv",
            vec![
                json!({"protocol": {"tcp": {"port": "80"}}}),
                json!({"protocol": {"udp": {"port": "53"}}}),
                json!({"protocol": {"udp": {"port": "53,123", "source_port": "1024-65535", "override": {"timeout": 30}}}}),
            ],
            &[
                (
                    "protocol.tcp.port",
                    texts(&["80,443", "1-1024", "0-65535", "8080,8443,9000-9010"]),
                ),
                ("protocol.tcp.source_port", texts(&["1024-65535", "500"])),
                ("protocol.tcp.override.timeout", numbers()),
                (
                    "protocol.tcp.override.halfclose_timeout",
                    numbers()[..4].to_vec(),
                ),
                (
                    "protocol.tcp.override.timewait_timeout",
                    numbers()[..4].to_vec(),
                ),
                ("description", some_hostile()),
                ("tag", tags.clone()),
            ],
            rng,
        ),
    );
    add(
        "service-groups",
        kinds(
            "sgv",
            vec![
                json!({"members": ["msvc-loc"]}),
                json!({"members": ["msvc-snp", "sg-inh", "msvc-loc", "service-http"]}),
            ],
            &[("tag", tags.clone())],
            rng,
        ),
    );
    add(
        "schedules",
        kinds(
            "schv",
            vec![
                json!({"schedule_type": {"recurring": {"daily": ["08:00-17:00"]}}}),
                json!({"schedule_type": {"recurring": {"daily": ["18:00-23:59", "00:00-06:00"]}}}),
                json!({"schedule_type": {"recurring": {"weekly": {
                    "monday": ["08:00-12:00", "13:00-17:00"],
                    "sunday": ["00:00-23:59"],
                    "friday": []
                }}}}),
                json!({"schedule_type": {"non_recurring": ["2026/12/24@00:00-2026/12/26@23:59"]}}),
                json!({"schedule_type": {"non_recurring": ["2027/01/01@00:00-2027/01/01@12:00", "2026/01/01@00:00-2026/01/01@12:00"]}}),
            ],
            &[],
            rng,
        ),
    );
    add(
        "application-filters",
        kinds(
            "apfv",
            vec![json!({"risk": [3]})],
            &[
                ("risk", vec![json!([1]), json!([5, 1, 3])]),
                (
                    "category",
                    vec![strs(&["networking"]), strs(&["saas", "collaboration"])],
                ),
                ("subcategory", vec![strs(&["email"])]),
                ("technology", vec![strs(&["peer-to-peer", "browser-based"])]),
                ("saas_certifications", vec![strs(&["soc1"])]),
                ("saas_risk", vec![strs(&["ip-based-restrictions"])]),
                ("exclude", vec![strs(&["ssl", "dns"])]),
                (
                    "tagging",
                    vec![json!({"no_tag": true}), json!({"tag": ["Web App"]})],
                ),
                ("evasive", bools()),
                ("excessive_bandwidth_use", bools()),
                ("used_by_malware", bools()),
                ("transfers_files", bools()),
                ("has_known_vulnerabilities", bools()),
                ("tunnels_other_apps", bools()),
                ("prone_to_misuse", bools()),
                ("pervasive", bools()),
                ("is_saas", bools()),
                ("new_appid", bools()),
            ],
            rng,
        ),
    );
    add(
        "application-groups",
        kinds(
            "apgv",
            vec![
                json!({"members": ["ssl"]}),
                json!({"members": ["web-browsing", "mapf-loc", "apg-inh", "mapf-snp", "dns"]}),
            ],
            &[],
            rng,
        ),
    );
    add(
        "url-categories",
        kinds(
            "urlcv",
            vec![
                json!({"type": "URL List", "list": ["example.com/"]}),
                json!({"type": "URL List", "list": ["*.example.org/", "example.com/path?x=1#frag", "^.example.net"]}),
                json!({"type": "URL List", "list": []}),
                json!({"type": "Category Match", "list": ["news", "high-risk"]}),
                json!({"list": ["no-type.example/"]}),
            ],
            &[("description", some_hostile())],
            rng,
        ),
    );
    let recurring = vec![
        json!({"five_minute": {}}),
        json!({"hourly": {}}),
        json!({"daily": {"at": "03"}}),
        json!({"weekly": {"day_of_week": "sunday", "at": "00"}}),
        json!({"monthly": {"day_of_month": 31, "at": "23"}}),
    ];
    let mut lists = kinds(
        "edlv",
        vec![
            json!({"type": {"ip": {"url": "https://lists.example/ip.txt", "recurring": {"hourly": {}}}}}),
            json!({"type": {"predefined_ip": {"url": "panw-bulletproof-ip-list"}}}),
            json!({"type": {"predefined_url": {"url": "panw-auth-portal-exclude-list", "exception_list": ["b", "a"]}}}),
            json!({"type": {"domain": {
                "url": "https://lists.example/d.txt",
                "recurring": {"daily": {"at": "01"}},
                "expand_domain": true
            }}}),
            json!({"type": {"url": {"url": "http://lists.example/u.txt", "recurring": {"five_minute": {}}}}}),
            json!({"type": {"imsi": {"url": "https://lists.example/imsi", "recurring": {"hourly": {}}}}}),
            json!({"type": {"imei": {"url": "https://lists.example/imei", "recurring": {"hourly": {}}}}}),
        ],
        &[
            ("type.ip.recurring", recurring),
            (
                "type.ip.certificate_profile",
                one_of("cp", homes)[1..].to_vec(),
            ),
            ("type.ip.description", some_hostile()),
            (
                "type.ip.exception_list",
                vec![strs(&["192.0.2.9", "192.0.2.1"])],
            ),
        ],
        rng,
    );
    lists.push(json!({
        "name": "edlv-secret",
        "type": {"ip": {
            "url": "https://lists.example/private.txt",
            "recurring": {"hourly": {}},
            "certificate_profile": "cp-loc",
            "auth": {"username": "reader", "password": "example-secret-value"}
        }}
    }));
    add("external-dynamic-lists", lists);
    add(
        "hip-objects",
        kinds(
            "hipov",
            vec![
                json!({"host_info": {"criteria": {"os": {"contains": {"Microsoft": "All"}}}}}),
                json!({"host_info": {"criteria": {"domain": {"is": "example.com"}, "managed": true}}}),
                json!({"disk_encryption": {"criteria": {"is_installed": true, "encrypted_locations": [
                    {"name": "C:", "encryption_state": {"is": "encrypted"}}
                ]}, "vendor": [{"name": "Microsoft Corporation", "product": ["BitLocker Drive Encryption"]}]}}),
                json!({"patch_management": {"criteria": {"missing_patches": {"check": "has-any", "severity": 3}}}}),
                json!({"custom_checks": {"criteria": {"registry_key": [
                    {"name": "HKLM\\Software\\Example", "negate": false, "registry_value": [{"name": "v", "value_data": "1"}]}
                ]}}}),
                Value::from(Map::from([(
                    "x".repeat(1025),
                    Value::from("a key of 1,025 characters"),
                )])),
            ],
            &[("description", some_hostile())],
            rng,
        ),
    );
    add(
        "hip-profiles",
        kinds(
            "hipv",
            vec![
                json!({"match": "'hipo-loc'"}),
                json!({"match": "\"hipo-loc\" and not ('hipo-inh' or 'hipo-snp')"}),
            ],
            &[("description", some_hostile())],
            rng,
        ),
    );
    add(
        "regions",
        kinds(
            "regv",
            vec![
                json!({"address": ["198.51.100.0/24"]}),
                json!({"address": ["203.0.113.9", "198.51.100.1-198.51.100.9"], "geo_location": {"latitude": (crate::json::parse("37.5").unwrap()), "longitude": (crate::json::parse("-122.25").unwrap())}}),
                json!({"geo_location": {"latitude": 0, "longitude": 0}}),
            ],
            &[
                ("geo_location.latitude", numbers()),
                ("geo_location.longitude", numbers()),
            ],
            rng,
        ),
    );
    add(
        "dynamic-user-groups",
        kinds(
            "dugv",
            vec![
                json!({"filter": "'mtag-loc'"}),
                json!({"filter": "'mtag-inh' and 'mtag-snp'"}),
            ],
            &[("description", some_hostile()), ("tag", tags.clone())],
            rng,
        ),
    );
    let log_types = [
        "traffic",
        "threat",
        "wildfire",
        "url",
        "data",
        "tunnel",
        "auth",
        "decryption",
        "dns-security",
        "gtp",
        "sctp",
    ];
    let mut matches: Vec<Value> = log_types
        .iter()
        .map(|t| json!([{"name": (format!("m-{t}")), "log_type": (*t), "filter": "All Logs"}]))
        .collect();
    for home in homes {
        matches.push(json!([{
            "name": "to servers",
            "log_type": "traffic",
            "filter": "(addr.src in 10.0.0.0/8) and (action eq deny)",
            "action_desc": "a description",
            "send_syslog": [(format!("syslog-{home}"))],
            "send_http": [(format!("http-{home}"))],
            "send_snmptrap": ["no-such-profile"],
            "send_email": ["no-such-profile"]
        }]));
    }
    matches.push(json!([
        {"name": "b", "log_type": "url", "filter": "All Logs", "send_syslog": ["syslog-snp", "syslog-loc"]},
        {"name": "a", "log_type": "threat", "filter": "All Logs", "send_http": ["http-inh", "http-loc"]}
    ]));
    add(
        "log-forwarding-profiles",
        kinds(
            "lfpv",
            vec![
                json!({"match_list": [{"name": "all", "log_type": "traffic", "filter": "All Logs"}]}),
            ],
            &[("match_list", matches), ("description", some_hostile())],
            rng,
        ),
    );
    add(
        "zones",
        kinds(
            "zonev",
            vec![
                json!({"network": {"layer3": []}}),
                json!({"network": {"layer3": ["ethernet1/2", "ethernet1/1"]}}),
                json!({"network": {"layer2": ["ethernet1/3"]}}),
                json!({"network": {"virtual_wire": ["ethernet1/4"]}}),
                json!({"network": {"tap": ["ethernet1/5"]}}),
                json!({"network": {"tunnel": {}}}),
                json!({"network": {"external": ["vsys2"]}}),
            ],
            &[
                ("network.zone_protection_profile", one_of("zpp", homes)),
                ("network.log_setting", one_of("lfp", homes)),
                ("network.enable_packet_buffer_protection", bools()),
                ("enable_user_identification", bools()),
                ("enable_device_identification", bools()),
                (
                    "user_acl",
                    vec![json!({"include_list": ["b", "a"], "exclude_list": ["c"]})],
                ),
                (
                    "device_acl",
                    vec![json!({"include_list": ["any"], "exclude_list": []})],
                ),
            ],
            rng,
        ),
    );
    let profile = |kind: &str| -> Vec<Value> {
        let mut found = vec![Value::Null];
        for home in homes {
            found.push(strs(&[&format!("{kind}-{home}")]));
        }
        found
    };
    add(
        "profile-groups",
        kinds(
            "pgv",
            vec![json!({})],
            &[
                ("spyware", profile("as")),
                ("vulnerability", profile("vp")),
                ("virus_and_wildfire_analysis", profile("wf")),
                ("dns_security", profile("dns")),
                ("file_blocking", profile("fb")),
                ("url_filtering", profile("ua")),
                ("saas_security", vec![strs(&["a-saas-profile"])]),
                ("ai_security", vec![strs(&["an-ai-profile"])]),
            ],
            rng,
        ),
    );
    let categories = members(&["murlc"], homes, "news");
    add(
        "url-access-profiles",
        kinds(
            "uav",
            vec![json!({})],
            &[
                ("alert", categories.clone()),
                ("allow", categories.clone()),
                ("block", categories.clone()),
                ("continue", categories.clone()),
                ("redirect", categories.clone()),
                ("credential_enforcement.alert", categories.clone()),
                ("credential_enforcement.allow", categories.clone()),
                ("credential_enforcement.block", categories.clone()),
                ("credential_enforcement.continue", categories.clone()),
                (
                    "credential_enforcement.log_severity",
                    texts(&["medium", "high"]),
                ),
                (
                    "credential_enforcement.mode",
                    vec![
                        json!({"disabled": {}}),
                        json!({"ip_user": {}}),
                        json!({"group_mapping": "a-group"}),
                    ],
                ),
                ("cloud_inline_cat", bools()),
                ("local_inline_cat", bools()),
                ("log_container_page_only", bools()),
                ("log_http_hdr_referer", bools()),
                ("safe_search_enforcement", bools()),
                ("mlav_category_exception", vec![strs(&["b", "a"])]),
                ("description", some_hostile()),
            ],
            rng,
        ),
    );
    for (collection, prefix) in [
        ("anti-spyware-profiles", "asv"),
        ("vulnerability-protection-profiles", "vpv"),
        ("wildfire-anti-virus-profiles", "wfv"),
        ("dns-security-profiles", "dnsv"),
        ("file-blocking-profiles", "fbv"),
        ("dos-protection-profiles", "dospv"),
    ] {
        let rules = vec![
            json!([{"name": "r1", "severity": ["critical", "high"], "action": {"alert": {}}, "packet_capture": "disable"}]),
            json!([
                {"name": "z", "severity": ["any"], "action": {"reset_both": {}}},
                {"name": "a", "severity": ["low"], "action": {"block_ip": {"track_by": "source", "duration": 300}}}
            ]),
        ];
        add(
            collection,
            kinds(
                prefix,
                vec![json!({})],
                &[("description", some_hostile()), ("rules", rules)],
                rng,
            ),
        );
    }
    found
}

fn objects_world() -> Sim {
    let sim = world();
    sim.attach("Mid", SNIPPET);
    for (collection, value) in object_variants() {
        sim.seed(collection, Home::folder("Mid"), &value);
    }
    sim
}

mod objects {
    use super::*;

    #[test]
    fn export_and_diff() {
        check_reads("objects", &objects_world());
    }

    #[test]
    fn import_and_delete() {
        let allow = Allow {
            notes: vec!["edlv-secret: it holds a secret"],
            scrambled: vec!["edlv-secret: it holds a secret"],
        };
        check_import("objects", &objects_world(), &allow);
    }

    #[test]
    fn delete_checks() {
        let variant = |_: &Collection, name: &str| {
            name.split('-')
                .next()
                .is_some_and(|kind| kind.ends_with('v'))
        };
        check_deletes_of("objects", &objects_world(), &variant);
    }
}

// ---------------------------------------------------------------------
// Places
// ---------------------------------------------------------------------

/// What the note about a rule that changes its rulebase says. The rule is
/// planned, so such a note leaves nothing out.
const CHANGES_RULEBASE: &str = "is deleted before it is created here";

/// Imports the export of `source` into `target` and gives the run.
fn carry(name: &str, source: &Sim, target: &Sim) -> Imported {
    let dir = Scratch::new(&format!("permute-{name}"));
    export_to(source, &dir);
    let run = import_into(target, &dir, true);
    if run.result.is_err() {
        failed(name, "the import failed", &run);
    }
    check_writes(target);
    if run.notes().iter().all(|n| n.contains(CHANGES_RULEBASE)) {
        let text = diff_of(&dir, target);
        assert!(
            text.ends_with("\nno differences\n"),
            "{name}: after the import: {}",
            brief(&text)
        );
    }
    run
}

mod places {
    use super::*;

    /// A tenant that has only the root folder gets the snippet, the
    /// folders, and everything in them. Where the marker of the snippet
    /// sits between the rules of a new folder, the first run leaves the
    /// order with a note, because it moves no rule in a folder it
    /// creates, and a second run puts the rules in place.
    #[test]
    fn a_bare_tenant_gets_the_folders_the_snippet_and_the_config() {
        let order = "the order of the rules differs in a way the planned moves do not change";
        for (collection, rules, noted) in [
            (
                "security-rules",
                security_rules as Rules,
                vec!["? Mid/security-rules", "? Leaf/security-rules"],
            ),
            ("nat-rules", nat_rules as Rules, Vec::new()),
        ] {
            let sim = rulebase_world(collection, rules, 0);
            let target = sim.bare();
            let run = carry(&format!("bare-{collection}"), &sim, &target);
            let places: Vec<&str> = run
                .notes()
                .iter()
                .map(|n| n.split(':').next().unwrap())
                .collect();
            assert_eq!(places, noted, "{collection}: {:#?}", run.notes());
            assert!(
                run.notes().iter().all(|n| n.contains(order)),
                "{:#?}",
                run.notes()
            );
            let again = carry(&format!("bare-{collection}-again"), &sim, &target);
            assert!(
                again.notes().is_empty(),
                "{collection}: {:#?}",
                again.notes()
            );
            assert_eq!(
                again.summary().contains("0 to create, 0 to update"),
                !noted.is_empty(),
                "{}",
                again.summary()
            );
        }
    }

    fn tiny() -> Sim {
        let sim = Sim::new(&[
            ("All", ""),
            ("Mid", "All"),
            ("Leaf", "Mid"),
            ("Side", "All"),
        ]);
        sim.add_snippet(SNIPPET);
        sim
    }

    fn rule(name: &str, source: &[&str]) -> Value {
        let base = security_rules("r", &["inh"], 0).remove(0);
        named(&with(&base, "source", strs(source)), name)
    }

    fn addr(name: &str) -> Value {
        json!({"name": name, "fqdn": "host.example"})
    }

    fn put(sim: &Sim, collection: &str, home: Home, value: Value) {
        sim.know([value["name"].as_str().unwrap().to_string()]);
        sim.seed(collection, home, &value);
    }

    /// The lines of a plan that name an operation, without the header.
    fn ops(run: &Imported) -> Vec<String> {
        run.out
            .lines()
            .filter(|l| {
                ["create ", "update ", "move ", "delete "]
                    .iter()
                    .any(|s| l.starts_with(s))
            })
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect()
    }

    fn mid() -> Home {
        Home::folder("Mid")
    }

    /// An object that moves between a folder, the folder above it, and a
    /// snippet attached to it is created in the new place before the old
    /// one is deleted, and the rule that names it stays as it is.
    #[test]
    fn an_object_that_changes_its_place_is_created_there_and_deleted_here() {
        let build = |home: Home| {
            let sim = tiny();
            sim.attach("Mid", SNIPPET);
            put(&sim, "addresses", home, addr("x"));
            sim.seed("security-rules", mid(), &rule("r", &["x"]));
            sim
        };
        let homes = [
            (Home::folder("All"), "All/addresses/x"),
            (mid(), "Mid/addresses/x"),
            (Home::snippet(SNIPPET), "snippet snip/addresses/x"),
        ];
        for (to, created) in &homes {
            for (from, deleted) in homes.iter().filter(|(from, _)| from != to) {
                let run = carry("place-change", &build(to.clone()), &build(from.clone()));
                assert_eq!(
                    ops(&run),
                    [format!("create {created}"), format!("delete {deleted}")]
                );
                assert!(run.notes().is_empty(), "{:?}", run.notes());
            }
        }
    }

    #[test]
    fn a_rule_that_changes_its_folder_is_created_there_and_deleted_here() {
        let build = |folder: &str| {
            let sim = tiny();
            put(&sim, "addresses", mid(), addr("x"));
            sim.seed("security-rules", Home::folder(folder), &rule("r", &["x"]));
            sim
        };
        let run = carry("rule-down", &build("Leaf"), &build("Mid"));
        assert_eq!(
            ops(&run),
            [
                "create Leaf/security-rules/r",
                "move Leaf/security-rules/r: to the top of the folder's rules",
                "delete Mid/security-rules/r"
            ]
        );
        let run = carry("rule-up", &build("Mid"), &build("Leaf"));
        assert_eq!(ops(&run)[2], "delete Leaf/security-rules/r");
    }

    /// An address that becomes an address group of the same name. The
    /// model refuses the create while the address exists, as the lab
    /// tenant did, so the plan leaves both objects and says so.
    #[test]
    fn an_object_that_changes_between_address_and_group_is_left_with_a_note() {
        let before = tiny();
        put(&before, "addresses", mid(), addr("x"));
        before.seed("security-rules", mid(), &rule("r", &["x"]));
        let after = tiny();
        put(&after, "addresses", mid(), addr("y"));
        put(
            &after,
            "address-groups",
            mid(),
            json!({"name": "x", "static": ["y"]}),
        );
        after.seed("security-rules", mid(), &rule("r", &["x"]));
        let run = carry("kind", &after, &before);
        assert_eq!(ops(&run), ["create Mid/addresses/y"]);
        assert_eq!(run.notes().len(), 1, "{:#?}", run.notes());
        assert!(run.notes()[0].starts_with(
            "? Mid/address-groups/x: the tenant holds an object of this name in addresses"
        ));
    }

    /// Two virtual routers that name each other through a static route
    /// (seen live on 2026-12-15). The model refuses a create that names a
    /// router it does not hold and the delete of a router another one
    /// names, as the lab tenant did, so the plan creates one router
    /// without the route and adds it with an update, and takes the route
    /// out again before it deletes the two.
    #[test]
    fn two_routers_that_name_each_other_are_created_and_deleted_in_two_phases() {
        let router = |name: &str, next: &str| {
            json!({"name": name, "routing_table": {"ip": {"static_route": [
                {"name": "default", "destination": "0.0.0.0/0",
                 "nexthop": {"ip_address": "192.0.2.1"}},
                {"name": "across", "destination": "10.0.0.0/8",
                 "nexthop": {"next_vr": next}},
            ]}}})
        };
        let source = tiny();
        put(
            &source,
            "virtual-routers",
            mid(),
            router("vr-east", "vr-west"),
        );
        put(
            &source,
            "virtual-routers",
            mid(),
            router("vr-west", "vr-east"),
        );
        let target = tiny();
        target.know(["vr-east".to_string(), "vr-west".to_string()]);

        let dir = Scratch::new("permute-router-loop");
        export_to(&source, &dir);
        let run = import_into(&target, &dir, true);
        if run.result.is_err() {
            failed("router-loop", "the import failed", &run);
        }
        let next_vr = "routing_table.ip.static_route.nexthop.next_vr entries that name vr-west";
        assert_eq!(
            ops(&run),
            [
                format!("create Mid/virtual-routers/vr-east (without {next_vr}; completed below)"),
                "create Mid/virtual-routers/vr-west".to_string(),
                format!("update Mid/virtual-routers/vr-east (adds the {next_vr})"),
            ]
        );
        assert_eq!(run.notes().len(), 1, "{:#?}", run.notes());
        check_writes(&target);
        let text = diff_of(&dir, &target);
        assert!(text.ends_with("\nno differences\n"), "{}", brief(&text));
        let again = import_into(&target, &dir, false);
        assert_eq!(
            again.summary(),
            "nothing to do: the tenant matches the snapshot"
        );

        // The empty snapshot takes both away again.
        let empty = Scratch::new("permute-router-loop-empty");
        export_to(&tiny(), &empty);
        let run = import_into(&target, &empty, true);
        if run.result.is_err() {
            failed("router-loop", "the delete failed", &run);
        }
        assert_eq!(
            ops(&run),
            [
                "update Mid/virtual-routers/vr-east",
                "delete Mid/virtual-routers/vr-west",
                "delete Mid/virtual-routers/vr-east",
            ]
        );
        check_writes(&target);
        assert!(
            target.objects().iter().all(|o| o.marker),
            "objects are left"
        );
    }

    /// A port that the tenant gave another name (seen live on 2026-12-15:
    /// the create is refused). The model refuses that create and every
    /// create that names an object it does not hold, so the import must
    /// leave out the interface and what names it, down to the rule that
    /// names the zone, and apply the rest without a refusal.
    #[test]
    fn what_names_an_interface_on_a_taken_port_is_left_out_and_nothing_is_refused() {
        let ethernet =
            |name: &str, port: &str| json!({"name": name, "default_value": port, "layer3": {}});
        let zone =
            |name: &str, interface: &str| json!({"name": name, "network": {"layer3": [interface]}});
        let to = |name: &str, zone: &str| with(&rule(name, &["any"]), "to", strs(&[zone]));
        let e = "ethernet-interfaces";
        let source = tiny();
        let all = || Home::folder("All");
        put(&source, e, all(), ethernet("$eth-internet", "ethernet1/1"));
        put(&source, e, mid(), ethernet("$ethernet1_1", "ethernet1/1"));
        put(&source, e, mid(), ethernet("$ethernet1_2", "ethernet1/2"));
        put(&source, "zones", mid(), zone("untrust", "$ethernet1_1"));
        put(&source, "zones", mid(), zone("trust", "$ethernet1_2"));
        put(
            &source,
            "virtual-routers",
            mid(),
            json!({"name": "vr", "interface": ["$ethernet1_2", "$ethernet1_1"]}),
        );
        source.seed("security-rules", mid(), &to("out", "untrust"));
        source.seed("security-rules", mid(), &to("within", "trust"));
        let target = tiny();
        put(&target, e, all(), ethernet("$eth-internet", "ethernet1/1"));
        let names = ["$ethernet1_1", "$ethernet1_2", "untrust", "trust", "vr"];
        target.know(names.iter().map(|n| n.to_string()));

        let dir = Scratch::new("permute-port-taken");
        export_to(&source, &dir);
        let run = import_into(&target, &dir, true);
        if run.result.is_err() {
            failed("port-taken", "the import failed", &run);
        }
        let creates: Vec<String> = ops(&run)
            .into_iter()
            .filter(|l| l.starts_with("create "))
            .collect();
        assert_eq!(
            creates,
            [
                "create Mid/ethernet-interfaces/$ethernet1_2",
                "create Mid/zones/trust",
                "create Mid/security-rules/within",
            ]
        );
        assert_eq!(run.notes().len(), 4, "{:#?}", run.notes());
        check_writes(&target);
        let held: Vec<String> = target
            .objects()
            .iter()
            .filter(|o| !o.marker)
            .map(|o| o.name().to_string())
            .collect();
        assert_eq!(held, ["$eth-internet", "$ethernet1_2", "trust", "within"]);
        // A second run plans nothing and says what it leaves out.
        let again = import_into(&target, &dir, false);
        assert!(ops(&again).is_empty(), "{:?}", ops(&again));
        assert_eq!(again.notes().len(), 4, "{:#?}", again.notes());
    }

    /// An aggregate interface with a member port, a layer 3 subinterface
    /// of the aggregate, and a zone that names the subinterface (seen live
    /// on 2026-12-16: the member's create is refused until the aggregate
    /// interface exists). The model refuses a create that names an
    /// interface it does not hold and the delete of one that is still
    /// named, so the apply and the delete must each send the aggregate
    /// interface on the right side of its member.
    #[test]
    fn an_aggregate_interface_with_a_member_is_applied_and_deleted_without_a_refusal() {
        let e = "ethernet-interfaces";
        let source = tiny();
        put(
            &source,
            e,
            mid(),
            json!({"name": "$ethernet1_21", "default_value": "ethernet1/21",
                   "aggregate_group": "$ae1"}),
        );
        put(
            &source,
            "aggregate-interfaces",
            mid(),
            json!({"name": "$ae1", "default_value": "ae1", "layer3": {}}),
        );
        put(
            &source,
            "layer3-subinterfaces",
            mid(),
            json!({"name": "$ae1.40", "parent_interface": "$ae1", "tag": 40}),
        );
        put(
            &source,
            "zones",
            mid(),
            json!({"name": "lag", "network": {"layer3": ["$ae1.40"]}}),
        );
        let target = tiny();
        let names = ["$ethernet1_21", "$ae1", "$ae1.40", "lag"];
        target.know(names.iter().map(|n| n.to_string()));

        let dir = Scratch::new("permute-aggregate-member");
        export_to(&source, &dir);
        let run = import_into(&target, &dir, true);
        if run.result.is_err() {
            failed("aggregate-member", "the import failed", &run);
        }
        assert_eq!(
            ops(&run),
            [
                "create Mid/aggregate-interfaces/$ae1",
                "create Mid/ethernet-interfaces/$ethernet1_21",
                "create Mid/layer3-subinterfaces/$ae1.40",
                "create Mid/zones/lag",
            ]
        );
        assert!(run.notes().is_empty(), "{:#?}", run.notes());
        check_writes(&target);
        let text = diff_of(&dir, &target);
        assert!(text.ends_with("\nno differences\n"), "{}", brief(&text));

        let empty = Scratch::new("permute-aggregate-member-empty");
        export_to(&tiny(), &empty);
        let run = import_into(&target, &empty, true);
        if run.result.is_err() {
            failed("aggregate-member", "the delete failed", &run);
        }
        assert_eq!(
            ops(&run),
            [
                "delete Mid/zones/lag",
                "delete Mid/layer3-subinterfaces/$ae1.40",
                "delete Mid/ethernet-interfaces/$ethernet1_21",
                "delete Mid/aggregate-interfaces/$ae1",
            ]
        );
        check_writes(&target);
        assert!(
            target.objects().iter().all(|o| o.marker),
            "objects are left"
        );
    }

    /// Test review of 2026-12-15: reference loops of other shapes than
    /// one pair, through the model tenant, which refuses a create that
    /// names a router it does not hold and the delete of a router that is
    /// still named. Each shape must import without a refusal, diff clean,
    /// plan nothing on a second run, and delete without a refusal: a loop
    /// of three, a pair with a third router that names one of the two and
    /// sorts between them, a router that names both routers of its loop,
    /// two loops in one folder, and a pair inside a snippet.
    #[test]
    fn mutation_review_reference_loops_of_several_shapes_apply_and_delete_cleanly() {
        let router = |name: &str, next: &[&str]| {
            let mut routes = vec![json!({"name": "default", "destination": "0.0.0.0/0",
                 "nexthop": {"ip_address": "192.0.2.1"}})];
            for (n, to) in next.iter().enumerate() {
                routes.push(json!({"name": (format!("across-{n}")),
                    "destination": (format!("10.{n}.0.0/16")), "nexthop": {"next_vr": (*to)}}));
            }
            json!({"name": name, "routing_table": {"ip": {"static_route": routes}}})
        };
        type Shape = (
            &'static str,
            Home,
            Vec<(&'static str, Vec<&'static str>)>,
            usize,
        );
        let shapes: Vec<Shape> = vec![
            (
                "three",
                mid(),
                vec![("a", vec!["b"]), ("b", vec!["c"]), ("c", vec!["a"])],
                1,
            ),
            (
                "outsider",
                mid(),
                vec![("a", vec!["b"]), ("aa", vec!["b"]), ("b", vec!["a"])],
                1,
            ),
            (
                "hub",
                mid(),
                vec![("a", vec!["b", "c"]), ("b", vec!["a"]), ("c", vec!["a"])],
                1,
            ),
            (
                "two-loops",
                mid(),
                vec![
                    ("a", vec!["b"]),
                    ("b", vec!["a"]),
                    ("y", vec!["z", "a"]),
                    ("z", vec!["y"]),
                ],
                2,
            ),
            (
                "snippet",
                Home::snippet(SNIPPET),
                vec![("a", vec!["b"]), ("b", vec!["a"])],
                1,
            ),
        ];
        for (shape, home, routers, updates) in shapes {
            let source = tiny();
            let target = tiny();
            for (name, next) in &routers {
                put(&source, "virtual-routers", home.clone(), router(name, next));
                target.know([name.to_string()]);
            }
            let dir = Scratch::new(&format!("permute-review-loop-{shape}"));
            export_to(&source, &dir);
            let run = import_into(&target, &dir, true);
            if run.result.is_err() {
                failed(shape, "the import failed", &run);
            }
            let planned = ops(&run);
            let count = |verb: &str| planned.iter().filter(|l| l.starts_with(verb)).count();
            assert_eq!(count("create "), routers.len(), "{shape}: {planned:#?}");
            assert_eq!(count("update "), updates, "{shape}: {planned:#?}");
            assert_eq!(run.notes().len(), updates, "{shape}: {:#?}", run.notes());
            check_writes(&target);
            let text = diff_of(&dir, &target);
            assert!(
                text.ends_with("\nno differences\n"),
                "{shape}: {}",
                brief(&text)
            );
            let again = import_into(&target, &dir, false);
            assert_eq!(
                again.summary(),
                "nothing to do: the tenant matches the snapshot",
                "{shape}"
            );

            let empty = Scratch::new(&format!("permute-review-loop-{shape}-empty"));
            export_to(&tiny(), &empty);
            let run = import_into(&target, &empty, true);
            if run.result.is_err() {
                failed(shape, "the delete failed", &run);
            }
            let planned = ops(&run);
            let count = |verb: &str| planned.iter().filter(|l| l.starts_with(verb)).count();
            assert_eq!(count("delete "), routers.len(), "{shape}: {planned:#?}");
            check_writes(&target);
            assert!(
                target.objects().iter().all(|o| o.marker),
                "{shape}: objects are left"
            );
        }
    }

    /// A rule that changes its rulebase, in every rulebase and both ways.
    /// The model refuses a create under the name of a rule of the other
    /// rulebase, as the lab tenant did.
    #[test]
    fn a_rule_that_changes_its_rulebase_is_deleted_and_created_again() {
        let all: [(&'static str, Rules); 10] = [
            ("security-rules", security_rules),
            ("decryption-rules", decryption_rules),
            ("authentication-rules", authentication_rules),
            ("app-override-rules", app_override_rules),
            ("qos-policy-rules", qos_rules),
            ("nat-rules", nat_rules),
            ("pbf-rules", pbf_rules),
            ("dos-protection-rules", dos_rules),
            ("sdwan-rules", sdwan_rules),
            ("network_packet_broker_rules", packet_broker_rules),
        ];
        for (pre, rules) in all {
            let post = client::collection_named(pre)
                .unwrap()
                .1
                .other_rulebase()
                .unwrap()
                .name;
            let base = rules("r", &["inh"], 0).remove(0);
            let build = |moved_to: &str| {
                let sim = tiny();
                sim.seed(pre, mid(), &named(&base, "stays-pre"));
                sim.seed(post, mid(), &named(&base, "stays-post"));
                sim.seed(moved_to, mid(), &named(&base, "moved"));
                sim
            };
            for (from, to) in [(pre, post), (post, pre)] {
                let target = build(from);
                let run = carry(&format!("rulebase-{to}"), &build(to), &target);
                assert_eq!(
                    ops(&run)[0],
                    format!("delete Mid/{from}/moved"),
                    "{:#?}",
                    ops(&run)
                );
                assert_eq!(ops(&run)[1], format!("create Mid/{to}/moved"));
                assert_eq!(run.notes().len(), 1, "{to}: {:#?}", run.notes());
                assert!(run.notes()[0].contains(CHANGES_RULEBASE));
                assert_eq!(
                    target.order(to, &mid()).last().map(String::as_str),
                    Some("moved")
                );
            }
        }
    }

    /// A name that a folder and the folder above it both define: the lower
    /// object can go, because the name still resolves, and the upper one
    /// cannot while a folder next to the lower one names it.
    #[test]
    fn a_name_defined_twice_resolves_to_the_nearest_object() {
        let both = tiny();
        put(&both, "addresses", Home::folder("All"), addr("x"));
        put(
            &both,
            "addresses",
            mid(),
            json!({"name": "x", "fqdn": "other.example"}),
        );
        both.seed("security-rules", mid(), &rule("r", &["x"]));
        both.seed("security-rules", Home::folder("Side"), &rule("s", &["x"]));
        let upper = both.fork();
        upper.edit(|o| o.retain(|o| !(o.name() == "x" && o.home == mid())));
        let run = carry("shadow-lower-gone", &upper, &both.fork());
        assert_eq!(ops(&run), ["delete Mid/addresses/x"]);

        let lower = both.fork();
        lower.edit(|o| o.retain(|o| !(o.name() == "x" && o.home == Home::folder("All"))));
        let dir = Scratch::new("permute-shadow-upper-gone");
        export_to(&lower, &dir);
        let target = both.fork();
        let run = import_into(&target, &dir, true);
        let error = format!("{:?}", run.result.unwrap_err());
        assert!(
            error.contains(
                "cannot delete All/addresses/x: still referenced by Side/security-rules/s (source)"
            ),
            "{error}"
        );
        assert!(target.written().is_empty());
    }

    /// Two folders that do not see each other hold the same names.
    #[test]
    fn folders_next_to_each_other_can_hold_the_same_names() {
        let sim = tiny();
        for folder in ["Mid", "Side"] {
            put(&sim, "tags", Home::folder(folder), json!({"name": "t"}));
            put(
                &sim,
                "addresses",
                Home::folder(folder),
                json!({"name": "x", "fqdn": "a.example", "tag": ["t"]}),
            );
            put(
                &sim,
                "address-groups",
                Home::folder(folder),
                json!({"name": "g", "static": ["x"]}),
            );
            sim.seed("security-rules", Home::folder(folder), &rule("r", &["g"]));
        }
        let run = carry("siblings", &sim, &sim.emptied());
        assert_eq!(
            run.summary(),
            "plan: 8 to create, 0 to update, 2 to move, 0 to delete"
        );
        let run = carry("siblings-gone", &sim.emptied(), &sim.fork());
        assert_eq!(
            run.summary(),
            "plan: 0 to create, 0 to update, 0 to move, 8 to delete"
        );
    }

    /// Names that YAML could read as another type, that need quoting or
    /// escaping, or that differ only in letter case, on objects and in the
    /// rule that names them.
    #[test]
    fn hostile_names_survive_export_diff_and_import() {
        let sim = tiny();
        let mut names: Vec<&str> = HOSTILE.iter().copied().filter(|n| !n.is_empty()).collect();
        names.extend(["Prod", "prod", "PROD", "any ", "True", "0", "-1", "1.0"]);
        for name in &names {
            put(&sim, "tags", mid(), json!({"name": (*name)}));
            put(
                &sim,
                "addresses",
                mid(),
                json!({"name": (*name), "fqdn": "a.example", "tag": [(*name)]}),
            );
        }
        sim.seed(
            "security-rules",
            mid(),
            &with(&rule("r", &names), "tag", strs(&names)),
        );
        check_reads("hostile-names", &sim);
        let run = carry("hostile-names", &sim, &sim.emptied());
        assert!(run.notes().is_empty(), "{:?}", run.notes());
        let run = carry("hostile-names-gone", &sim.emptied(), &sim.fork());
        assert_eq!(
            run.summary(),
            format!(
                "plan: 0 to create, 0 to update, 0 to move, {} to delete",
                2 * names.len() + 1
            )
        );
    }

    /// Values a server can send and a person would not write: `null`,
    /// empty strings, arrays, and objects, and numbers in every spelling.
    #[test]
    fn empty_and_null_values_and_number_spellings_survive() {
        let sim = tiny();
        let mut value = json!({
            "name": "odd",
            "description": "",
            "tag": [],
            "nothing": null,
            "empty": {},
            "nested": {"list": [[], {}, null, "", [null]], "deep": {"deeper": {"deepest": []}}},
            "fqdn": "a.example"
        });
        value
            .as_object_mut()
            .unwrap()
            .insert("numbers".to_string(), Value::Array(numbers()));
        sim.seed("addresses", mid(), &value);
        check_reads("odd-values", &sim);
        let run = carry("odd-values", &sim, &sim.emptied());
        assert!(run.notes().is_empty(), "{:?}", run.notes());
    }

    /// A snippet that the plan attaches to a folder with rules: the first
    /// run says that the rules are not arranged around the new marker, and
    /// a second run puts them in place.
    #[test]
    fn an_attached_snippet_gets_its_rules_in_place_with_the_second_run() {
        let source = tiny();
        source.seed("security-rules", mid(), &rule("r1", &["any"]));
        source.attach("Mid", SNIPPET);
        source.seed("security-rules", mid(), &rule("r2", &["any"]));
        let target = source.fork();
        target.detach("Mid", SNIPPET);
        let run = carry("attach", &source, &target);
        assert_eq!(ops(&run), ["update tenant setup/folders/Mid"]);
        assert_eq!(run.notes().len(), 1, "{:?}", run.notes());
        assert!(
            run.notes()[0].starts_with("? Mid/security-rules: this plan attaches the snippet snip")
        );
        let run = carry("attach-again", &source, &target);
        assert!(run.notes().is_empty(), "{:?}", run.notes());
        assert_eq!(target.order("security-rules", &mid()), ["r1", "snip", "r2"]);

        // The other way round the marker goes with the attachment.
        let detached = source.fork();
        detached.detach("Mid", SNIPPET);
        let run = carry("detach", &detached, &source.fork());
        assert_eq!(ops(&run), ["update tenant setup/folders/Mid"]);
        assert!(run.notes().is_empty(), "{:?}", run.notes());
    }

    /// A detach that would leave a rule of the folder without the object
    /// of the snippet it names fails the plan.
    #[test]
    fn a_detach_is_refused_while_the_folder_names_an_object_of_the_snippet() {
        let attached = tiny();
        attached.attach("Mid", SNIPPET);
        put(&attached, "addresses", Home::snippet(SNIPPET), addr("x"));
        attached.seed("security-rules", mid(), &rule("r", &["x"]));
        let detached = attached.fork();
        detached.detach("Mid", SNIPPET);
        let dir = Scratch::new("permute-detach-named");
        export_to(&detached, &dir);
        let target = attached.fork();
        let run = import_into(&target, &dir, true);
        let error = format!("{:?}", run.result.unwrap_err());
        assert!(error.contains("cannot detach snippet snip: its addresses/x is still referenced by Mid/security-rules/r"), "{error}");
        assert!(target.written().is_empty());
    }

    /// More rules and objects than one page of a listing holds.
    #[test]
    fn listings_longer_than_one_page_round_trip() {
        let sim = tiny();
        for i in 0..401 {
            let name = format!("a{i:03}");
            put(
                &sim,
                "addresses",
                mid(),
                json!({"name": (name.clone()), "ip_netmask": (format!("10.0.{}.{}", i / 250, i % 250))}),
            );
            sim.seed(
                "security-rules",
                mid(),
                &rule(&format!("r{i:03}"), &[&name]),
            );
        }
        let dir = Scratch::new("permute-pages");
        export_to(&sim, &dir);
        assert_eq!(
            snapshot::read_collection(&dir.join("Mid"), "security-rules")
                .unwrap()
                .len(),
            401
        );
        assert!(diff_of(&dir, &sim).ends_with("\nno differences\n"));
        let run = carry("pages", &sim, &sim.emptied());
        assert_eq!(
            run.summary(),
            "plan: 802 to create, 0 to update, 401 to move, 0 to delete"
        );
    }

    /// A rule that has the name of an inherited rule, and one that has
    /// the name of the marker of its folder.
    #[test]
    fn rules_that_share_a_name_with_an_inherited_rule_are_ordered() {
        let base = security_rules("r", &["inh"], 0).remove(0);
        for wanted in permutations(&["a", "up", "c"]) {
            for present in permutations(&["a", "up", "c"]) {
                reorder("security-rules", &base, &present, &wanted);
            }
        }
    }

    /// A snapshot written by hand lacks what the server adds to a rule it
    /// stores (seen live for security, authentication, and PBF rules).
    /// After its import the rules differ in exactly those fields, and the
    /// next import plans the same updates again, because a PUT without
    /// them gets them back.
    #[test]
    fn server_defaults_keep_a_hand_made_snapshot_different_from_the_tenant() {
        let sim = world();
        let cases: [(&str, Rules, &[&str]); 3] = [
            (
                "security-rules",
                security_rules,
                &["log_end", "log_setting", "policy_type"],
            ),
            (
                "authentication-rules",
                authentication_rules,
                &["authentication_enforcement"],
            ),
            ("pbf-rules", pbf_rules, &["source_user"]),
        ];
        for (collection, rules, _) in &cases {
            sim.seed(collection, mid(), &rules("hand", &["inh"], 0).remove(0));
        }
        sim.edit(|stored| {
            for o in stored.iter_mut().filter(|o| o.name() == "hand-000") {
                for (_, _, added) in &cases {
                    o.value.retain(|k, _| !added.contains(&k.as_str()));
                }
            }
        });
        let dir = Scratch::new("permute-hand-made");
        export_to(&sim, &dir);
        let target = sim.emptied();
        let run = import_into(&target, &dir, true);
        run.result.unwrap();
        let text = diff_of(&dir, &target);
        // Each rule shows in the listing of `Mid` and of `Leaf`.
        assert_eq!(lines_with(&text, "M ").len(), 6, "{}", brief(&text));
        let added: Vec<&str> = text.lines().filter(|l| l.starts_with("  +")).collect();
        assert_eq!(added.len(), 2 * (3 + 1 + 2), "{added:#?}");
        for _ in 0..2 {
            let again = import_into(&target, &dir, true);
            assert!(again.result.is_ok(), "{:?}", again.result);
            assert_eq!(
                again.summary(),
                "plan: 0 to create, 3 to update, 0 to move, 0 to delete"
            );
        }
    }

    /// Two rules that swap their rulebases. Each delete comes right before
    /// its create, or the model refuses a create.
    #[test]
    fn two_rules_that_swap_their_rulebases_are_both_deleted_first() {
        let cases: [(&'static str, Rules); 2] =
            [("security-rules", security_rules), ("nat-rules", nat_rules)];
        for (pre, rules) in cases {
            let post = client::collection_named(pre)
                .unwrap()
                .1
                .other_rulebase()
                .unwrap()
                .name;
            let base = rules("r", &["inh"], 0).remove(0);
            let build = |a: &str, b: &str| {
                let sim = world();
                sim.seed(a, mid(), &named(&base, "a"));
                sim.seed(b, mid(), &named(&base, "b"));
                sim
            };
            let target = build(pre, post);
            let run = carry(&format!("swap-{pre}"), &build(post, pre), &target);
            let lines = ops(&run);
            assert_eq!(
                lines[..4],
                [
                    format!("delete Mid/{post}/b"),
                    format!("create Mid/{pre}/b"),
                    format!("delete Mid/{pre}/a"),
                    format!("create Mid/{post}/a"),
                ],
                "{pre}"
            );
            assert_eq!(run.notes().len(), 2, "{pre}: {:#?}", run.notes());
            assert_eq!(target.order(pre, &mid()), ["b"]);
            assert_eq!(target.order(post, &mid()), ["a"]);
        }
    }

    /// A snippet has one list of rules per path, so a rule that
    /// was created in the other rulebase of a snippet is no difference,
    /// and nothing is deleted first.
    #[test]
    fn a_snippet_rule_has_no_rulebase_to_change() {
        let build = |collection: &str| {
            let sim = tiny();
            sim.seed(collection, Home::snippet(SNIPPET), &rule("r", &["any"]));
            sim
        };
        let target = build("security-rules");
        let run = carry("snippet-rulebase", &build("security-rules-post"), &target);
        assert_eq!(
            run.summary(),
            "nothing to do: the tenant matches the snapshot"
        );
        assert!(target.written().is_empty());
    }

    /// An address in one folder and an address group of the same
    /// name in the folder below it are two objects in two sets of names
    /// (as the model has it; no tenant was asked), so both are planned
    /// and nothing is noted.
    #[test]
    fn an_address_and_a_group_of_one_name_in_two_folders_are_planned() {
        let before = tiny();
        put(&before, "addresses", Home::folder("All"), addr("x"));
        let after = before.fork();
        put(&after, "addresses", mid(), addr("y"));
        put(
            &after,
            "address-groups",
            mid(),
            json!({"name": "x", "static": ["y"]}),
        );
        let run = carry("kind-two-folders", &after, &before.fork());
        assert_eq!(
            ops(&run),
            ["create Mid/addresses/y", "create Mid/address-groups/x"]
        );
        assert!(run.notes().is_empty(), "{:#?}", run.notes());
        let run = carry("kind-two-folders-back", &before, &after.fork());
        assert_eq!(
            ops(&run),
            ["delete Mid/address-groups/x", "delete Mid/addresses/y"]
        );
        assert!(run.notes().is_empty(), "{:#?}", run.notes());

        // The copy a folder lists of a snippet's address is no address of
        // that folder either.
        let attached = tiny();
        attached.attach("Mid", SNIPPET);
        put(&attached, "addresses", Home::snippet(SNIPPET), addr("x"));
        let grouped = attached.fork();
        put(&grouped, "addresses", mid(), addr("y"));
        put(
            &grouped,
            "address-groups",
            mid(),
            json!({"name": "x", "static": ["y"]}),
        );
        let run = carry("kind-snippet-copy", &grouped, &attached.fork());
        assert_eq!(
            ops(&run),
            ["create Mid/addresses/y", "create Mid/address-groups/x"]
        );
        assert!(run.notes().is_empty(), "{:#?}", run.notes());
    }

    /// An address of a snippet that becomes an address
    /// group of the same name. The model refuses the create of the group
    /// while the address exists, as it does in a folder, so the run must
    /// not send it.
    #[test]
    fn an_address_of_a_snippet_that_becomes_a_group_is_not_sent_to_a_refusal() {
        let home = || Home::snippet(SNIPPET);
        let before = tiny();
        put(&before, "addresses", home(), addr("x"));
        let after = tiny();
        put(&after, "addresses", home(), addr("y"));
        put(
            &after,
            "address-groups",
            home(),
            json!({"name": "x", "static": ["y"]}),
        );
        let dir = Scratch::new("permute-kind-snippet");
        export_to(&after, &dir);
        let target = before.fork();
        let run = import_into(&target, &dir, true);
        let refused: Vec<_> = target
            .written()
            .into_iter()
            .filter(|w| !(200..300).contains(&w.status))
            .collect();
        assert!(
            run.result.is_ok() && refused.is_empty(),
            "{:?}\n{refused:#?}\n{}",
            run.result,
            run.notes().join("\n")
        );
    }

    /// The attach note is for the folder the snippet is attached to. A
    /// folder below it lists the marker too and has rules of its own, and
    /// it gets no note, because its rules are below the whole block of the
    /// folder above. The folder itself has no rule of its own (the one it
    /// lists is inherited), so it gets none either.
    #[test]
    fn an_attachment_is_noted_for_the_folder_and_not_for_the_folder_below() {
        let source = tiny();
        source.seed("security-rules", Home::folder("All"), &rule("up", &["any"]));
        source.seed(
            "security-rules",
            Home::folder("Leaf"),
            &rule("low", &["any"]),
        );
        source.attach("Mid", SNIPPET);
        let target = source.fork();
        target.detach("Mid", SNIPPET);
        let run = carry("attach-above", &source, &target);
        assert_eq!(ops(&run), ["update tenant setup/folders/Mid"]);
        assert!(run.notes().is_empty(), "{:#?}", run.notes());
    }

    /// An authentication rule that
    /// enforces a profile or a sequence. The model answers 409 to a delete
    /// of the profile while the rule names it, so the planner must refuse
    /// it first (`check_deletes`), and the round trip must be clean.
    #[test]
    fn an_authentication_rule_that_enforces_a_profile_or_a_sequence_round_trips() {
        let sim = tiny();
        put(
            &sim,
            "authentication-profiles",
            Home::folder("All"),
            json!({"name": "ap", "method": {"local_database": {}}}),
        );
        put(
            &sim,
            "authentication-sequences",
            mid(),
            json!({"name": "seq", "authentication_profiles": ["ap"]}),
        );
        let base = authentication_rules("r", &["inh"], 0).remove(0);
        for (name, enforced) in [("by-profile", "ap"), ("by-sequence", "seq")] {
            let value = with(
                &named(&base, name),
                "authentication_enforcement",
                Value::from(enforced),
            );
            sim.seed("authentication-rules", mid(), &value);
        }
        check_reads("auth-enforcement", &sim);
        check_import("auth-enforcement", &sim, &Allow::default());
        check_deletes("auth-enforcement", &sim);
    }

    /// A write that fails earlier in the plan does not leave the tenant
    /// without a rule that changes its rulebase, because the rule is
    /// deleted right before its own create.
    #[test]
    fn a_write_that_fails_before_a_rulebase_change_leaves_the_rule_in_place() {
        let build = |collection: &str| {
            let sim = tiny();
            sim.know(["ghost".to_string()]);
            sim.seed(collection, mid(), &rule("deny-all", &["any"]));
            sim
        };
        let source = build("security-rules-post");
        source.seed(
            "address-groups",
            mid(),
            &json!({"name": "g", "static": ["ghost"]}),
        );
        let target = build("security-rules");
        let dir = Scratch::new("permute-early-delete");
        export_to(&source, &dir);
        let run = import_into(&target, &dir, true);
        assert!(run.result.is_err());
        assert_eq!(target.order("security-rules", &mid()), ["deny-all"]);
        assert!(!run.out.contains("missing from the tenant"), "{}", run.out);
    }

    /// The create of the rule itself fails after its delete: the report
    /// says that the rule is missing.
    #[test]
    fn a_refused_create_after_the_delete_is_reported_as_a_missing_rule() {
        let source = tiny();
        source.seed("security-rules-post", mid(), &rule("deny-all", &["any"]));
        let target = tiny();
        target.seed("security-rules", mid(), &rule("deny-all", &["any"]));
        // A rule of that name in the folder's post rulebase that the
        // listing does not show stands for any refusal of the create.
        let dir = Scratch::new("permute-missing-rule");
        export_to(&source, &dir);
        target.refuse_creates_of("deny-all");
        let run = import_into(&target, &dir, true);
        assert!(run.result.is_err());
        assert!(target.order("security-rules", &mid()).is_empty());
        assert!(
            run.out.contains(
                "The rule Mid/security-rules-post/deny-all is now missing from the tenant: it \
                 was deleted from security-rules and was not created again."
            ),
            "{}",
            run.out
        );
    }
}

/// The write shapes of roadmap item 22 against the model: a create by name
/// that answers a list, an entry the server names itself, and the whole
/// object of the BGP routing settings, which refuses an empty route list.
mod item_22 {
    use super::*;

    const MU: &str = "Mobile Users";
    const SC: &str = "Service Connections";

    fn tenant() -> Sim {
        Sim::new(&[("All", ""), (MU, "All"), (SC, "All")])
    }

    fn setting(name: &str) -> Value {
        json!({"name": name, "os": "Any", "authentication_profile": "local"})
    }

    fn routing(accept: bool) -> Value {
        json!({"accept_route_over_SC": accept, "outbound_routes_for_services": []})
    }

    #[test]
    fn an_import_writes_by_name_and_replaces_whole_and_creates_no_server_named_entry() {
        let source = tenant();
        source.seed(
            "tunnel-profiles",
            Home::folder(MU),
            &json!({"name": "tp", "os": ["any"]}),
        );
        source.seed(
            "mobile-agent-authentication-settings",
            Home::folder(MU),
            &setting("UserAuth_1"),
        );
        source.seed("bgp-routing", Home::folder(SC), &routing(true));
        let target = tenant();
        target.seed(
            "mobile-agent-authentication-settings",
            Home::folder(MU),
            &setting("UserAuth_7"),
        );
        target.seed("bgp-routing", Home::folder(SC), &routing(false));
        let dir = Scratch::new("permute-item-22");
        export_to(&source, &dir);

        let run = import_into(&target, &dir, true);

        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}\n{}", run.out, run.notices));
        assert!(
            run.out.contains("applied all 2 operation(s)"),
            "{}",
            run.out
        );
        assert!(run.notes().is_empty(), "{:?}", run.notes());
        check_writes(&target);
        let sent: Vec<(Method, String)> = target
            .written()
            .iter()
            .map(|w| (w.method, w.url.split("/v1/").nth(1).unwrap().to_string()))
            .collect();
        assert_eq!(
            sent,
            [
                (Method::Put, "bgp-routing".to_string()),
                (
                    Method::Post,
                    "tunnel-profiles?folder=Mobile%20Users".to_string()
                ),
            ]
        );
        assert!(diff_of(&dir, &target).ends_with("\nno differences\n"));
        // A new entry the snapshot holds is noted, and the tenant's own one
        // is left while it may be that entry made by hand.
        source.edit(|objects| {
            for o in objects.iter_mut().filter(|o| o.name() == "UserAuth_1") {
                o.value
                    .insert("authentication_message".to_string(), Value::from("m"));
            }
        });
        let changed = Scratch::new("permute-item-22-changed");
        export_to(&source, &changed);
        let dry = import_into(&target, &changed, false);
        dry.result.as_ref().unwrap();
        assert_eq!(dry.notes().len(), 2, "{}", dry.out);
        assert!(
            !dry.out
                .lines()
                .any(|l| l.starts_with("create ") || l.starts_with("delete ")),
            "{}",
            dry.out
        );
    }

    /// The model answers by name and whole-object writes as the lab tenant
    /// did, and names a new authentication setting itself.
    #[test]
    fn the_model_answers_the_shaped_writes_as_the_lab_tenant_did() {
        let sim = tenant();
        let mut client = sim.client();
        let of = |name: &str| client::collection_named(name).unwrap().1;
        let created = client
            .create(
                of("tunnel-profiles"),
                MU,
                &json!({"name": "tp", "os": ["any"]}),
            )
            .unwrap();
        assert_eq!(created.get("id"), None);
        client
            .update_named(
                of("tunnel-profiles"),
                MU,
                &json!({"name": "tp", "os": ["mac"]}),
            )
            .unwrap();
        let listed = client.list_collection(of("tunnel-profiles"), MU).unwrap();
        assert_eq!(listed, [json!({"name": "tp", "folder": MU, "os": ["mac"]})]);
        client
            .delete_named(of("tunnel-profiles"), MU, "tp")
            .unwrap();
        assert!(client
            .list_collection(of("tunnel-profiles"), MU)
            .unwrap()
            .is_empty());
        let e = client
            .replace(
                of("bgp-routing"),
                SC,
                &json!({"accept_route_over_SC": true, "outbound_routes_for_services": []}),
            )
            .map(|_| ());
        assert!(e.is_ok(), "the client leaves the empty list out: {e:?}");
        let listed = client.list_collection(of("bgp-routing"), SC).unwrap();
        assert_eq!(listed[0]["outbound_routes_for_services"], json!([]));
        assert!(sim.written().iter().all(|w| !w
            .body
            .as_ref()
            .is_some_and(|b| b.get("outbound_routes_for_services").is_some())));
        // The client sends no create of an authentication setting; the
        // model stores one under a name of its own, as the lab tenant did.
        use crate::http::{Request, Transport};
        let url = "https://api.strata.paloaltonetworks.com/config/mobile-agent/v1/\
                   authentication-settings?folder=Mobile%20Users";
        let answer = sim
            .send(&Request::post(url).json(&setting("mine")))
            .unwrap();
        assert_eq!(answer.status, 201);
        let listed = client
            .list_collection(of("mobile-agent-authentication-settings"), MU)
            .unwrap();
        let name = listed[0]["name"].as_str().unwrap();
        assert!(name.starts_with("UserAuth_"), "{name}");
    }
}

/// `--snippet` on `export`, `diff`, and `import` against the model tenant.
mod snippet_selection {
    use super::*;

    const OTHER: &str = "other";

    fn addr(name: &str) -> Value {
        json!({"name": name, "fqdn": "host.example"})
    }

    fn put(sim: &Sim, collection: &str, home: Home, value: Value) {
        sim.know([value["name"].as_str().unwrap().to_string()]);
        sim.seed(collection, home, &value);
    }

    fn rule(name: &str, source: &str) -> Value {
        let base = security_rules("r", &["inh"], 0).remove(0);
        named(&with(&base, "source", strs(&[source])), name)
    }

    /// Two custom snippets, one attached to `Mid`, each with an address
    /// and a rule that names it, and a folder with an address of its own.
    fn world() -> Sim {
        let sim = Sim::new(&[
            ("All", ""),
            ("Mid", "All"),
            ("Leaf", "Mid"),
            ("Side", "All"),
        ]);
        sim.add_snippet(SNIPPET);
        sim.add_snippet(OTHER);
        sim.attach("Mid", SNIPPET);
        put(&sim, "addresses", Home::snippet(SNIPPET), addr("in-snip"));
        sim.seed(
            "security-rules",
            Home::snippet(SNIPPET),
            &rule("snip-rule", "in-snip"),
        );
        put(&sim, "addresses", Home::snippet(OTHER), addr("in-other"));
        put(&sim, "addresses", Home::folder("Mid"), addr("in-mid"));
        sim
    }

    fn names(snippets: &[&str]) -> Vec<String> {
        snippets.iter().map(|s| s.to_string()).collect()
    }

    fn export_snippets(sim: &Sim, out: &Path, snippets: &[&str]) {
        let mut client = sim.client();
        export::export_with(&mut client, TSG, out, &[], &[], snippets).expect("the export works");
    }

    /// The objects of a tenant that are no markers, as `home/name`.
    fn held(sim: &Sim) -> Vec<String> {
        let mut found: Vec<String> = sim
            .objects()
            .iter()
            .filter(|o| !o.marker)
            .map(|o| format!("{:?}/{}", o.home, o.name()))
            .collect();
        found.sort();
        found
    }

    fn asked_for(sim: &Sim, what: &str) -> Vec<String> {
        let asked = sim.asked();
        asked.into_iter().filter(|url| url.contains(what)).collect()
    }

    #[test]
    fn an_export_of_one_snippet_holds_that_snippet_and_its_definition_and_nothing_else() {
        let source = world();
        let dir = Scratch::new("permute-snippet-export");
        export_snippets(&source, &dir, &[SNIPPET]);
        let files = files_of(&dir);
        let paths: Vec<&str> = files.keys().map(String::as_str).collect();
        assert!(
            paths.iter().all(|p| *p == "manifest.yaml"
                || p.starts_with("snippets/snip/")
                || *p == "tenant/setup/snippets.yaml"),
            "{paths:#?}"
        );
        assert!(
            paths.contains(&"snippets/snip/addresses.yaml"),
            "{paths:#?}"
        );
        let definitions = String::from_utf8(files["tenant/setup/snippets.yaml"].clone()).unwrap();
        assert!(definitions.contains("name: snip\n"), "{definitions}");
        assert!(!definitions.contains(OTHER), "{definitions}");
        // No folder was asked for a collection, and no other snippet.
        assert_eq!(asked_for(&source, "folder="), Vec::<String>::new());
        assert_eq!(asked_for(&source, "snippet=other"), Vec::<String>::new());
        assert_eq!(asked_for(&source, "/labels"), Vec::<String>::new());
        let manifest = crate::snapshot::read_manifest(&dir).unwrap();
        assert_eq!(manifest.snippet_filter, [SNIPPET]);
        assert!(manifest.folders.is_empty() && manifest.filter.is_empty());
    }

    #[test]
    fn a_snippet_goes_into_a_tenant_that_lacks_it_and_the_rest_of_that_tenant_stays() {
        let source = world();
        let dir = Scratch::new("permute-snippet-carry");
        export_snippets(&source, &dir, &[SNIPPET]);
        let target = source.bare();
        target.add_snippet("theirs");
        put(&target, "addresses", Home::snippet("theirs"), addr("kept"));
        put(&target, "addresses", Home::folder("All"), addr("kept-too"));
        let run = import_with(&target, &dir, true, &[]);
        if run.result.is_err() {
            failed("snippet-carry", "the import failed", &run);
        }
        check_writes(&target);
        assert_eq!(
            held(&target),
            [
                "Folder(\"All\")/kept-too",
                "Snippet(\"snip\")/in-snip",
                "Snippet(\"snip\")/snip-rule",
                "Snippet(\"theirs\")/kept",
            ]
        );
        assert!(
            run.out.contains("create tenant setup/snippets/snip"),
            "{}",
            run.out
        );
        assert!(!run.out.contains("delete "), "{}", run.out);
        assert_eq!(asked_for(&target, "snippet=theirs"), Vec::<String>::new());
        let text = diff_of(&dir, &target);
        assert!(text.ends_with("\nno differences\n"), "{}", brief(&text));
        let again = import_with(&target, &dir, false, &[]);
        assert!(
            again.summary().starts_with("nothing to do"),
            "{}",
            again.out
        );
    }

    #[test]
    fn one_snippet_of_a_full_snapshot_is_imported_alone() {
        let source = world();
        let dir = Scratch::new("permute-snippet-of-full");
        export_to(&source, &dir);
        let target = source.emptied();
        put(&target, "addresses", Home::snippet(SNIPPET), addr("stale"));
        put(&target, "addresses", Home::snippet(OTHER), addr("theirs"));
        put(&target, "addresses", Home::folder("Mid"), addr("local"));
        let run = import_with(&target, &dir, true, &names(&[SNIPPET]));
        if run.result.is_err() {
            failed("snippet-of-full", "the import failed", &run);
        }
        check_writes(&target);
        assert_eq!(
            held(&target),
            [
                "Folder(\"Mid\")/local",
                "Snippet(\"other\")/theirs",
                "Snippet(\"snip\")/in-snip",
                "Snippet(\"snip\")/snip-rule",
            ]
        );
        assert_eq!(asked_for(&target, "snippet=other"), Vec::<String>::new());
        // The folders that list the snippet's objects were read for the
        // reference check, and the folder next to them was not.
        assert!(!asked_for(&target, "folder=Mid").is_empty());
        assert!(!asked_for(&target, "folder=Leaf").is_empty());
        assert_eq!(asked_for(&target, "folder=Side"), Vec::<String>::new());
        assert_eq!(asked_for(&target, "folder=All"), Vec::<String>::new());
        let text = diff_with(&dir, &target, &names(&[SNIPPET]));
        assert!(text.ends_with("\nno differences\n"), "{}", brief(&text));
    }

    #[test]
    fn a_delete_in_a_snippet_is_refused_while_a_folder_object_names_the_object() {
        let source = world();
        let dir = Scratch::new("permute-snippet-referrer");
        export_snippets(&source, &dir, &[SNIPPET]);
        let target = source.fork();
        put(
            &target,
            "addresses",
            Home::snippet(SNIPPET),
            addr("still-used"),
        );
        target.seed(
            "security-rules",
            Home::folder("Leaf"),
            &rule("leaf-rule", "still-used"),
        );
        let run = import_with(&target, &dir, true, &[]);
        let error = format!("{:?}", run.result.as_ref().expect_err("the plan fails"));
        assert!(error.contains("still-used"), "{error}");
        assert!(error.contains("leaf-rule"), "{error}");
        assert!(target.written().is_empty(), "{:#?}", target.written());
    }

    /// A snapshot of one snippet tells the tenant side of a `diff` what to
    /// read: that snippet and its definition, and nothing else.
    #[test]
    fn mut30_a_diff_against_a_snapshot_of_one_snippet_reads_that_snippet_alone() {
        let source = world();
        let dir = Scratch::new("permute-mut30-snippet-diff-part");
        export_snippets(&source, &dir, &[SNIPPET]);
        let target = source.fork();
        put(&target, "addresses", Home::snippet(OTHER), addr("unseen"));
        put(
            &target,
            "addresses",
            Home::folder("Mid"),
            addr("unseen-too"),
        );
        let text = diff_of(&dir, &target);
        assert!(text.ends_with("\nno differences\n"), "{}", brief(&text));
        assert_eq!(asked_for(&target, "folder="), Vec::<String>::new());
        assert_eq!(asked_for(&target, "snippet=other"), Vec::<String>::new());
        assert_eq!(asked_for(&target, "/labels"), Vec::<String>::new());
        assert!(!asked_for(&target, "snippet=snip").is_empty());
    }

    /// `--snippet` wins over the folders a snapshot is limited to: the
    /// tenant side reads no folder for a comparison of a snippet.
    #[test]
    fn mut30_a_diff_of_a_snippet_reads_no_folder_of_a_snapshot_limited_to_folders() {
        let source = world();
        let dir = Scratch::new("permute-mut30-snippet-diff-folder");
        let mut client = source.client();
        export::export_with(&mut client, TSG, &dir, &names(&["Mid"]), &[], &[])
            .expect("the export works");
        let target = source.fork();
        put(&target, "addresses", Home::folder("Mid"), addr("unseen"));
        let text = diff_with(&dir, &target, &names(&[SNIPPET]));
        // The snapshot of a folder holds the snippet and not its definition.
        let changes: Vec<&str> = text
            .lines()
            .filter(|l| ["A ", "D ", "M ", "? "].iter().any(|p| l.starts_with(p)))
            .collect();
        assert_eq!(changes.len(), 1, "{text}");
        assert!(
            changes[0].starts_with("? tenant setup: not exported to "),
            "{text}"
        );
        assert_eq!(asked_for(&target, "folder="), Vec::<String>::new());
        assert!(!asked_for(&target, "snippet=snip").is_empty());
    }

    /// With `--snippet` the tenant is read where the snippet is attached,
    /// whatever folders the snapshot is limited to: a rule there that names
    /// an object to delete must refuse the plan.
    #[test]
    fn mut30_a_named_snippet_is_checked_in_its_folders_and_not_in_the_folders_of_the_snapshot() {
        let source = world();
        let dir = Scratch::new("permute-mut30-snippet-import-folder");
        let mut client = source.client();
        export::export_with(&mut client, TSG, &dir, &names(&["Side"]), &[], &[SNIPPET])
            .expect("the export works");
        let target = source.fork();
        put(
            &target,
            "addresses",
            Home::snippet(SNIPPET),
            addr("still-used"),
        );
        target.seed(
            "security-rules",
            Home::folder("Leaf"),
            &rule("leaf-rule", "still-used"),
        );
        let run = import_with(&target, &dir, false, &names(&[SNIPPET]));
        let error = format!("{:?}", run.result.as_ref().expect_err("the plan fails"));
        assert!(error.contains("still-used"), "{error}");
        assert!(error.contains("leaf-rule"), "{error}");
        assert!(!asked_for(&target, "folder=Mid").is_empty());
        assert!(!asked_for(&target, "folder=Leaf").is_empty());
        assert_eq!(asked_for(&target, "folder=Side"), Vec::<String>::new());
    }

    #[test]
    fn a_diff_limited_to_a_snippet_reads_and_reports_that_snippet_alone() {
        let source = world();
        let dir = Scratch::new("permute-snippet-diff");
        export_to(&source, &dir);
        let target = source.fork();
        put(&target, "addresses", Home::snippet(SNIPPET), addr("added"));
        put(&target, "addresses", Home::snippet(OTHER), addr("unseen"));
        put(
            &target,
            "addresses",
            Home::folder("Mid"),
            addr("unseen-too"),
        );
        let text = diff_with(&dir, &target, &names(&[SNIPPET]));
        let changes: Vec<&str> = text
            .lines()
            .filter(|l| ["A ", "D ", "M ", "? "].iter().any(|p| l.starts_with(p)))
            .collect();
        assert_eq!(changes, ["A snippet snip/addresses/added"], "{text}");
        assert_eq!(asked_for(&target, "folder="), Vec::<String>::new());
        assert_eq!(asked_for(&target, "snippet=other"), Vec::<String>::new());
    }
}

/// Item 31: `--folder` brings the folders below the named one, through the
/// model tenant.
mod folder_children {
    use super::*;

    fn addr(name: &str) -> Value {
        json!({"name": name, "fqdn": "host.example"})
    }

    fn put(sim: &Sim, folder: &str, name: &str) {
        sim.know([name.to_string()]);
        sim.seed("addresses", Home::folder(folder), &addr(name));
    }

    fn tenant() -> Sim {
        let sim = Sim::new(&[
            ("All", ""),
            ("Mid", "All"),
            ("Leaf", "Mid"),
            ("Side", "All"),
        ]);
        put(&sim, "Mid", "in-mid");
        put(&sim, "Leaf", "in-leaf");
        put(&sim, "Side", "in-side");
        sim
    }

    fn diff_folder(dir: &Path, sim: &Sim, exact: bool) -> Vec<String> {
        let folders = ["Mid".to_string()];
        let limits = diff::Limits {
            folders: &folders,
            exact,
            ..diff::Limits::default()
        };
        let mut out = Vec::new();
        let dir = dir.to_str().unwrap();
        diff::run_limited(dir, "tenant:x", limits, &mut connect_to(sim), &mut out)
            .expect("the diff works");
        let text = String::from_utf8(out).unwrap();
        let changed = |l: &&str| ["A ", "D ", "M ", "? "].iter().any(|p| l.starts_with(p));
        text.lines().filter(changed).map(str::to_string).collect()
    }

    #[test]
    fn an_export_of_a_folder_holds_the_folders_below_and_imports_in_that_scope() {
        let source = tenant();
        let dir = Scratch::new("permute-folder-children");
        let mut client = source.client();
        export::export_with(&mut client, TSG, &dir, &["Mid".to_string()], &[], &[])
            .expect("the export works");
        let files = files_of(&dir);
        assert!(files.contains_key("Mid/addresses.yaml"));
        assert!(files.contains_key("Leaf/addresses.yaml"));
        assert!(!files
            .keys()
            .any(|p| p.starts_with("Side/") || p.starts_with("All/")));
        let manifest = String::from_utf8_lossy(&files["manifest.yaml"]).into_owned();
        assert!(
            manifest.contains("filter:\n  - Mid\n  - Leaf\n"),
            "{manifest}"
        );

        // The same tenant: nothing differs, with and without the children.
        assert_eq!(diff_folder(&dir, &source, false), [""; 0]);
        assert_eq!(diff_folder(&dir, &source, true), [""; 0]);

        // A change below the named folder shows unless only it is compared.
        let target = source.fork();
        put(&target, "Leaf", "new-in-leaf");
        put(&target, "Side", "new-in-side");
        assert_eq!(
            diff_folder(&dir, &target, false),
            ["A Leaf/addresses/new-in-leaf"]
        );
        assert_eq!(diff_folder(&dir, &target, true), [""; 0]);

        // An import works in the folders of the filter, as before: it
        // deletes what `Leaf` holds beyond the snapshot and leaves `Side`.
        let run = import_into(&target, &dir, true);
        run.result.as_ref().expect("the import works");
        assert!(
            run.out.contains("delete Leaf/addresses/new-in-leaf"),
            "{}",
            run.out
        );
        assert!(!run.out.contains("new-in-side"), "{}", run.out);
        assert_eq!(diff_folder(&dir, &target, false), [""; 0]);
    }
}

/// Roadmap item 50: `import --folder` takes some folders out of a snapshot
/// and imports them as a snapshot that was exported with `--folder` is
/// imported.
mod import_folder {
    use super::*;

    fn put(sim: &Sim, folder: &str, name: &str) {
        sim.know([name.to_string()]);
        sim.seed(
            "addresses",
            Home::folder(folder),
            &json!({"name": name, "fqdn": "host.example"}),
        );
    }

    const TREE: &[(&str, &str)] = &[
        ("All", ""),
        ("Mid", "All"),
        ("Leaf", "Mid"),
        ("Side", "All"),
    ];

    fn source() -> Sim {
        let sim = Sim::new(TREE);
        put(&sim, "Mid", "in-mid");
        put(&sim, "Leaf", "in-leaf");
        put(&sim, "Side", "in-side");
        sim
    }

    /// The target lacks what the source has in `Mid`, `Leaf`, and `Side`
    /// and holds an object of its own in `Leaf` and in `Side`.
    fn target() -> Sim {
        let sim = Sim::new(TREE);
        put(&sim, "Leaf", "extra-leaf");
        put(&sim, "Side", "extra-side");
        sim
    }

    fn import_folders(sim: &Sim, from: &Path, folders: &[&str], exact: bool) -> Imported {
        let folders: Vec<String> = folders.iter().map(|f| f.to_string()).collect();
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
            folders: &folders,
            exact_folders: exact,
        };
        let result = import::run_for(
            "x",
            from.to_str().unwrap(),
            &limits,
            Mode::DryRun,
            &mut connect_to(sim),
            &mut out,
            &mut notices,
        );
        Imported {
            result,
            out: String::from_utf8(out).unwrap(),
            notices: String::from_utf8(notices).unwrap(),
        }
    }

    /// The operations of a plan, without the header and the notes.
    fn operations(plan: &str) -> Vec<String> {
        let op = |l: &&str| {
            ["create ", "update ", "delete ", "move "]
                .iter()
                .any(|p| l.starts_with(p))
        };
        plan.lines().filter(op).map(str::to_string).collect()
    }

    #[test]
    fn a_folder_of_a_full_snapshot_is_imported_like_an_export_of_that_folder() {
        let whole = Scratch::new("permute-import-folder-whole");
        export_to(&source(), &whole);
        let part = Scratch::new("permute-import-folder-part");
        let mut client = source().client();
        export::export_with(&mut client, TSG, &part, &["Mid".to_string()], &[], &[])
            .expect("the export works");

        let from_part = import_into(&target(), &part, false);
        from_part.result.as_ref().expect("the import works");
        let run = import_folders(&target(), &whole, &["Mid"], false);
        run.result.as_ref().expect("the import works");
        let ops = operations(&run.out);
        assert_eq!(
            ops,
            [
                "create Mid/addresses/in-mid",
                "create Leaf/addresses/in-leaf",
                "delete Leaf/addresses/extra-leaf",
            ],
            "{}",
            run.out
        );
        assert_eq!(ops, operations(&from_part.out));
        // Nothing of the folder that was not named, and nothing of the
        // tenant level, is planned or said to differ.
        assert!(!run.out.contains("Side"), "{}", run.out);
        assert!(!run.out.contains("tenant setup"), "{}", run.out);

        // The named folder alone.
        let run = import_folders(&target(), &whole, &["Mid"], true);
        run.result.as_ref().expect("the import works");
        assert_eq!(
            operations(&run.out),
            ["create Mid/addresses/in-mid"],
            "{}",
            run.out
        );
        assert!(!run.out.contains("extra-leaf"), "{}", run.out);

        // Without the flag the whole snapshot is imported, as before.
        let all = import_into(&target(), &whole, false);
        assert!(
            operations(&all.out).contains(&"delete Side/addresses/extra-side".to_string()),
            "{}",
            all.out
        );
    }

    #[test]
    fn a_folder_the_snapshot_lacks_is_an_error_before_the_tenant_is_read() {
        let whole = Scratch::new("permute-import-folder-unknown");
        export_to(&source(), &whole);
        let tenant = target();
        let run = import_folders(&tenant, &whole, &["Nope\u{1b}"], false);
        let error = format!("{:#}", run.result.unwrap_err());
        assert!(
            error.contains("--folder `Nope\\u{1b}` is no folder that")
                && error.contains("Folders: All, Mid, Leaf, Side"),
            "{error}"
        );
        assert!(tenant.asked().is_empty(), "{:?}", tenant.asked());
    }
}

/// Item 52: an export keeps the stored form of a secret (the command
/// always does; a test client is told to), a
/// diff sees a change of it without showing it, and only the import of
/// such a snapshot sends it.
mod secrets52 {
    use super::*;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const OTHER: &str =
        "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";
    const RADIUS: &str = "radius-server-profiles";

    fn radius(secret: &str) -> Value {
        json!({"name": "r", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": secret}]})
    }

    fn source() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(RADIUS, Home::folder("Mid"), &radius(STORED));
        sim.seed(
            "local-users",
            Home::folder("Mid"),
            &json!({"name": "u", "password": "********"}),
        );
        sim.seed(
            "bgp-auth-profiles",
            Home::folder("Mid"),
            &json!({"name": "typed", "secret": "********"}),
        );
        sim
    }

    fn export_keeping(sim: &Sim, out: &Path, keep: bool) -> Result<()> {
        let mut client = sim.client().with_stored_secrets(keep);
        export::export_of(&mut client, TSG, out, &[], &[]).map(|_| ())
    }

    fn all_text(dir: &Path) -> String {
        let mut text = String::new();
        let mut dirs = vec![dir.to_path_buf()];
        while let Some(d) = dirs.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let path = entry.unwrap().path();
                match path.is_dir() {
                    true => dirs.push(path),
                    false => text.push_str(&std::fs::read_to_string(&path).unwrap()),
                }
            }
        }
        text
    }

    fn set_secret(sim: &Sim, secret: &str) {
        sim.edit(|objects| {
            for o in objects.iter_mut().filter(|o| o.path.ends_with(RADIUS)) {
                o.value = radius(secret).as_object().unwrap().clone();
            }
        });
    }

    fn sent_bodies(sim: &Sim) -> String {
        sim.written()
            .iter()
            .filter_map(|w| w.body.as_ref().map(Value::to_string))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_default_export_holds_the_placeholder_and_one_with_secrets_the_stored_form() {
        let base = Scratch::new("secrets52-export");
        let sim = source();
        let plain = base.join("plain");
        export_keeping(&sim, &plain, false).unwrap();
        let text = all_text(&plain);
        assert!(!text.contains("-AQ=="), "{text}");
        assert!(!text.contains("secrets: kept") && !text.contains(snapshot::SECRETS_MARKER));
        assert!(text.contains(snapshot::SECRET_PLACEHOLDER));

        let kept = base.join("kept");
        export_keeping(&sim, &kept, true).unwrap();
        let profile =
            std::fs::read_to_string(kept.join("Mid").join(format!("{RADIUS}.yaml"))).unwrap();
        assert!(profile.contains(STORED), "{profile}");
        let manifest = std::fs::read_to_string(kept.join("manifest.yaml")).unwrap();
        assert!(manifest.contains("secrets: all\n"), "{manifest}");
        assert!(manifest.contains(snapshot::SECRETS_MARKER), "{manifest}");
        // A mask and a text that is no stored form are never kept.
        let text = all_text(&kept);
        assert!(
            !text.contains("********") && !text.contains("plain text"),
            "{text}"
        );
        assert_eq!(
            text.matches(snapshot::SECRET_PLACEHOLDER).count(),
            1,
            "{text}"
        );
        // The listing masks a local user's password; the hash comes from
        // the answer by id, read once although two folders list the user.
        let users = std::fs::read_to_string(kept.join("Mid").join("local-users.yaml")).unwrap();
        assert!(users.contains("password: $5$simsalt$"), "{users}");
        let by_id = sim
            .asked()
            .iter()
            .filter(|url| url.contains("/local-users/"))
            .count();
        assert_eq!(by_id, 1, "{:?}", sim.asked());
    }

    /// A password hash is in the snapshot and nowhere else: `diff` and a
    /// plan never print it, the tenant it came from diffs clean, and no
    /// write sends it, because the API would hash it again.
    #[test]
    fn a_password_hash_is_kept_and_never_printed_or_sent() {
        let base = Scratch::new("secrets53-hash");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true).unwrap();
        let same = diff_of(&kept, &sim);
        assert!(same.contains("no differences"), "{same}");

        // Another password in the tenant: one line, neither hash.
        let changed = sim.fork();
        changed.edit(|objects| {
            for o in objects
                .iter_mut()
                .filter(|o| o.path.ends_with("/local-users"))
            {
                o.value
                    .insert("password".to_string(), Value::from("*********"));
            }
        });
        let other = diff_of(&kept, &changed);
        assert!(other.contains("M Mid/local-users/u\n"), "{other}");
        assert!(!other.contains("$5$simsalt$"), "{other}");
        assert!(
            other.contains(&format!("+password: {}", snapshot::SECRET_SHOWN_CHANGED)),
            "{other}"
        );

        let target = sim.emptied();
        let done = import_into(&target, &kept, true);
        done.result.as_ref().unwrap();
        assert!(
            !done.out.contains("$5$simsalt$") && !done.notices.contains("$5$simsalt$"),
            "{}",
            done.out
        );
        let sent = sent_bodies(&target);
        assert!(!sent.contains("$5$simsalt$"), "{sent}");
    }

    /// An object that cannot be written (a gateway whose key the snapshot
    /// does not hold in a form that can be sent) takes what names it out
    /// of the plan, so an apply ends well where it used to stop at the
    /// tunnel the tenant refuses. The model refuses a create that names an
    /// object it does not hold.
    #[test]
    fn what_names_an_object_that_is_not_written_is_held_back_and_the_apply_ends_well() {
        let base = Scratch::new("holdback55");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.know(["gw".to_string()]);
        sim.seed(
            "ike-gateways",
            Home::folder("Mid"),
            &json!({"name": "gw", "authentication": {"pre_shared_key": {"key": "********"}}}),
        );
        sim.seed(
            "ipsec-tunnels",
            Home::folder("Mid"),
            &json!({"name": "tun", "auto_key": {"ike_gateway": [{"name": "gw"}]}}),
        );
        sim.seed(
            "addresses",
            Home::folder("Mid"),
            &json!({"name": "host", "fqdn": "host.example"}),
        );
        let dir = base.join("snap");
        export_keeping(&sim, &dir, true).unwrap();
        let target = sim.emptied();
        let done = import_into(&target, &dir, true);
        done.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:#}\n{}", done.out));
        assert!(
            done.out.contains("applied all 1 operation(s)"),
            "{}",
            done.out
        );
        assert!(
            done.out
                .contains("? Mid/ike-gateways/gw: it holds a secret"),
            "{}",
            done.out
        );
        assert!(
            done.out.contains(
                "? Mid/ipsec-tunnels/tun: its `auto_key.ike_gateway.name` names `gw`, which this \
                 plan does not create"
            ),
            "{}",
            done.out
        );
        let urls: Vec<String> = target.written().iter().map(|w| w.url.clone()).collect();
        assert!(urls.iter().all(|u| u.ends_with("/addresses")), "{urls:?}");
    }

    /// The API never gives a password out, so an import creates a local
    /// user with a password it makes. The passwords are written to a file
    /// only the user can read before anything is sent, the path is in the
    /// notices, and nothing prints a password. A user the tenant already
    /// has is left as it is.
    #[test]
    fn a_created_local_user_gets_a_new_password_in_a_file() {
        let base = Scratch::new("secrets56-password");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true).unwrap();
        let target = sim.emptied();
        import::passwords_into(Some(&base));
        let dry = import_into(&target, &kept, false);
        assert!(
            dry.out.contains("create Mid/local-users/u\n"),
            "{}",
            dry.out
        );
        assert!(
            dry.out
                .contains("note: 1 object(s) are created with a new random password"),
            "{}",
            dry.out
        );
        assert!(target.written().is_empty());
        assert!(
            !dry.notices.contains("scmuggler-passwords-"),
            "{}",
            dry.notices
        );

        let done = import_into(&target, &kept, true);
        done.result.as_ref().unwrap();
        let all = format!("{}{}", done.out, done.notices);
        assert!(!all.contains(snapshot::PASSWORD_PREFIX), "{all}");
        let line = done
            .notices
            .lines()
            .find(|l| l.contains("scmuggler-passwords-"))
            .unwrap_or_else(|| panic!("{}", done.notices));
        let path = line
            .split(" are in ")
            .nth(1)
            .and_then(|rest| rest.split(" (mode 600)").next())
            .unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(Path::new(path).starts_with(&*base), "{path}");
        assert!(
            text.contains("name: u\n") && text.contains("place: folder Mid\n"),
            "{text}"
        );
        let password = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("password: "))
            .unwrap();
        assert!(password.starts_with(snapshot::PASSWORD_PREFIX), "{text}");
        // That is the password the create carried.
        let sent = sent_bodies(&target);
        assert!(sent.contains(password), "{sent}");
        // The user is now in the tenant: a second run creates nothing and
        // writes no file.
        let again = import_into(&target, &kept, true);
        again.result.as_ref().unwrap();
        assert!(!again.out.contains("local-users"), "{}", again.out);
        assert!(
            !again.notices.contains("scmuggler-passwords-"),
            "{}",
            again.notices
        );
        import::passwords_into(None);
    }

    /// A user that two folders list is read by id once, and both files
    /// hold the hash.
    #[test]
    fn rev53_mut_a_user_two_folders_list_is_read_by_id_once() {
        let base = Scratch::new("rev53-mut-once");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "local-users",
            Home::folder("All"),
            &json!({"name": "u", "password": "********"}),
        );
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true).unwrap();
        for folder in ["All", "Mid"] {
            let users =
                std::fs::read_to_string(kept.join(folder).join("local-users.yaml")).unwrap();
            assert!(users.contains("password: $5$simsalt$"), "{folder}: {users}");
        }
        let by_id = sim
            .asked()
            .iter()
            .filter(|url| url.contains("/local-users/"))
            .count();
        assert_eq!(by_id, 1, "{:?}", sim.asked());
        // Without kept secrets nothing is read by id.
        let plain_sim = sim.fork();
        export_keeping(&plain_sim, &base.join("plain"), false).unwrap();
        assert!(
            !plain_sim
                .asked()
                .iter()
                .any(|url| url.contains("/local-users/")),
            "{:?}",
            plain_sim.asked()
        );
    }

    /// The user of a snippet gets its hash from the answer by id too.
    #[test]
    fn rev53_mut_a_user_of_a_snippet_is_read_by_id() {
        let base = Scratch::new("rev53-mut-snippet");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet("s");
        sim.seed(
            "local-users",
            Home::snippet("s"),
            &json!({"name": "u", "password": "********"}),
        );
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true).unwrap();
        let users = std::fs::read_to_string(kept.join("snippets/s/local-users.yaml")).unwrap();
        assert!(users.contains("password: $5$simsalt$"), "{users}");
        assert!(!all_text(&kept).contains("********"));
    }

    #[test]
    fn a_snapshot_with_secrets_is_imported_with_them_and_the_plan_shows_none() {
        let base = Scratch::new("secrets52-import");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true).unwrap();
        let target = sim.emptied();
        let done = import_into(&target, &kept, true);
        done.result.as_ref().unwrap();
        assert!(
            !done.out.contains("-AQ==") && !done.notices.contains("-AQ=="),
            "{}",
            done.out
        );
        assert!(
            done.out
                .contains(&format!("+    secret: {}", snapshot::SECRET_SHOWN)),
            "{}",
            done.out
        );
        assert!(
            done.out
                .contains("note: 1 operation(s) send a secret in the form the snapshot holds it"),
            "{}",
            done.out
        );
        assert!(
            !done.out.contains("stored by another tenant"),
            "{}",
            done.out
        );
        let sent = sent_bodies(&target);
        assert!(sent.contains(STORED), "{sent}");
        assert!(
            !sent.contains(snapshot::SECRET_PLACEHOLDER) && !sent.contains("********"),
            "{sent}"
        );
        // The typed secret is still never written; the user gets a new
        // password (`a_created_local_user_gets_a_new_password_in_a_file`).
        assert!(
            done.out.contains("create Mid/local-users/u\n"),
            "{}",
            done.out
        );
        assert!(
            done.out
                .contains("? Mid/bgp-auth-profiles/typed: it holds a secret"),
            "{}",
            done.out
        );
        let after = diff_of(&kept, &target);
        assert!(!after.contains("radius"), "{after}");
    }

    #[test]
    fn a_changed_secret_is_a_difference_that_shows_neither_value() {
        let base = Scratch::new("secrets52-diff");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true).unwrap();
        assert!(diff_of(&kept, &sim).contains("no differences"));
        set_secret(&sim, OTHER);
        let text = diff_of(&kept, &sim);
        assert!(text.contains(&format!("M Mid/{RADIUS}/r\n")), "{text}");
        assert!(
            text.contains(&format!("-    secret: {}", snapshot::SECRET_SHOWN)),
            "{text}"
        );
        assert!(
            text.contains(&format!("+    secret: {}", snapshot::SECRET_SHOWN_CHANGED)),
            "{text}"
        );
        assert!(!text.contains("-AQ=="), "{text}");
        let plan = import_into(&sim, &kept, false);
        assert!(
            plan.out.contains(&format!("update Mid/{RADIUS}/r\n")),
            "{}",
            plan.out
        );
        assert!(!plan.out.contains("-AQ=="), "{}", plan.out);
        assert!(sim.written().is_empty());
    }

    #[test]
    fn a_default_snapshot_sees_no_changed_secret_and_sends_none() {
        let base = Scratch::new("secrets52-default");
        let sim = source();
        let plain = base.join("plain");
        export_keeping(&sim, &plain, false).unwrap();
        set_secret(&sim, OTHER);
        assert!(diff_of(&plain, &sim).contains("no differences"));
        let target = sim.emptied();
        let done = import_into(&target, &plain, true);
        done.result.as_ref().unwrap();
        assert!(
            done.out
                .contains(&format!("? Mid/{RADIUS}/r: it holds a secret")),
            "{}",
            done.out
        );
        assert!(!sent_bodies(&target).contains("-AQ=="));
    }

    /// A stored form typed into a snapshot that does not say it keeps
    /// secrets is the placeholder to every reader.
    #[test]
    fn a_stored_form_typed_into_a_default_snapshot_is_never_sent() {
        let base = Scratch::new("secrets52-typed");
        let sim = source();
        let plain = base.join("plain");
        export_keeping(&sim, &plain, false).unwrap();
        let file = plain.join("Mid").join(format!("{RADIUS}.yaml"));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains(snapshot::SECRET_PLACEHOLDER));
        let quoted = format!("\"{}\"", snapshot::SECRET_PLACEHOLDER);
        let typed = match text.contains(&quoted) {
            true => text.replace(&quoted, &format!("\"{OTHER}\"")),
            false => text.replace(snapshot::SECRET_PLACEHOLDER, &format!("\"{OTHER}\"")),
        };
        assert!(typed.contains(OTHER), "{typed}");
        std::fs::write(&file, typed).unwrap();
        assert!(diff_of(&plain, &sim).contains("no differences"));
        let target = sim.emptied();
        let done = import_into(&target, &plain, true);
        done.result.as_ref().unwrap();
        assert!(
            done.out
                .contains(&format!("? Mid/{RADIUS}/r: it holds a secret")),
            "{}",
            done.out
        );
        assert!(!sent_bodies(&target).contains("-AQ=="));
        assert!(!done.out.contains("-AQ=="), "{}", done.out);
    }

    #[test]
    fn a_snapshot_with_secrets_and_one_without_compare_without_them() {
        let base = Scratch::new("secrets52-mixed");
        let sim = source();
        let (kept, plain) = (base.join("kept"), base.join("plain"));
        export_keeping(&sim, &kept, true).unwrap();
        set_secret(&sim, OTHER);
        export_keeping(&sim, &plain, false).unwrap();
        for (a, b) in [(&kept, &plain), (&plain, &kept)] {
            let mut out = Vec::new();
            let mut none = |_: &str| -> Result<(ScmClient, String)> { unreachable!() };
            diff::run_in(
                a.to_str().unwrap(),
                b.to_str().unwrap(),
                &[],
                &[],
                &[],
                &mut none,
                &mut out,
            )
            .unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.contains("no differences") && !text.contains("-AQ=="),
                "{text}"
            );
        }
    }

    #[test]
    fn a_client_that_was_not_told_to_refuses_a_stored_secret_before_anything_is_sent() {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        let (_, c) = client::collection_named(RADIUS).unwrap();
        let object = radius(STORED);
        let e = sim
            .client()
            .create_in(c, client::Container::Folder("Mid"), &object)
            .unwrap_err();
        assert!(e.to_string().contains("stored secret"), "{e}");
        assert!(sim.written().is_empty() && sim.asked().is_empty());
        sim.client()
            .with_stored_secrets(true)
            .create_in(c, client::Container::Folder("Mid"), &object)
            .unwrap();
        assert_eq!(sim.written().len(), 1);
        // The placeholder is refused either way.
        let e = sim
            .client()
            .with_stored_secrets(true)
            .create_in(
                c,
                client::Container::Folder("Mid"),
                &radius(snapshot::SECRET_PLACEHOLDER),
            )
            .unwrap_err();
        assert!(e.to_string().contains("secret field"), "{e}");
    }

    /// A tenant does not take a secret another tenant stored (seen live
    /// on 2026-12-24: it keeps the stored text as the secret itself, or
    /// refuses it). Such a secret is never sent: its object is left out,
    /// the snapshot gets a file that lists the place, and the value the
    /// user writes there is what the next import sends.
    #[test]
    fn a_secret_another_tenant_stored_comes_from_the_file_of_missing_secrets() {
        let base = Scratch::new("secrets66-other");
        let sim = source();
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let target = sim.emptied();
        let plan = import_into(&target, &kept, false);
        assert!(
            !plan.out.contains("create Mid/radius-server-profiles/r"),
            "{}",
            plan.out
        );
        assert!(
            plan.out
                .contains("1 secret(s) of the snapshot cannot be sent (another tenant stored"),
            "{}",
            plan.out
        );
        let file = kept.join(snapshot::MISSING_SECRETS_FILE);
        let place = "Mid/radius-server-profiles/r/server[s1].secret";
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text, format!("{place}: \"\"\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // An apply without the value sends no stored secret of the other
        // tenant.
        let run = import_into(&target, &kept, true);
        assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
        let sent = |sim: &Sim| {
            let bodies: Vec<String> = sim
                .written()
                .iter()
                .filter_map(|w| w.body.as_ref().map(crate::json::to_string))
                .collect();
            bodies.join("\n")
        };
        assert!(!sent(&target).contains("-AQ=="), "{}", sent(&target));
        // With the value in the file the profile is created with it.
        std::fs::write(&file, format!("{place}: \"given by the user\"\n")).unwrap();
        private(&file);
        let plan = import_into(&target, &kept, false);
        assert!(
            plan.out.contains("create Mid/radius-server-profiles/r"),
            "{}",
            plan.out
        );
        assert!(
            plan.out
                .contains("1 object(s) are written with a secret from missing-secrets.yaml"),
            "{}",
            plan.out
        );
        assert!(!plan.out.contains("given by the user"), "{}", plan.out);
        let run = import_into(&target, &kept, true);
        assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
        assert!(!run.out.contains("given by the user"), "{}", run.out);
        assert!(
            sent(&target).contains(r#""secret":"given by the user""#),
            "{}",
            sent(&target)
        );
        assert!(!sent(&target).contains("-AQ=="), "{}", sent(&target));
        // The tenant now holds the profile, and the next run has nothing
        // to do for it.
        let again = import_into(&target, &kept, false);
        assert!(
            !again.out.contains("radius-server-profiles"),
            "{}",
            again.out
        );
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{place}: \"given by the user\"\n")
        );
    }

    fn rev66_import(sim: &Sim, from: &Path, map: &[&str], collections: &[&str]) -> Imported {
        let map: Vec<String> = map.iter().map(|f| f.to_string()).collect();
        let collections: Vec<String> = collections.iter().map(|f| f.to_string()).collect();
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &map,
            collections: &collections,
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
            from.to_str().unwrap(),
            &limits,
            Mode::DryRun,
            &mut connect_to(sim),
            &mut out,
            &mut notices,
        );
        Imported {
            result,
            out: String::from_utf8(out).unwrap(),
            notices: String::from_utf8(notices).unwrap(),
        }
    }

    /// With `--map-folder` the snapshot is held in memory, so the file of
    /// missing secrets is neither written nor read.
    #[test]
    fn rev66_bug_map_folder_still_writes_and_reads_the_file_of_missing_secrets() {
        let base = Scratch::new("rev66-map");
        let sim = source();
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let target = Sim::new(&[("All", ""), ("Other", "All")]);
        let plan = rev66_import(&target, &kept, &["Mid=Other"], &[]);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(
            !plan.out.contains("create Other/radius-server-profiles/r"),
            "{}",
            plan.out
        );
        let file = kept.join(snapshot::MISSING_SECRETS_FILE);
        assert!(
            file.exists(),
            "no template was written\n{}\n{}",
            plan.out,
            plan.notices
        );
        let text = std::fs::read_to_string(&file).unwrap();
        let place = text.split(": \"\"").next().unwrap().to_string();
        std::fs::write(&file, format!("{place}: \"given by the user\"\n")).unwrap();
        private(&file);
        let plan = rev66_import(&target, &kept, &["Mid=Other"], &[]);
        assert!(
            plan.out.contains("create Other/radius-server-profiles/r"),
            "{}",
            plan.out
        );
    }

    /// The same, for the read alone: a value under either folder name is
    /// never used with `--map-folder`.
    #[test]
    fn rev66_bug_map_folder_reads_a_value_of_the_file() {
        let base = Scratch::new("rev66-map-read");
        let sim = source();
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let target = Sim::new(&[("All", ""), ("Other", "All")]);
        let file = kept.join(snapshot::MISSING_SECRETS_FILE);
        std::fs::write(
            &file,
            "Mid/radius-server-profiles/r/server[s1].secret: \"given\"\n\
             Other/radius-server-profiles/r/server[s1].secret: \"given\"\n",
        )
        .unwrap();
        private(&file);
        let plan = rev66_import(&target, &kept, &["Mid=Other"], &[]);
        assert!(
            plan.out.contains("create Other/radius-server-profiles/r"),
            "{}",
            plan.out
        );
    }

    /// An object the other tenant already holds with the same content is
    /// not left out of anything, and no secret is needed for it.
    #[test]
    fn rev66_bug_an_object_the_tenant_already_has_needs_no_secret() {
        let base = Scratch::new("rev66-same-content");
        let sim = source();
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let plan = import_into(&sim, &kept, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(!plan.out.contains("radius-server-profiles"), "{}", plan.out);
        assert!(
            !plan.out.contains("cannot be sent") && !plan.out.contains("are left out"),
            "{}",
            plan.out
        );
        assert!(!kept.join(snapshot::MISSING_SECRETS_FILE).exists());
    }

    /// Mutation review of item 67. A place is needed when a note is about
    /// its own object. An object the tenant already has gets no place
    /// because another object, whose label only starts with its label,
    /// is left out for its secret.
    #[test]
    fn rev67_mut_a_note_about_another_object_whose_label_starts_alike_needs_no_place() {
        let base = Scratch::new("rev67-mut-prefix");
        let sim = source();
        let mut second = radius(STORED);
        second
            .as_object_mut()
            .unwrap()
            .insert("name".to_string(), json!("r2"));
        sim.seed(RADIUS, Home::folder("Mid"), &second);
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let target = sim.fork();
        target.edit(|objects| {
            objects.retain(|o| o.value.get("name").and_then(Value::as_str) != Some("r2"));
        });
        let plan = import_into(&target, &kept, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(
            plan.out.contains("? Mid/radius-server-profiles/r2: "),
            "{}",
            plan.out
        );
        let text = std::fs::read_to_string(kept.join(snapshot::MISSING_SECRETS_FILE)).unwrap();
        assert_eq!(
            text,
            "Mid/radius-server-profiles/r2/server[s1].secret: \"\"\n"
        );
    }

    /// A service connection is listed without a `folder`, so its stored
    /// BGP secret of another tenant is still sent.
    #[test]
    fn rev66_bug_a_stored_secret_of_an_object_without_a_folder_field_is_not_sent() {
        let base = Scratch::new("rev66-nofolder");
        let sim = Sim::new(&[("All", ""), ("Service Connections", "All")]);
        sim.seed(
            "service-connections",
            Home::folder("Service Connections"),
            &json!({"name": "sc", "region": "us-east-1", "onboarding_type": "classic",
                    "protocol": {"bgp": {"enable": true, "peer_as": "65000", "secret": STORED}}}),
        );
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        // The API lists a service connection without `folder` (seen live,
        // and so does tests/fixtures/api/service-connections.json); the
        // model adds one, which is taken out here.
        let file = kept
            .join("Service Connections")
            .join("service-connections.yaml");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains(STORED), "{text}");
        let text = text.replace("- folder: Service Connections\n  ", "- ");
        assert!(!text.contains("folder"), "{text}");
        std::fs::write(&file, text).unwrap();
        private(&file);
        let target = sim.emptied();
        let run = import_into(&target, &kept, true);
        let sent = sent_bodies(&target);
        assert!(!sent.contains("-AQ=="), "{sent}\n{}", run.out);
        assert!(
            kept.join(snapshot::MISSING_SECRETS_FILE).exists(),
            "{}",
            run.out
        );
    }

    /// A plan that fails because an object with a missing secret is not
    /// updated still lists the secret the user must give, or the user
    /// never learns its place.
    #[test]
    fn rev66_bug_a_plan_that_fails_for_a_missing_secret_still_writes_the_file() {
        let base = Scratch::new("rev66-failed");
        let gateway = |profile: &str, secret: &str| {
            json!({"name": "gw",
                   "authentication": {"pre_shared_key": {"key": secret}},
                   "protocol": {"ikev1": {"ike_crypto_profile": profile}},
                   "peer_address": {"ip": "192.0.2.1"}})
        };
        let crypto = |name: &str| json!({"name": name, "hash": ["sha256"]});
        let a = Sim::new(&[("All", ""), ("Mid", "All")]);
        a.seed("ike-crypto-profiles", Home::folder("Mid"), &crypto("p2"));
        a.seed("ike-gateways", Home::folder("Mid"), &gateway("p2", STORED));
        let b = Sim::new(&[("All", ""), ("Mid", "All")]);
        b.seed("ike-crypto-profiles", Home::folder("Mid"), &crypto("p1"));
        b.seed("ike-gateways", Home::folder("Mid"), &gateway("p1", OTHER));
        let kept = base.join("kept");
        let mut client = a.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let plan = import_into(&b, &kept, false);
        assert!(plan.result.is_err(), "{}", plan.out);
        assert!(
            kept.join(snapshot::MISSING_SECRETS_FILE).exists(),
            "{:?}\n{}",
            plan.result,
            plan.notices
        );
    }

    /// An empty file gives no value and is no error.
    #[test]
    fn rev66_bug_an_empty_file_of_missing_secrets_is_no_error() {
        let base = Scratch::new("rev66-empty");
        let sim = source();
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        std::fs::write(kept.join(snapshot::MISSING_SECRETS_FILE), "").unwrap();
        private(&kept.join(snapshot::MISSING_SECRETS_FILE));
        let plan = import_into(&sim.emptied(), &kept, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
    }

    /// The same snapshot into the tenant that stored its secrets sends
    /// them as they are and writes no file.
    #[test]
    fn a_secret_the_same_tenant_stored_is_sent_as_it_is() {
        let base = Scratch::new("secrets66-same");
        let sim = source();
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &kept, &[], &[]).unwrap();
        let plan = import_into(&sim.emptied(), &kept, false);
        assert!(
            plan.out.contains("create Mid/radius-server-profiles/r"),
            "{}",
            plan.out
        );
        assert!(!kept.join(snapshot::MISSING_SECRETS_FILE).exists());
    }

    /// Mutation review of item 66: this side of a comparison with the
    /// secrets no request can carry handed out as `missing` says.
    fn rev66_mut_side(
        dir: &Path,
        keeps: bool,
        missing: diff::MissingSecrets,
    ) -> (Snapshot, std::sync::Arc<diff::MissingSecrets>) {
        let missing = std::sync::Arc::new(missing);
        let side = Snapshot::open(dir)
            .unwrap()
            .secrets_as(keeps)
            .with_missing_secrets(missing.clone());
        (side, missing)
    }

    fn rev66_mut_values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn rev66_mut_places(
        places: &std::sync::Mutex<std::collections::BTreeMap<String, String>>,
    ) -> Vec<String> {
        places.lock().unwrap().keys().cloned().collect()
    }

    const REV66_MUT_PLACE: &str = "Mid/radius-server-profiles/r/server[s1].secret";

    /// A snapshot without kept secrets holds the placeholder. The value
    /// of the file takes its place, also for the tenant that was
    /// exported, and the client sends it although the snapshot keeps no
    /// secrets.
    #[test]
    fn rev66_mut_a_placeholder_takes_the_value_of_the_file_and_is_sent() {
        let base = Scratch::new("rev66-mut-unread");
        let sim = source();
        let plain = base.join("plain");
        export_keeping(&sim, &plain, false).unwrap();
        let file = plain.join(snapshot::MISSING_SECRETS_FILE);
        std::fs::write(&file, format!("{REV66_MUT_PLACE}: \"given by the user\"\n")).unwrap();
        private(&file);
        let target = sim.emptied();
        let run = import_into(&target, &plain, true);
        assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
        let sent = sent_bodies(&target);
        assert!(sent.contains(r#""secret":"given by the user""#), "{sent}");
    }

    /// The copy a folder lists of an object of a folder the snapshot does
    /// not hold takes no value of the file and is not recorded.
    #[test]
    fn rev66_mut_a_copy_of_a_folder_the_snapshot_lacks_is_neither_filled_nor_recorded() {
        let base = Scratch::new("rev66-mut-copy");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(RADIUS, Home::folder("All"), &radius(STORED));
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &["Mid".to_string()], &[]).unwrap();
        let place = "All/radius-server-profiles/r/server[s1].secret";
        let (side, missing) = rev66_mut_side(
            &kept,
            true,
            diff::MissingSecrets {
                values: rev66_mut_values(&[(place, "given")]),
                foreign: true,
                records: true,
                ..Default::default()
            },
        );
        let items = side.listing("Mid", RADIUS).unwrap().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["folder"], "All");
        assert_eq!(
            items[0]["server"][0]["secret"],
            snapshot::SECRET_PLACEHOLDER
        );
        assert!(rev66_mut_places(&missing.filled).is_empty());
        assert!(rev66_mut_places(&missing.lacking).is_empty());
    }

    /// A side that does not record (the tenant side) takes no value and
    /// records no place, and an own object of the recording side does
    /// both.
    #[test]
    fn rev66_mut_only_a_recording_side_fills_and_records() {
        let base = Scratch::new("rev66-mut-records");
        let kept = base.join("kept");
        let mut client = source().client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        for (records, given) in [(false, true), (false, false), (true, true), (true, false)] {
            let values = match given {
                true => rev66_mut_values(&[(REV66_MUT_PLACE, "given")]),
                false => BTreeMap::new(),
            };
            let (side, missing) = rev66_mut_side(
                &kept,
                true,
                diff::MissingSecrets {
                    values,
                    foreign: true,
                    records,
                    ..Default::default()
                },
            );
            let items = side.listing("Mid", RADIUS).unwrap().unwrap();
            let secret = &items[0]["server"][0]["secret"];
            let place = vec![REV66_MUT_PLACE.to_string()];
            let none: Vec<String> = Vec::new();
            match (records, given) {
                (true, true) => {
                    assert_eq!(snapshot::plain_text(secret).as_deref(), Some("given"));
                    assert_eq!(rev66_mut_places(&missing.filled), place);
                    assert_eq!(rev66_mut_places(&missing.lacking), none);
                }
                (true, false) => {
                    assert_eq!(*secret, snapshot::SECRET_PLACEHOLDER);
                    assert_eq!(rev66_mut_places(&missing.filled), none);
                    assert_eq!(rev66_mut_places(&missing.lacking), place);
                }
                (false, _) => {
                    assert_eq!(*secret, snapshot::SECRET_PLACEHOLDER);
                    assert_eq!(rev66_mut_places(&missing.filled), none);
                    assert_eq!(rev66_mut_places(&missing.lacking), none);
                }
            }
        }
    }

    /// The place of a snippet's object starts with `snippet <name>`, also
    /// for an item of the snippet's file that does not name its snippet.
    #[test]
    fn rev66_mut_the_place_of_a_snippet_object_names_the_snippet() {
        let base = Scratch::new("rev66-mut-snippet");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet(SNIPPET);
        sim.attach("Mid", SNIPPET);
        sim.seed(RADIUS, Home::snippet(SNIPPET), &radius(STORED));
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let place = format!("snippet {SNIPPET}/radius-server-profiles/r/server[s1].secret");
        let foreign = || diff::MissingSecrets {
            foreign: true,
            records: true,
            ..Default::default()
        };
        let (side, missing) = rev66_mut_side(&kept, true, foreign());
        let items = side.snippet_listing(SNIPPET, RADIUS).unwrap().unwrap();
        assert_eq!(
            items[0]["server"][0]["secret"],
            snapshot::SECRET_PLACEHOLDER
        );
        assert_eq!(rev66_mut_places(&missing.lacking), vec![place.clone()]);
        // The folder's copy of it has the same place.
        let (side, missing) = rev66_mut_side(&kept, true, foreign());
        let items = side.listing("Mid", RADIUS).unwrap().unwrap();
        assert_eq!(items[0]["snippet"], SNIPPET);
        assert_eq!(rev66_mut_places(&missing.lacking), vec![place.clone()]);
        // Without the `snippet` key the listed place counts.
        let file = kept
            .join("snippets")
            .join(SNIPPET)
            .join(format!("{RADIUS}.yaml"));
        let text = std::fs::read_to_string(&file).unwrap();
        let line = format!("  snippet: {SNIPPET}\n");
        assert!(text.contains(&line), "{text}");
        std::fs::write(&file, text.replace(&line, "")).unwrap();
        let (side, missing) = rev66_mut_side(&kept, true, foreign());
        let items = side.snippet_listing(SNIPPET, RADIUS).unwrap().unwrap();
        assert!(items[0].get("snippet").is_none());
        assert_eq!(rev66_mut_places(&missing.lacking), vec![place]);
    }

    /// The copy a folder lists of an object of a snippet the snapshot
    /// does not hold takes no value of the file and is not recorded.
    #[test]
    fn rev66_mut_a_copy_of_a_snippet_the_snapshot_lacks_is_neither_filled_nor_recorded() {
        let base = Scratch::new("rev66-mut-snippet-copy");
        let kept = base.join("kept");
        let mut client = source().client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let file = kept.join("Mid").join(format!("{RADIUS}.yaml"));
        let mut text = std::fs::read_to_string(&file).unwrap();
        text.push_str("  snippet: gone\n");
        std::fs::write(&file, text).unwrap();
        let place = "snippet gone/radius-server-profiles/r/server[s1].secret";
        let (side, missing) = rev66_mut_side(
            &kept,
            true,
            diff::MissingSecrets {
                values: rev66_mut_values(&[(place, "given")]),
                foreign: true,
                records: true,
                ..Default::default()
            },
        );
        let items = side.listing("Mid", RADIUS).unwrap().unwrap();
        assert_eq!(items[0]["snippet"], "gone");
        assert_eq!(
            items[0]["server"][0]["secret"],
            snapshot::SECRET_PLACEHOLDER
        );
        assert!(rev66_mut_places(&missing.filled).is_empty());
        assert!(rev66_mut_places(&missing.lacking).is_empty());
    }

    /// The password a create makes anew, and the key and passphrase of a
    /// certificate, have their own ways: the file gives them no value and
    /// they are not recorded.
    #[test]
    fn rev66_mut_a_new_password_and_a_certificate_key_take_nothing_from_the_file() {
        let base = Scratch::new("rev66-mut-skip");
        let sim = source();
        sim.seed(
            "certificates",
            Home::folder("Mid"),
            &json!({"name": "server",
                    "public_key": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}),
        );
        sim.give_key("server");
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        // The side keeps no secrets here, so each of the three is the
        // placeholder before the file is looked at.
        let plain = Snapshot::open(&kept).unwrap().secrets_as(false);
        let user = plain.listing("Mid", "local-users").unwrap().unwrap();
        let cert = plain.listing("Mid", "certificates").unwrap().unwrap();
        assert_eq!(user[0]["password"], snapshot::SECRET_PLACEHOLDER);
        assert_eq!(cert[0]["private_key"], snapshot::SECRET_PLACEHOLDER);
        assert_eq!(cert[0]["passphrase"], snapshot::SECRET_PLACEHOLDER);
        let (side, missing) = rev66_mut_side(
            &kept,
            false,
            diff::MissingSecrets {
                values: rev66_mut_values(&[
                    ("Mid/local-users/u/password", "given"),
                    ("Mid/certificates/server/private_key", "given"),
                    ("Mid/certificates/server/passphrase", "given"),
                ]),
                foreign: true,
                records: true,
                ..Default::default()
            },
        );
        assert_eq!(side.listing("Mid", "local-users").unwrap().unwrap(), user);
        assert_eq!(side.listing("Mid", "certificates").unwrap().unwrap(), cert);
        assert!(rev66_mut_places(&missing.filled).is_empty());
        assert!(rev66_mut_places(&missing.lacking).is_empty());
    }

    /// What is refused as a file of missing secrets: a directory, a file
    /// over 1 MiB, and a value that is no text.
    #[test]
    fn rev66_mut_a_file_of_missing_secrets_of_another_kind_is_refused() {
        let base = Scratch::new("rev66-mut-read");
        let sim = source();
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let file = kept.join(snapshot::MISSING_SECRETS_FILE);
        let target = sim.emptied();
        let failed = |why: &str| {
            let plan = import_into(&target, &kept, false);
            let e = format!("{:?}", plan.result.as_ref().err());
            assert!(plan.result.is_err(), "{why}: {}", plan.out);
            assert!(e.contains(snapshot::MISSING_SECRETS_FILE), "{why}: {e}");
            assert!(target.written().is_empty());
            e
        };
        std::fs::create_dir(&file).unwrap();
        private(&file);
        let e = failed("a directory");
        assert!(e.contains("is no regular file"), "{e}");
        std::fs::remove_dir(&file).unwrap();
        let long = "a".repeat((1 << 20) + 1);
        std::fs::write(&file, format!("{REV66_MUT_PLACE}: \"{long}\"\n")).unwrap();
        private(&file);
        let e = failed("more than 1 MiB");
        assert!(e.contains("is no regular file of at most 1 MiB"), "{e}");
        std::fs::write(&file, format!("{REV66_MUT_PLACE}: 5\n")).unwrap();
        private(&file);
        let e = failed("a number");
        assert!(e.contains("no text"), "{e}");
        // The same place with a text is taken.
        std::fs::write(&file, format!("{REV66_MUT_PLACE}: \"5\"\n")).unwrap();
        private(&file);
        let plan = import_into(&target, &kept, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(
            plan.out.contains("create Mid/radius-server-profiles/r"),
            "{}",
            plan.out
        );
    }

    /// A run that adds no place leaves the file as it is: it is not
    /// written again.
    #[cfg(unix)]
    #[test]
    fn rev66_mut_a_file_that_lists_every_place_is_not_written_again() {
        use std::os::unix::fs::MetadataExt;
        let base = Scratch::new("rev66-mut-again");
        let sim = source();
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let target = sim.emptied();
        let file = kept.join(snapshot::MISSING_SECRETS_FILE);
        import_into(&target, &kept, false).result.unwrap();
        let first = std::fs::metadata(&file).unwrap().ino();
        let plan = import_into(&target, &kept, false);
        plan.result.as_ref().unwrap();
        assert!(
            plan.notices.contains("1 value(s) are needed"),
            "{}",
            plan.notices
        );
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), first);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{REV66_MUT_PLACE}: \"\"\n")
        );
    }

    /// Only the objects whose own secret came from the file are counted
    /// and named: not an object whose name another one starts with, and
    /// not an object without a secret.
    #[test]
    fn rev66_mut_only_the_objects_with_a_secret_from_the_file_are_named() {
        let base = Scratch::new("rev66-mut-named");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        let second = |name: &str, secret: Option<&str>| {
            let mut server = json!({"name": "s1", "ip_address": "192.0.2.11", "port": 1812});
            if let (Some(secret), Value::Object(map)) = (secret, &mut server) {
                map.insert("secret".to_string(), Value::from(secret));
            }
            json!({"name": name, "protocol": {"PAP": {}}, "server": [server]})
        };
        sim.seed(RADIUS, Home::folder("Mid"), &second("r", None));
        sim.seed(RADIUS, Home::folder("Mid"), &second("r2", Some(STORED)));
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, "999", &kept, &[], &[]).unwrap();
        let file = kept.join(snapshot::MISSING_SECRETS_FILE);
        std::fs::write(
            &file,
            "Mid/radius-server-profiles/r2/server[s1].secret: \"given\"\n",
        )
        .unwrap();
        private(&file);
        let plan = import_into(&sim.emptied(), &kept, false);
        plan.result.as_ref().unwrap();
        for create in ["r\n", "r2\n"] {
            assert!(
                plan.out
                    .contains(&format!("create Mid/radius-server-profiles/{create}")),
                "{}",
                plan.out
            );
        }
        assert!(
            plan.out.contains(
                "1 object(s) are written with a secret from missing-secrets.yaml of the \
                 snapshot, which someone wrote by hand (Mid/radius-server-profiles/r2)"
            ),
            "{}",
            plan.out
        );
    }
}

// Goes into src/permute.rs, right after `mod import_folder { .. }`.
/// Bug review of item 50: `import --folder` on a full snapshot against an
/// import of a real `export --folder` snapshot, by the whole plan text.
mod rev50_bugs {
    use super::*;

    const OTHER: &str = "other";
    const TOP: &str = "top";
    const LOOSE: &str = "loose";
    const SHIPPED: &str = "shipped";

    fn addr(name: &str, host: &str) -> Value {
        json!({"name": name, "fqdn": host})
    }

    fn put(sim: &Sim, home: Home, name: &str, host: &str) {
        sim.know([name.to_string()]);
        sim.seed("addresses", home, &addr(name, host));
    }

    fn rule(name: &str, source: &str) -> Value {
        let base = security_rules("r", &["inh"], 0).remove(0);
        named(&with(&base, "source", strs(&[source])), name)
    }

    fn skeleton() -> Sim {
        let sim = Sim::new(&[
            ("All", ""),
            ("Mid", "All"),
            ("Leaf", "Mid"),
            ("Side", "All"),
        ]);
        for (suffix, _) in PLACES.iter().take(1) {
            for (collection, value) in pool(suffix) {
                sim.know([value["name"].as_str().unwrap().to_string()]);
                sim.seed(collection, home_of(suffix), &value);
            }
        }
        sim.add_label("lab");
        sim.describe("Mid", "the middle", "lab");
        sim.add_snippet(SNIPPET);
        sim.add_snippet(OTHER);
        sim.add_snippet(TOP);
        sim.add_snippet(LOOSE);
        sim.add_predefined_snippet(SHIPPED);
        sim
    }

    fn source() -> Sim {
        let sim = skeleton();
        sim.attach("All", SHIPPED);
        sim.attach("All", TOP);
        put(&sim, Home::snippet(SHIPPED), "in-shipped", "s.example");
        put(&sim, Home::snippet(TOP), "in-top", "t.example");
        put(&sim, Home::snippet(SNIPPET), "in-snip", "a.example");
        put(&sim, Home::snippet(OTHER), "in-other", "o.example");
        put(&sim, Home::snippet(LOOSE), "in-loose", "l.example");
        put(&sim, Home::folder("All"), "in-all", "all.example");
        put(&sim, Home::folder("Mid"), "in-mid", "mid.example");
        put(&sim, Home::folder("Mid"), "mid-two", "mid2.example");
        put(&sim, Home::folder("Leaf"), "in-leaf", "leaf.example");
        put(&sim, Home::folder("Side"), "in-side", "side.example");
        let seed = |home: Home, r: Value| sim.seed("security-rules", home, &r);
        seed(Home::snippet(SNIPPET), rule("snip-rule", "in-snip"));
        seed(Home::snippet(TOP), rule("top-rule", "in-top"));
        seed(Home::folder("Mid"), rule("mid-a", "in-mid"));
        sim.attach("Mid", SNIPPET);
        seed(Home::folder("Mid"), rule("mid-b", "in-snip"));
        seed(Home::folder("Mid"), rule("mid-c", "in-all"));
        seed(Home::folder("Leaf"), rule("leaf-a", "in-leaf"));
        seed(Home::folder("Leaf"), rule("leaf-b", "in-top"));
        seed(Home::folder("Side"), rule("side-a", "in-side"));
        sim.attach("Side", OTHER);
        sim
    }

    /// The same tenant with other content in every place.
    fn target() -> Sim {
        let sim = skeleton();
        sim.attach("All", SHIPPED);
        sim.attach("All", TOP);
        put(&sim, Home::snippet(SHIPPED), "in-shipped", "s.example");
        put(&sim, Home::snippet(TOP), "in-top", "changed.example");
        put(&sim, Home::snippet(SNIPPET), "in-snip", "changed.example");
        put(&sim, Home::snippet(SNIPPET), "snip-extra", "x.example");
        put(&sim, Home::snippet(OTHER), "other-extra", "x.example");
        put(&sim, Home::snippet(LOOSE), "loose-extra", "x.example");
        put(&sim, Home::folder("All"), "in-all", "changed.example");
        put(&sim, Home::folder("All"), "all-extra", "x.example");
        put(&sim, Home::folder("Mid"), "in-mid", "changed.example");
        put(&sim, Home::folder("Mid"), "mid-extra", "x.example");
        put(&sim, Home::folder("Leaf"), "leaf-extra", "x.example");
        put(&sim, Home::folder("Side"), "side-extra", "x.example");
        let seed = |home: Home, r: Value| sim.seed("security-rules", home, &r);
        seed(Home::snippet(SNIPPET), rule("snip-other-rule", "in-snip"));
        seed(Home::folder("Mid"), rule("mid-c", "in-all"));
        seed(Home::folder("Mid"), rule("mid-a", "in-mid"));
        sim.attach("Mid", SNIPPET);
        seed(Home::folder("Mid"), rule("mid-x", "in-mid"));
        seed(Home::folder("Leaf"), rule("leaf-x", "in-mid"));
        seed(Home::folder("Side"), rule("side-x", "in-all"));
        sim.attach("Side", OTHER);
        sim
    }

    struct Flags<'a> {
        folders: &'a [&'a str],
        exact: bool,
        map: &'a [&'a str],
        collections: &'a [&'a str],
        with_predefined: bool,
    }

    fn import_as(sim: &Sim, from: &Path, flags: &Flags) -> Imported {
        let folders: Vec<String> = flags.folders.iter().map(|f| f.to_string()).collect();
        let map: Vec<String> = flags.map.iter().map(|f| f.to_string()).collect();
        let collections: Vec<String> = flags.collections.iter().map(|f| f.to_string()).collect();
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &map,
            collections: &collections,
            snippets: &[],
            with_predefined: flags.with_predefined,
            override_inherited: false,
            use_inherited: false,
            brief: false,
            folders: &folders,
            exact_folders: flags.exact,
        };
        let result = import::run_for(
            "x",
            from.to_str().unwrap(),
            &limits,
            Mode::DryRun,
            &mut connect_to(sim),
            &mut out,
            &mut notices,
        );
        let path = from.to_str().unwrap();
        let clean = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap().replace(path, "<SNAP>");
        Imported {
            result,
            out: clean(out),
            notices: clean(notices),
        }
    }

    /// Exports `source()` whole and with `--folder` for `folders`, imports
    /// both into `target()` (the whole one with `import --folder`), and
    /// returns the two runs: the narrowed one first.
    fn both(
        name: &str,
        folders: &[&str],
        exact: bool,
        predefined: bool,
        map: &[&str],
        collections: &[&str],
    ) -> (Imported, Imported) {
        let whole = Scratch::new(&format!("permute-rev50-{name}-whole"));
        let part = Scratch::new(&format!("permute-rev50-{name}-part"));
        let only: Vec<String> = folders.iter().map(|f| f.to_string()).collect();
        let run = |out: &Path, only: &[String]| {
            let src = source();
            let mut client = src.client();
            match (exact && !only.is_empty(), predefined) {
                (true, _) => export::export_exact_of(&mut client, TSG, out, only, &[]),
                (false, true) => export::export_with(&mut client, TSG, out, only, &[], &[]),
                (false, false) => export::export_default(&mut client, TSG, out, only, &[], &[]),
            }
            .expect("the export works");
        };
        run(&whole, &[]);
        run(&part, &only);
        let (first, second) = (target(), target());
        let narrowed = import_as(
            &first,
            &whole,
            &Flags {
                folders,
                exact,
                map,
                collections,
                with_predefined: false,
            },
        );
        let real = import_as(
            &second,
            &part,
            &Flags {
                folders: &[],
                exact: false,
                map,
                collections,
                with_predefined: false,
            },
        );
        if narrowed.result.is_ok() && real.result.is_ok() {
            assert_eq!(first.asked(), second.asked(), "the requests differ");
        }
        (narrowed, real)
    }

    fn same(narrowed: &Imported, real: &Imported) {
        match (&narrowed.result, &real.result) {
            (Ok(()), Ok(())) => {}
            (Err(a), Err(b)) => {
                assert_eq!(format!("{a:#}"), format!("{b:#}"));
                return;
            }
            (a, b) => panic!("narrowed: {a:?}\nreal: {b:?}"),
        }
        assert!(
            narrowed.out == real.out,
            "--- import --folder of the whole snapshot\n{}\n--- import of export --folder\n{}",
            narrowed.out,
            real.out
        );
        assert!(
            narrowed.notices == real.notices,
            "--- notices, import --folder\n{}\n--- notices, export --folder\n{}",
            narrowed.notices,
            real.notices
        );
    }

    #[test]
    fn rev50_ok_equivalence_with_children_and_predefined_content() {
        let (a, b) = both("kids-pre", &["Mid"], false, true, &[], &[]);
        assert!(a.out.contains("create Mid/addresses/mid-two"), "{}", a.out);
        same(&a, &b);
    }

    #[test]
    fn rev50_ok_equivalence_with_children_without_predefined_content() {
        let (a, b) = both("kids-def", &["Mid"], false, false, &[], &[]);
        same(&a, &b);
    }

    #[test]
    fn rev50_ok_equivalence_exact() {
        let (a, b) = both("exact-pre", &["Mid"], true, true, &[], &[]);
        same(&a, &b);
    }

    #[test]
    fn rev50_ok_equivalence_of_a_leaf_a_side_and_two_folders() {
        for (i, folders) in [
            &["Leaf"][..],
            &["Side"],
            &["Side", "Leaf"],
            &["Leaf", "Mid", "Mid"],
        ]
        .iter()
        .enumerate()
        {
            let (a, b) = both(&format!("sel{i}"), folders, false, false, &[], &[]);
            same(&a, &b);
        }
    }

    #[test]
    fn rev50_ok_equivalence_with_map_folder_and_collection() {
        let (a, b) = both("map", &["Mid"], true, true, &["Mid=Side"], &[]);
        same(&a, &b);
        let (a, b) = both("coll", &["Mid"], false, false, &[], &["addresses"]);
        same(&a, &b);
        let (a, b) = both("rules", &["Mid"], false, false, &[], &["security-rules"]);
        same(&a, &b);
    }
    fn plain(folders: &'static [&'static str], exact: bool) -> Flags<'static> {
        Flags {
            folders,
            exact,
            map: &[],
            collections: &[],
            with_predefined: false,
        }
    }

    /// A snapshot of `Mid`, `Side`, and the snippet `snip` (`export --folder
    /// Mid --folder Side --snippet snip`), narrowed to one folder, against
    /// an export of that folder alone.
    fn from_a_snapshot_with_a_snippet_filter(name: &str, folder: &'static [&'static str]) {
        let whole = Scratch::new(&format!("permute-rev50-{name}-whole"));
        let part = Scratch::new(&format!("permute-rev50-{name}-part"));
        let src = source();
        let only = ["Mid".to_string(), "Side".to_string()];
        export::export_with(&mut src.client(), TSG, &whole, &only, &[], &[SNIPPET])
            .expect("the export works");
        let src = source();
        let only = [folder[0].to_string()];
        export::export_exact_of(&mut src.client(), TSG, &part, &only, &[])
            .expect("the export works");
        let (first, second) = (target(), target());
        let narrowed = import_as(&first, &whole, &plain(folder, true));
        let real = import_as(&second, &part, &plain(&[], false));
        same(&narrowed, &real);
        assert_eq!(first.asked(), second.asked(), "the requests differ");
    }

    #[test]
    fn rev50_bug_a_snapshot_with_a_snippet_filter_writes_into_no_snippet() {
        from_a_snapshot_with_a_snippet_filter("sf-mid", &["Mid"]);
    }

    #[test]
    fn rev50_bug_a_snapshot_with_a_snippet_filter_reads_no_other_folder() {
        from_a_snapshot_with_a_snippet_filter("sf-side", &["Side"]);
    }

    /// A snapshot that is itself an export of `Mid` and below (it has no
    /// folder definitions), narrowed to `Leaf`, and an export of `Leaf`.
    fn leaf_of_a_folder_export(name: &str, exact: bool) -> (Imported, Imported) {
        let whole = Scratch::new(&format!("permute-rev50-{name}-whole"));
        let part = Scratch::new(&format!("permute-rev50-{name}-part"));
        let only = ["Mid".to_string()];
        export::export_with(&mut source().client(), TSG, &whole, &only, &[], &[])
            .expect("the export works");
        let only = ["Leaf".to_string()];
        export::export_exact_of(&mut source().client(), TSG, &part, &only, &[])
            .expect("the export works");
        let narrowed = import_as(&target(), &whole, &plain(&["Leaf"], exact));
        let real = import_as(&target(), &part, &plain(&[], false));
        (narrowed, real)
    }

    /// An export of `Leaf` holds the snippets attached to `Mid` and `All`.
    /// The narrowed snapshot must keep them too, although it has no tree to
    /// say which folder is above `Leaf`.
    #[test]
    fn rev50_bug_a_folder_of_a_folder_export_keeps_the_snippets_from_above() {
        let (narrowed, real) = leaf_of_a_folder_export("ff", true);
        same(&narrowed, &real);
    }

    /// With the children wanted and no tree the note is printed once, and
    /// with `--no-children` it is not; the operations are those of an
    /// export of the folder.
    #[test]
    fn rev50_ok_the_note_is_printed_once_and_only_when_the_children_were_wanted() {
        let ops = |run: &Imported| -> Vec<String> {
            let lines = run.out.lines().filter(|l| !l.starts_with("? "));
            lines
                .filter(|l| !l.starts_with("plan: "))
                .map(str::to_string)
                .collect()
        };
        let note = "does not record which folder is below which";
        let (narrowed, real) = leaf_of_a_folder_export("note", false);
        assert_eq!(ops(&narrowed), ops(&real));
        assert_eq!(
            narrowed.notices.matches(note).count(),
            1,
            "{}",
            narrowed.notices
        );
        let (narrowed, real) = leaf_of_a_folder_export("no-note", true);
        assert_eq!(ops(&narrowed), ops(&real));
        assert_eq!(
            narrowed.notices.matches(note).count(),
            0,
            "{}",
            narrowed.notices
        );
    }

    /// The target lacks the named folder, or a folder below it.
    #[test]
    fn rev50_ok_a_target_without_the_folders() {
        for (i, tree) in [
            &[("All", ""), ("Side", "All")][..],
            &[("All", ""), ("Mid", "All"), ("Side", "All")],
            &[
                ("All", ""),
                ("Mid", "All"),
                ("Leaf", "Mid"),
                ("New", "Mid"),
                ("Side", "All"),
            ],
        ]
        .iter()
        .enumerate()
        {
            let whole = Scratch::new(&format!("permute-rev50-lack{i}-whole"));
            let part = Scratch::new(&format!("permute-rev50-lack{i}-part"));
            let only = ["Mid".to_string()];
            export::export_default(&mut source().client(), TSG, &whole, &[], &[], &[])
                .expect("the export works");
            export::export_default(&mut source().client(), TSG, &part, &only, &[], &[])
                .expect("the export works");
            let make = || {
                let sim = Sim::new(tree);
                sim.add_snippet(SNIPPET);
                put(&sim, Home::folder("All"), "in-all", "changed.example");
                put(&sim, Home::folder("Side"), "side-extra", "x.example");
                if i == 2 {
                    put(&sim, Home::folder("New"), "in-new", "x.example");
                }
                sim
            };
            let (first, second) = (make(), make());
            let narrowed = import_as(&first, &whole, &plain(&["Mid"], false));
            let real = import_as(&second, &part, &plain(&[], false));
            same(&narrowed, &real);
            assert_eq!(first.asked(), second.asked(), "the requests differ");
        }
    }
}

/// Security review of roadmap item 50 (`import --folder`): the flag must
/// never widen what an import writes, and must not check a delete less
/// than the operator is told.
mod rev50_sec {
    use super::*;

    fn put(sim: &Sim, home: Home, name: &str) {
        sim.know([name.to_string()]);
        sim.seed(
            "addresses",
            home,
            &json!({"name": name, "fqdn": "host.example"}),
        );
    }

    fn rule(name: &str, source: &str) -> Value {
        let base = security_rules("r", &["inh"], 0).remove(0);
        named(&with(&base, "source", strs(&[source])), name)
    }

    const TREE: &[(&str, &str)] = &[
        ("All", ""),
        ("Mid", "All"),
        ("Leaf", "Mid"),
        ("Side", "All"),
    ];

    /// A custom snippet attached to `Mid`, with an address and a rule in
    /// the snippet and in each of `Mid` and `Leaf`, all named with `tag`.
    fn world(tag: &str) -> Sim {
        let sim = Sim::new(TREE);
        sim.add_snippet("sm");
        sim.attach("Mid", "sm");
        for f in ["Mid", "Leaf"] {
            put(&sim, Home::folder(f), &format!("{tag}-{f}"));
        }
        put(&sim, Home::snippet("sm"), &format!("{tag}-sm"));
        sim.seed(
            "security-rules",
            Home::snippet("sm"),
            &rule(&format!("{tag}-rule-sm"), &format!("{tag}-sm")),
        );
        sim
    }

    fn import_folders(sim: &Sim, from: &Path, folders: &[&str]) -> Imported {
        let folders: Vec<String> = folders.iter().map(|f| f.to_string()).collect();
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
            folders: &folders,
            exact_folders: false,
        };
        let result = import::run_for(
            "x",
            from.to_str().unwrap(),
            &limits,
            Mode::DryRun,
            &mut connect_to(sim),
            &mut out,
            &mut notices,
        );
        Imported {
            result,
            out: String::from_utf8(out).unwrap(),
            notices: String::from_utf8(notices).unwrap(),
        }
    }

    fn operations(plan: &str) -> Vec<String> {
        let op = |l: &&str| {
            ["create ", "update ", "delete ", "move "]
                .iter()
                .any(|p| l.starts_with(p))
        };
        plan.lines().filter(op).map(str::to_string).collect()
    }

    /// `docs/commands.md` says of `import --folder`: "it writes into no
    /// snippet". A snapshot that was exported with `--folder Mid --snippet
    /// sm` keeps its `snippet_filter` through `Snapshot::only_folders`, so
    /// the tenant is read for that snippet with its definition, the
    /// narrowed snapshot still holds the snippet's files, and the plan of
    /// `import --folder Mid` creates and DELETES inside the snippet.
    #[test]
    fn rev50_sec_a_folder_import_writes_into_no_snippet_of_a_snapshot_limited_with_snippet() {
        let source = world("src");
        let target = world("tgt");

        // Control: from a snapshot of everything no snippet is written.
        let whole = Scratch::new("rev50-sec-snippet-whole");
        export_to(&source, &whole);
        let run = import_folders(&target, &whole, &["Mid"]);
        run.result.as_ref().expect("the import works");
        let ops = operations(&run.out);
        assert!(
            ops.contains(&"delete Mid/addresses/tgt-Mid".to_string()),
            "{}",
            run.out
        );
        assert!(!ops.iter().any(|l| l.contains(" snippet ")), "{}", run.out);

        let part = Scratch::new("rev50-sec-snippet-part");
        let mut client = source.client();
        export::export_with(&mut client, TSG, &part, &["Mid".to_string()], &[], &["sm"])
            .expect("the export works");
        let run = import_folders(&target, &part, &["Mid"]);
        run.result.as_ref().expect("the import works");
        let ops = operations(&run.out);
        assert!(
            ops.contains(&"delete Mid/addresses/tgt-Mid".to_string()),
            "{}",
            run.out
        );
        let in_snippets: Vec<&String> = ops.iter().filter(|l| l.contains(" snippet ")).collect();
        assert!(
            in_snippets.is_empty(),
            "import --folder Mid plans operations in a snippet: {in_snippets:#?}"
        );
    }

    /// An object of a collection that is stored under a folder above (an
    /// auto VPN cluster, under `All`) names a logical router of `Mid`. An
    /// import of the whole snapshot refuses the delete of that router. With
    /// `--folder Mid` only `Mid` and the folders below it are read, the
    /// cluster is never seen, and the delete is planned without a word.
    /// The plan must fail as the whole import does, or say in a `?` note
    /// that references from the folders above were not checked.
    #[test]
    fn rev50_sec_a_delete_that_an_object_stored_above_the_folder_names_is_not_planned_unchecked() {
        let cluster = json!({
            "name": "cl",
            "gateways": [{"name": "gw", "logical_router": "lr"}],
        });
        let source = Sim::new(TREE);
        source.know(["lr".to_string()]);
        source.seed("auto-vpn-clusters", Home::folder("All"), &cluster);
        let target = source.fork();
        target.seed(
            "logical-routers",
            Home::folder("Mid"),
            &json!({"name": "lr"}),
        );
        let whole = Scratch::new("rev50-sec-cluster-whole");
        export_to(&source, &whole);

        // Control: the import of the whole snapshot refuses the delete.
        let all = import_into(&target, &whole, false);
        let error = format!("{:#}", all.result.expect_err("the delete is refused"));
        assert!(
            error.contains("cannot delete Mid/logical-routers/lr")
                && error.contains("All/auto-vpn-clusters/cl"),
            "{error}"
        );

        let run = import_folders(&target, &whole, &["Mid"]);
        let refused = match &run.result {
            Err(e) => format!("{e:#}").contains("cannot delete Mid/logical-routers/lr"),
            Ok(()) => false,
        };
        let noted = run
            .notes()
            .iter()
            .any(|l| l.contains("not checked") || l.contains("auto-vpn-clusters"));
        assert!(
            refused || noted,
            "the delete of a router that All/auto-vpn-clusters/cl names is planned with no \
             refusal and no note:\n{}",
            run.out
        );
    }
}

// Goes into src/permute.rs, right after the closing brace of `mod import_folder`.
/// Mutation review of item 50 (`import --folder`): what the two tests of
/// `import_folder` do not pin of `Snapshot::only_folders` and of its call.
mod rev50_mut {
    use super::*;

    const TREE: &[(&str, &str)] = &[
        ("All", ""),
        ("Mid", "All"),
        ("Leaf", "Mid"),
        ("Side", "All"),
    ];

    fn put(sim: &Sim, home: Home, name: &str) {
        sim.know([name.to_string()]);
        sim.seed(
            "addresses",
            home,
            &json!({"name": name, "fqdn": "host.example"}),
        );
    }

    /// A snippet on the root, one on `Mid`, and one on `Side`, each with an
    /// address, and an address in every folder but the root.
    fn source() -> Sim {
        let sim = Sim::new(TREE);
        for (snippet, folder) in [("on-all", "All"), ("on-mid", "Mid"), ("on-side", "Side")] {
            sim.add_snippet(snippet);
            sim.attach(folder, snippet);
            put(&sim, Home::snippet(snippet), &format!("of-{snippet}"));
        }
        put(&sim, Home::folder("Mid"), "in-mid");
        put(&sim, Home::folder("Leaf"), "in-leaf");
        put(&sim, Home::folder("Side"), "in-side");
        sim
    }

    /// The source with other content in the snippets and the folders.
    fn target() -> Sim {
        let sim = Sim::new(TREE);
        for (snippet, folder) in [("on-all", "All"), ("on-mid", "Mid"), ("on-side", "Side")] {
            sim.add_snippet(snippet);
            sim.attach(folder, snippet);
            put(&sim, Home::snippet(snippet), &format!("extra-{snippet}"));
        }
        put(&sim, Home::folder("Leaf"), "extra-leaf");
        put(&sim, Home::folder("Side"), "extra-side");
        sim
    }

    fn import_folders(sim: &Sim, from: &Path, folders: &[&str], exact: bool) -> Imported {
        let folders: Vec<String> = folders.iter().map(|f| f.to_string()).collect();
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
            folders: &folders,
            exact_folders: exact,
        };
        let result = import::run_for(
            "x",
            from.to_str().unwrap(),
            &limits,
            Mode::DryRun,
            &mut connect_to(sim),
            &mut out,
            &mut notices,
        );
        Imported {
            result,
            out: String::from_utf8(out).unwrap(),
            notices: String::from_utf8(notices).unwrap(),
        }
    }

    fn strings(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn narrowed(dir: &Path, names: &[&str], exact: bool) -> (Snapshot, bool) {
        Snapshot::open(dir)
            .expect("the snapshot opens")
            .only_folders(&strings(names), exact)
            .expect("the folders are in the snapshot")
    }

    fn exported(snap: &Snapshot) -> Vec<&str> {
        let snippets = snap.manifest().snippets.as_ref().expect("snippet data");
        snippets.exported.iter().map(|e| e.name.as_str()).collect()
    }

    fn folders(snap: &Snapshot) -> Vec<&str> {
        let folders = snap.manifest().folders.iter();
        folders.map(|e| e.name.as_str()).collect()
    }

    /// The whole plan (operations, notes, and count line) and the notices
    /// of `import --folder Mid` from a full snapshot are those of an import
    /// of `export --folder Mid`, in a tenant with snippets on the folder,
    /// above it, and beside it. Only the name of the snapshot differs.
    #[test]
    fn rev50_mut_the_whole_plan_of_a_named_folder_is_that_of_an_export_of_it() {
        let whole = Scratch::new("permute-rev50-mut-whole");
        export_to(&source(), &whole);
        let part = Scratch::new("permute-rev50-mut-part");
        let mut client = source().client();
        export::export_with(&mut client, TSG, &part, &strings(&["Mid"]), &[], &[])
            .expect("the export works");

        let from_part = import_into(&target(), &part, false);
        from_part.result.as_ref().expect("the import works");
        let run = import_folders(&target(), &whole, &["Mid"], false);
        run.result.as_ref().expect("the import works");
        let same = |text: &str, dir: &Path| text.replace(dir.to_str().unwrap(), "<snapshot>");
        assert_eq!(same(&run.out, &whole), same(&from_part.out, &part));
        assert!(run.out.contains("in-mid"), "{}", run.out);
        assert!(!run.out.contains("on-side"), "{}", run.out);
        // A snapshot with folder definitions gets no note about the
        // folders below.
        assert_eq!(same(&run.notices, &whole), same(&from_part.notices, &part));
        assert!(
            !run.notices
                .contains("does not record which folder is below which"),
            "{}",
            run.notices
        );
    }

    /// The narrowed manifest holds the snippets attached to a kept folder
    /// or to a folder above it, and no other.
    #[test]
    fn rev50_mut_the_snippets_of_the_named_folders_and_of_the_folders_above_are_kept() {
        let whole = Scratch::new("permute-rev50-mut-snippets");
        export_to(&source(), &whole);
        let (all, _) = narrowed(&whole, &[], false);
        assert_eq!(exported(&all), ["on-all", "on-mid", "on-side"]);

        let (snap, with_children) = narrowed(&whole, &["Leaf"], false);
        assert!(with_children);
        assert_eq!(folders(&snap), ["Leaf"]);
        assert_eq!(exported(&snap), ["on-all", "on-mid"]);
        assert_eq!(snap.manifest().filter, ["Leaf"]);
        assert!(snap.manifest().tenant.is_none());

        let (snap, _) = narrowed(&whole, &["Side"], true);
        assert_eq!(exported(&snap), ["on-all", "on-side"]);

        // A name given twice, and a folder named next to its parent, are
        // one folder each.
        let (snap, _) = narrowed(&whole, &["Mid", "Leaf", "Mid"], false);
        assert_eq!(folders(&snap), ["Mid", "Leaf"]);
        assert_eq!(snap.manifest().filter, ["Mid", "Leaf"]);
    }

    /// A folder can be named by the name the tenant's listing gives it, the
    /// filter then holds its config name, and the skipped folders and
    /// skipped snippets of the manifest are narrowed with the rest.
    #[test]
    fn rev50_mut_a_listed_name_and_the_skipped_entries_follow_the_named_folders() {
        let whole = Scratch::new("permute-rev50-mut-listed");
        export_to(&source(), &whole);
        let mut manifest = snapshot::read_manifest(&whole).unwrap();
        let mid = manifest.folders.iter_mut().find(|e| e.name == "Mid");
        mid.unwrap().listed_as = Some("Listed Mid".to_string());
        manifest.skipped_folders = strings(&["Gone", "Leaf"]);
        manifest.folders.retain(|e| e.name != "Leaf");
        let snippets = manifest.snippets.as_mut().unwrap();
        snippets.exported.retain(|e| e.name == "on-all");
        snippets.skipped = strings(&["on-mid", "on-side"]);
        snapshot::write_manifest(&whole, &manifest).unwrap();
        for dir in ["Leaf", "snippets/on-mid", "snippets/on-side"] {
            let _ = std::fs::remove_dir_all(whole.join(dir));
        }

        let (snap, _) = narrowed(&whole, &["Listed Mid"], true);
        assert_eq!(folders(&snap), ["Mid"]);
        assert_eq!(snap.manifest().filter, ["Mid"]);
        assert!(snap.manifest().skipped_folders.is_empty());
        assert_eq!(exported(&snap), ["on-all"]);
        assert_eq!(
            snap.manifest().snippets.as_ref().unwrap().skipped,
            ["on-mid"]
        );
    }

    /// A converted snapshot is refused, before the tenant is asked anything.
    #[test]
    fn rev50_mut_a_converted_snapshot_is_refused_before_the_tenant_is_read() {
        let whole = Scratch::new("permute-rev50-mut-converted");
        export_to(&source(), &whole);
        let mut manifest = snapshot::read_manifest(&whole).unwrap();
        manifest.converted_from = Some("panorama".to_string());
        snapshot::write_manifest(&whole, &manifest).unwrap();
        let tenant = target();
        let run = import_folders(&tenant, &whole, &["Mid"], false);
        let error = format!("{:#}", run.result.unwrap_err());
        assert!(
            error.contains("--folder cannot take folders out of")
                && error.contains("converted from a Panorama config"),
            "{error}"
        );
        assert!(tenant.asked().is_empty(), "{:?}", tenant.asked());
        // Without the flag the same snapshot gets past that point.
        let run = import_folders(&tenant, &whole, &[], false);
        let error = run
            .result
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
        assert!(!error.contains("--folder cannot"), "{error}");
    }

    /// A snapshot without folder definitions gives the named folders alone
    /// and says so once; with the exact form nothing is said.
    #[test]
    fn rev50_mut_a_snapshot_without_a_tree_says_that_only_the_named_folders_are_imported() {
        let part = Scratch::new("permute-rev50-mut-no-tree");
        let mut client = source().client();
        export::export_with(&mut client, TSG, &part, &strings(&["Mid"]), &[], &[])
            .expect("the export works");
        let note = "does not record which folder is below which, so only the named folders \
                    are imported";

        let (snap, with_children) = narrowed(&part, &["Mid"], false);
        assert!(!with_children);
        assert_eq!(folders(&snap), ["Mid"]);
        let (_, with_children) = narrowed(&part, &["Mid"], true);
        assert!(with_children);

        let run = import_folders(&target(), &part, &["Mid"], false);
        run.result.as_ref().expect("the import works");
        assert_eq!(run.notices.matches(note).count(), 1, "{}", run.notices);
        assert!(run.notices.contains("note: "), "{}", run.notices);
        assert!(!run.out.contains("in-leaf"), "{}", run.out);

        let run = import_folders(&target(), &part, &["Mid"], true);
        run.result.as_ref().expect("the import works");
        assert!(!run.notices.contains(note), "{}", run.notices);
    }
}

/// Roadmap item 51: a run that is interrupted winds down. An export removes
/// its staging directory and leaves the snapshot it would have replaced, and
/// an apply stops before its next operation and prints its report.
mod interrupted {
    use super::*;
    use crate::auth::test_support::{authenticator, FakeClock};
    use crate::http::{HttpError, Request, Response, Transport};
    use crate::interrupt::Interrupt;
    use std::cell::Cell;

    /// A tenant that asks for a stop once it has answered `left` requests
    /// that `counts` accepts, as a Ctrl-C at that moment does.
    struct Stopping {
        sim: Sim,
        stop: Interrupt,
        left: Cell<usize>,
        counts: fn(&Request) -> bool,
    }

    impl Transport for Stopping {
        fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
            let answer = self.sim.send(req);
            if (self.counts)(req) {
                if self.left.get() == 1 {
                    self.stop.request();
                }
                self.left.set(self.left.get().saturating_sub(1));
            }
            answer
        }
    }

    fn stopping(sim: &Sim, after: usize, counts: fn(&Request) -> bool) -> ScmClient {
        let stop = Interrupt::new();
        let transport = Stopping {
            sim: sim.clone(),
            stop: stop.clone(),
            left: Cell::new(after),
            counts,
        };
        ScmClient::new(Box::new(transport), authenticator(&FakeClock::new())).with_interrupt(stop)
    }

    fn put(sim: &Sim, folder: &str, name: &str) {
        sim.know([name.to_string()]);
        sim.seed(
            "addresses",
            Home::folder(folder),
            &json!({"name": name, "fqdn": "host.example"}),
        );
    }

    fn tenant() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        put(&sim, "Mid", "one");
        put(&sim, "Mid", "two");
        put(&sim, "Mid", "three");
        sim
    }

    fn listing(req: &Request) -> bool {
        req.method == Method::Get && req.url.contains("/config/objects/")
    }

    fn write(req: &Request) -> bool {
        req.method != Method::Get && req.url.contains("/config/")
    }

    #[test]
    fn an_interrupted_export_leaves_the_previous_snapshot_and_no_staging_directory() {
        let sim = tenant();
        let dir = Scratch::new("permute-interrupted-export");
        export_to(&sim, &dir);
        let before = files_of(&dir);
        put(&sim, "Mid", "later");

        let mut client = stopping(&sim, 5, listing);
        let error = export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("interrupted"), "{error}");
        assert_eq!(files_of(&dir), before);
        let name = dir.file_name().unwrap().to_str().unwrap().to_string();
        let siblings: Vec<String> = std::fs::read_dir(dir.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(&name) && *n != name)
            .collect();
        assert!(siblings.is_empty(), "{siblings:?}");
        // No request went out after the one that was under way: the five
        // listings that were counted and nothing of the same kind later.
        let asked = sim
            .asked()
            .iter()
            .filter(|u| u.contains("/config/objects/"))
            .count();
        assert_eq!(asked, 5 + before_listings(&sim, &dir));
    }

    /// The object listings the first export of `tenant()` sent, which the
    /// model also holds in `asked`.
    fn before_listings(_: &Sim, _: &Path) -> usize {
        let sim = tenant();
        let dir = Scratch::new("permute-interrupted-count");
        export_to(&sim, &dir);
        sim.asked()
            .iter()
            .filter(|u| u.contains("/config/objects/"))
            .count()
    }

    #[test]
    fn an_interrupted_apply_stops_before_its_next_operation_and_reports() {
        let dir = Scratch::new("permute-interrupted-apply");
        export_to(&tenant(), &dir);
        let target = Sim::new(&[("All", ""), ("Mid", "All")]);
        target.know(["one".to_string(), "two".to_string(), "three".to_string()]);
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
        let mut first = true;
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            // The stop comes with the first write of the apply.
            assert!(std::mem::take(&mut first), "one client");
            Ok((stopping(&target, 1, write), TSG.to_string()))
        };
        let result = import::run_for(
            "x",
            dir.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::Yes),
            &mut connect,
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        assert!(result.is_err(), "{out}");
        assert_eq!(target.written().len(), 1, "{out}");
        assert!(out.contains("applied create Mid/addresses/one\n"), "{out}");
        assert!(
            out.contains(
                "FAILED create Mid/addresses/three: request not sent: the run was interrupted \
                 (Ctrl-C)"
            ),
            "{out}"
        );
        assert!(
            out.contains("applied 1 of 3 operation(s); 1 failed and was not applied; 1 not sent"),
            "{out}"
        );
        assert!(out.contains("not sent: create Mid/addresses/two"), "{out}");
    }
}

// Goes into src/permute.rs, right after `mod interrupted { ... }`.
/// Review of item 51 (bugs).
mod rev51_bugs {
    use super::*;
    use crate::auth::test_support::{authenticator, FakeClock};
    use crate::http::{HttpError, Request, Response, Transport};
    use crate::interrupt::Interrupt;
    use std::cell::Cell;

    /// A tenant that asks for a stop once it has answered `left` writes.
    struct Stopping {
        sim: Sim,
        stop: Interrupt,
        left: Cell<usize>,
    }

    impl Transport for Stopping {
        fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
            let answer = self.sim.send(req);
            if req.method != Method::Get && req.url.contains("/config/") {
                if self.left.get() == 1 {
                    self.stop.request();
                }
                self.left.set(self.left.get().saturating_sub(1));
            }
            answer
        }
    }

    /// A rule that changes its rulebase is deleted right before it is
    /// created again, and the planner keeps every other write out from
    /// between the two so that no failure elsewhere leaves the tenant
    /// without the rule. A stop that is asked for while the delete is
    /// under way is no failure of the create: a run that winds down must
    /// not choose that one gap to stop in, or a Ctrl-C at the wrong moment
    /// removes a rule (a deny rule, say) from the tenant.
    #[test]
    fn rev51_bug_a_stop_does_not_fall_between_the_delete_and_the_create_of_one_rule() {
        let base = security_rules("r", &["inh"], 0).remove(0);
        let rule = named(&with(&base, "source", strs(&["any"])), "deny-all");
        let folders = [("All", ""), ("Mid", "All")];
        let source = Sim::new(&folders);
        source.seed("security-rules-post", Home::folder("Mid"), &rule);
        let target = Sim::new(&folders);
        target.seed("security-rules", Home::folder("Mid"), &rule);
        let dir = Scratch::new("permute-rev51-pair");
        export_to(&source, &dir);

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
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            let stop = Interrupt::new();
            let transport = Stopping {
                sim: target.clone(),
                stop: stop.clone(),
                left: Cell::new(1),
            };
            let client = ScmClient::new(Box::new(transport), authenticator(&FakeClock::new()))
                .with_interrupt(stop);
            Ok((client, TSG.to_string()))
        };
        let _ = import::run_for(
            "x",
            dir.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::Yes),
            &mut connect,
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        // The plan is the pair, delete first.
        assert!(
            out.contains("applied delete Mid/security-rules/deny-all\n"),
            "{out}"
        );
        let pre = target.order("security-rules", &Home::folder("Mid"));
        let post = target.order("security-rules-post", &Home::folder("Mid"));
        assert!(
            pre.iter().chain(&post).any(|n| n == "deny-all"),
            "the stop left the tenant without the rule:\n{out}"
        );
    }
}

// Goes into src/permute.rs right after `mod interrupted { ... }` (security review of item 51).
/// Security review of item 51. A rule that changes its rulebase is deleted
/// right before it is created again, and the planner keeps every other
/// write out from between the two, so that nothing but a refusal of the
/// create itself can leave the tenant without the rule. A Ctrl-C that
/// arrives while the delete is under way must not stop the run between
/// the two: the user asked to stop, not to lose a rule.
mod rev51_sec {
    use super::*;
    use crate::auth::test_support::{authenticator, FakeClock};
    use crate::http::{HttpError, Request, Response, Transport};
    use crate::interrupt::Interrupt;
    use std::cell::Cell;

    /// A tenant that asks for a stop while it answers its first write.
    struct Stopping {
        sim: Sim,
        stop: Interrupt,
        seen: Cell<bool>,
    }

    impl Transport for Stopping {
        fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
            let answer = self.sim.send(req);
            if req.method != Method::Get && req.url.contains("/config/") && !self.seen.get() {
                self.seen.set(true);
                self.stop.request();
            }
            answer
        }
    }

    #[test]
    fn rev51_sec_an_interrupt_during_the_delete_of_a_rulebase_change_does_not_lose_the_rule() {
        let (pre, post) = ("security-rules", "security-rules-post");
        let base = security_rules("r", &["inh"], 0).remove(0);
        let world = |moved_to: &str| {
            let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
            sim.seed(pre, Home::folder("Mid"), &named(&base, "stays-pre"));
            sim.seed(post, Home::folder("Mid"), &named(&base, "stays-post"));
            sim.seed(moved_to, Home::folder("Mid"), &named(&base, "moved"));
            sim
        };
        let dir = Scratch::new("permute-rev51-sec-rulebase");
        export_to(&world(post), &dir);
        let target = world(pre);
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
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            let stop = Interrupt::new();
            let transport = Stopping {
                sim: target.clone(),
                stop: stop.clone(),
                seen: Cell::new(false),
            };
            let client = ScmClient::new(Box::new(transport), authenticator(&FakeClock::new()))
                .with_interrupt(stop);
            Ok((client, TSG.to_string()))
        };
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let _ = import::run_for(
            "x",
            dir.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::Yes),
            &mut connect,
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        // The plan is the pair, and the stop came with the delete.
        assert!(
            out.contains("applied delete Mid/security-rules/moved\n"),
            "{out}"
        );
        let held = |collection: &str| {
            target
                .order(collection, &Home::folder("Mid"))
                .iter()
                .any(|name| name == "moved")
        };
        assert!(
            held(pre) || held(post),
            "the interrupt left the tenant without the rule `moved`:\n{out}"
        );
    }
}

/// Mutation review of item 51: the places where a stop lands that
/// `mod interrupted` does not reach. The helpers repeat the ones of that
/// module, which are private to it.
mod rev51_mut {
    use super::*;
    use crate::auth::test_support::{authenticator, FakeClock};
    use crate::http::{HttpError, Request, Response, Transport};
    use crate::interrupt::Interrupt;
    use std::cell::Cell;

    /// A tenant that asks for a stop once it has answered `left` requests
    /// that `counts` accepts.
    struct Stopping {
        sim: Sim,
        stop: Interrupt,
        left: Cell<usize>,
        counts: fn(&Request) -> bool,
    }

    impl Transport for Stopping {
        fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
            let answer = self.sim.send(req);
            if (self.counts)(req) {
                if self.left.get() == 1 {
                    self.stop.request();
                }
                self.left.set(self.left.get().saturating_sub(1));
            }
            answer
        }
    }

    fn stopping(sim: &Sim, after: usize, counts: fn(&Request) -> bool) -> ScmClient {
        let stop = Interrupt::new();
        let transport = Stopping {
            sim: sim.clone(),
            stop: stop.clone(),
            left: Cell::new(after),
            counts,
        };
        ScmClient::new(Box::new(transport), authenticator(&FakeClock::new())).with_interrupt(stop)
    }

    fn put(sim: &Sim, folder: &str, name: &str) {
        sim.know([name.to_string()]);
        sim.seed(
            "addresses",
            Home::folder(folder),
            &json!({"name": name, "fqdn": "host.example"}),
        );
    }

    fn tenant() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        put(&sim, "Mid", "one");
        put(&sim, "Mid", "two");
        put(&sim, "Mid", "three");
        sim
    }

    /// A tenant with the folders of `tenant()` and none of its objects.
    fn empty() -> Sim {
        let target = Sim::new(&[("All", ""), ("Mid", "All")]);
        target.know(["one".to_string(), "two".to_string(), "three".to_string()]);
        target
    }

    fn read(req: &Request) -> bool {
        req.method == Method::Get
    }

    fn write(req: &Request) -> bool {
        req.method != Method::Get && req.url.contains("/config/")
    }

    /// Every GET the model answered. `Sim::asked` holds only some of them.
    fn count_reads(run: impl FnOnce(ScmClient), sim: &Sim) -> usize {
        // A stop that never comes: `left` counts down from the top.
        let stop = Interrupt::new();
        let counter = std::rc::Rc::new(Cell::new(0usize));
        struct Counting(Sim, std::rc::Rc<Cell<usize>>);
        impl Transport for Counting {
            fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
                if req.method == Method::Get {
                    self.1.set(self.1.get() + 1);
                }
                self.0.send(req)
            }
        }
        let transport = Counting(sim.clone(), counter.clone());
        run(
            ScmClient::new(Box::new(transport), authenticator(&FakeClock::new()))
                .with_interrupt(stop),
        );
        counter.get()
    }

    /// The entries next to `dir` whose names start with its name: a staging
    /// or backup directory an export left behind.
    fn leftovers(dir: &Path) -> Vec<String> {
        let name = dir.file_name().unwrap().to_str().unwrap().to_string();
        std::fs::read_dir(dir.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(&name) && *n != name)
            .collect()
    }

    /// `import --apply --yes` of `dir` through `client`, in the full or the
    /// short form.
    fn apply(dir: &Path, client: ScmClient, brief: bool) -> (Result<()>, String) {
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief,
            folders: &[],
            exact_folders: false,
        };
        let mut client = Some(client);
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            Ok((client.take().expect("one client"), TSG.to_string()))
        };
        let result = import::run_for(
            "x",
            dir.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::Yes),
            &mut connect,
            &mut out,
            &mut notices,
        );
        (result, String::from_utf8(out).unwrap())
    }

    /// The reads of the pull an apply of `dir` into `empty()` makes.
    fn reads_of_the_pull(dir: &Path) -> usize {
        let target = empty();
        let mut writes = 0;
        let reads = count_reads(
            |client| {
                let (result, out) = apply(dir, client, false);
                result.unwrap_or_else(|e| panic!("{e:#}\n{out}"));
                writes = out.matches("\napplied create ").count();
            },
            &target,
        );
        assert_eq!(writes, 3);
        reads
    }

    /// A stop that comes with the answer to the last read of an export: no
    /// request is refused, so only the check before the swap sees it. The
    /// snapshot in `--out` stays, and the staging directory goes.
    #[test]
    fn rev51_mut_a_stop_after_the_last_read_of_an_export_leaves_out_as_it_was() {
        let sim = tenant();
        let dir = Scratch::new("rev51-mut-export-last-read");
        export_to(&sim, &dir);
        let before = files_of(&dir);
        put(&sim, "Mid", "later");

        // How many reads the export sends, from the same state into a
        // directory that holds the same snapshot.
        let other = Scratch::new("rev51-mut-count-of-an-export");
        export_to(&tenant(), &other);
        let reads = count_reads(
            |mut client| {
                export::export_of(&mut client, TSG, &other, &[], &[]).expect("the export works");
            },
            &sim.fork(),
        );
        assert!(reads > 5, "{reads}");
        assert_ne!(files_of(&other), before);

        let mut client = stopping(&sim, reads, read);
        let error = export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error.starts_with("interrupted (Ctrl-C) before the snapshot was put in place; "),
            "{error}"
        );
        assert!(error.ends_with(" is unchanged"), "{error}");
        assert!(!error.contains("request not sent"), "{error}");
        assert_eq!(files_of(&dir), before);
        assert_eq!(leftovers(&dir), [""; 0]);

        // The count is exact: a stop one read later never comes, and the
        // export replaces the snapshot.
        let mut client = stopping(&sim, reads + 1, read);
        export::export_of(&mut client, TSG, &dir, &[], &[]).expect("no stop, no failure");
        assert_eq!(files_of(&dir), files_of(&other));
        assert_eq!(leftovers(&dir), [""; 0]);
    }

    /// A stop that comes while the tenant is read for an apply, with the
    /// answer to the last read: the plan is printed, no operation is sent,
    /// and the report says so for the first one.
    #[test]
    fn rev51_mut_an_apply_interrupted_before_its_first_operation_sends_nothing() {
        let dir = Scratch::new("rev51-mut-apply-before-first");
        export_to(&tenant(), &dir);
        let reads = reads_of_the_pull(&dir);

        let target = empty();
        let (result, out) = apply(&dir, stopping(&target, reads, read), false);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("operation 1 of 3"), "{error}");
        assert_eq!(target.written().len(), 0, "{out}");
        assert!(!out.contains("\nsending "), "{out}");
        assert!(!out.contains("\napplied create "), "{out}");
        assert!(
            out.contains(
                "FAILED create Mid/addresses/one: request not sent: the run was interrupted \
                 (Ctrl-C)\n"
            ),
            "{out}"
        );
        assert!(
            out.contains("applied 0 of 3 operation(s); 1 failed and was not applied; 2 not sent"),
            "{out}"
        );
        assert!(
            out.contains("not sent: create Mid/addresses/three"),
            "{out}"
        );
        assert!(out.contains("not sent: create Mid/addresses/two"), "{out}");
    }

    /// A stop that comes while the last operation is under way stops
    /// nothing: every operation was applied, and the run ends well.
    #[test]
    fn rev51_mut_a_stop_during_the_last_operation_is_a_whole_apply() {
        let dir = Scratch::new("rev51-mut-apply-last");
        export_to(&tenant(), &dir);
        for brief in [false, true] {
            let target = empty();
            let (result, out) = apply(&dir, stopping(&target, 3, write), brief);
            result.unwrap_or_else(|e| panic!("{e:#}\n{out}"));
            assert_eq!(target.written().len(), 3, "{out}");
            assert!(out.contains("applied all 3 operation(s)"), "{out}");
            assert!(!out.contains("interrupted"), "{out}");
            assert!(!out.contains("FAILED"), "{out}");
        }
    }

    /// The short form of an apply that is interrupted while its second
    /// operation is under way: that operation's line is closed with
    /// `done`, no line is opened for the third, and the short report names
    /// the third as not sent and lists what was applied.
    #[test]
    fn rev51_mut_a_brief_apply_that_is_interrupted_closes_its_line_and_reports() {
        let dir = Scratch::new("rev51-mut-apply-brief");
        export_to(&tenant(), &dir);
        let target = empty();
        let (result, out) = apply(&dir, stopping(&target, 2, write), true);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("operation 3 of 3"), "{error}");
        assert_eq!(target.written().len(), 2, "{out}");
        assert!(
            out.contains(
                "\nApplying 3 operation(s):\n  1/3  create Mid/addresses/one ... done\n  \
                 2/3  create Mid/addresses/three ... done\n"
            ),
            "{out}"
        );
        // No line was opened for the operation that was not sent.
        assert!(!out.contains("3/3"), "{out}");
        assert!(!out.contains(" stopped\n"), "{out}");
        assert!(!out.contains("... \n"), "{out}");
        assert!(
            out.contains(
                "FAILED create Mid/addresses/two: request not sent: the run was interrupted \
                 (Ctrl-C)\n"
            ),
            "{out}"
        );
        assert!(
            out.contains("applied 2 of 3 operation(s); 1 failed and was not applied; 0 not sent"),
            "{out}"
        );
        let (_, table) = out
            .split_once("\nApplied before the stop:\n")
            .unwrap_or_else(|| panic!("{out}"));
        assert!(table.contains("Mid"), "{table}");
        assert!(table.contains("addresses"), "{table}");
    }
}

/// Roadmap item 32: what SCM ships with is left out by default. The tenant
/// has a predefined snippet attached to the root, with objects and a rule,
/// next to a custom snippet and objects of its own that name the shipped
/// ones.
mod predefined {
    use super::*;

    const SHIPPED: &str = "shipped";

    fn put(sim: &Sim, collection: &str, home: Home, value: Value) {
        sim.know([value["name"].as_str().unwrap().to_string()]);
        sim.seed(collection, home, &value);
    }

    fn rule(name: &str, sources: &[&str]) -> Value {
        let base = security_rules("r", &["inh"], 0).remove(0);
        named(&with(&base, "source", strs(sources)), name)
    }

    /// The folders, both snippets, and what the vendor's snippet holds.
    fn stock() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All"), ("Leaf", "Mid")]);
        sim.add_predefined_snippet(SHIPPED);
        sim.add_snippet(SNIPPET);
        sim.attach("All", SHIPPED);
        sim.attach("Mid", SNIPPET);
        let shipped = || Home::snippet(SHIPPED);
        put(&sim, "tags", shipped(), json!({"name": "shipped-tag"}));
        put(
            &sim,
            "addresses",
            shipped(),
            json!({"name": "shipped-addr", "fqdn": "vendor.example"}),
        );
        sim.seed(
            "security-rules",
            shipped(),
            &rule("shipped-rule", &["shipped-addr"]),
        );
        sim
    }

    /// `stock` with the tenant's own config: an address that carries the
    /// shipped tag, a rule that names the shipped address and the own one,
    /// and an address in the custom snippet.
    fn world() -> Sim {
        let sim = stock();
        let mid = || Home::folder("Mid");
        put(
            &sim,
            "addresses",
            mid(),
            json!({"name": "own", "fqdn": "own.example", "tag": ["shipped-tag"]}),
        );
        sim.seed(
            "security-rules",
            mid(),
            &rule("own-rule", &["shipped-addr", "own"]),
        );
        put(
            &sim,
            "addresses",
            Home::snippet(SNIPPET),
            json!({"name": "in-snip", "fqdn": "snip.example"}),
        );
        sim
    }

    fn export_default(sim: &Sim, out: &Path) {
        let mut client = sim.client();
        export::export_default(&mut client, TSG, out, &[], &[], &[]).expect("the export works");
    }

    fn text(files: &BTreeMap<String, Vec<u8>>, path: &str) -> String {
        let bytes = files
            .get(path)
            .unwrap_or_else(|| panic!("no {path} in {:#?}", files.keys()));
        String::from_utf8(bytes.clone()).unwrap()
    }

    /// `diff <dir> tenant:x` as the command runs it by default, or with
    /// `--with-predefined`.
    fn diff_as(dir: &Path, sim: &Sim, with_predefined: bool) -> Vec<String> {
        let limits = diff::Limits {
            leave_out_predefined: !with_predefined,
            ..diff::Limits::default()
        };
        let mut out = Vec::new();
        let dir = dir.to_str().unwrap();
        diff::run_limited(dir, "tenant:x", limits, &mut connect_to(sim), &mut out)
            .expect("the diff works");
        let text = String::from_utf8(out).unwrap();
        text.lines().skip(2).map(str::to_string).collect()
    }

    fn import_as(sim: &Sim, from: &Path, apply: bool, with_predefined: bool) -> Imported {
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined,
            override_inherited: false,
            use_inherited: false,
            brief: false,
            folders: &[],
            exact_folders: false,
        };
        let mode = match apply {
            true => Mode::Apply(Consent::Yes),
            false => Mode::DryRun,
        };
        let result = import::run_for(
            "x",
            from.to_str().unwrap(),
            &limits,
            mode,
            &mut connect_to(sim),
            &mut out,
            &mut notices,
        );
        Imported {
            result,
            out: String::from_utf8(out).unwrap(),
            notices: String::from_utf8(notices).unwrap(),
        }
    }

    fn asked_for(sim: &Sim, what: &str) -> usize {
        sim.asked().iter().filter(|url| url.contains(what)).count()
    }

    #[test]
    fn a_default_export_holds_no_shipped_snippet_and_none_of_its_objects() {
        let source = world();
        let dir = Scratch::new("permute-predefined-export");
        export_default(&source, &dir);
        let files = files_of(&dir);
        // The shipped snippet was not asked for anything and has no
        // directory; the custom one has.
        assert_eq!(asked_for(&source, "snippet=shipped"), 0);
        assert!(asked_for(&source, "snippet=snip") > 0);
        assert!(
            !files.keys().any(|p| p.starts_with("snippets/shipped/")),
            "{:#?}",
            files.keys()
        );
        assert!(files.contains_key("snippets/snip/addresses.yaml"));
        // No folder file holds a copy of a shipped object, in any folder.
        for (path, bytes) in &files {
            let body = String::from_utf8(bytes.clone()).unwrap();
            if path != "manifest.yaml" && !path.starts_with("tenant/") {
                assert!(!body.contains("snippet: shipped"), "{path}:\n{body}");
                assert!(!body.contains("shipped-tag\n  snippet"), "{path}:\n{body}");
            }
        }
        let addresses = text(&files, "Mid/addresses.yaml");
        assert!(!addresses.contains("name: shipped-addr"), "{addresses}");
        assert!(addresses.contains("name: own\n"), "{addresses}");
        // The copy a folder lists of a custom snippet's object stays.
        assert!(addresses.contains("name: in-snip\n"), "{addresses}");
        let tags = files
            .get("All/tags.yaml")
            .map(|b| String::from_utf8_lossy(b).into_owned());
        assert!(!tags.unwrap_or_default().contains("shipped-tag"));

        // The marker of the shipped snippet stays where the rules sit, and
        // the rule still names the shipped address.
        let rules = text(&files, "Mid/security-rules.yaml");
        assert!(rules.contains("name: shipped\n"), "{rules}");
        assert!(rules.contains("- shipped-addr\n"), "{rules}");
        // Which snippet is attached where is the tenant's own config.
        let manifest = snapshot::read_manifest(&dir).unwrap();
        assert_eq!(manifest.without_predefined, Some(vec![SHIPPED.to_string()]));
        let data = manifest.snippets.expect("snippet data");
        assert_eq!(data.attached["All"], [SHIPPED]);
        let held: Vec<&str> = data.exported.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(held, [SNIPPET]);
        let folders = text(&files, "tenant/setup/folders.yaml");
        assert!(
            folders.contains("  snippets:\n    - shipped\n"),
            "{folders}"
        );
        assert!(folders.contains("name: All\n"), "{folders}");
        let definitions = text(&files, "tenant/setup/snippets.yaml");
        assert!(definitions.contains("name: snip\n"), "{definitions}");
        assert!(!definitions.contains("shipped"), "{definitions}");
    }

    #[test]
    fn the_flag_keeps_everything_and_the_default_reads_fewer_listings() {
        let source = world();
        let (kept, left) = (
            Scratch::new("permute-predefined-kept"),
            Scratch::new("permute-predefined-left"),
        );
        export_to(&source, &kept);
        let full = source.asked().len();
        let files = files_of(&kept);
        assert!(text(&files, "snippets/shipped/addresses.yaml").contains("shipped-addr"));
        assert!(text(&files, "Mid/addresses.yaml").contains("name: shipped-addr"));
        assert!(text(&files, "tenant/setup/snippets.yaml").contains("name: shipped"));
        let manifest = snapshot::read_manifest(&kept).unwrap();
        assert_eq!(manifest.without_predefined, None);

        let again = source.fork();
        export_default(&again, &left);
        let fewer = again.asked().len();
        let per_snippet =
            client::snippet_collections(&client::default_collections().collect::<Vec<_>>()).len();
        assert_eq!(full - fewer, per_snippet, "{full} against {fewer}");
    }

    #[test]
    fn two_default_exports_of_one_state_are_the_same_bytes() {
        let source = world();
        let (one, two) = (
            Scratch::new("permute-predefined-one"),
            Scratch::new("permute-predefined-two"),
        );
        export_default(&source, &one);
        export_default(&source.fork(), &two);
        assert_eq!(files_of(&one), files_of(&two));
    }

    /// The three references into shipped content: a rule that names an
    /// address of the predefined snippet, an object that carries its tag,
    /// and both next to a custom snippet. The model refuses a create that
    /// names an object its place cannot see, so the plan must resolve them
    /// in the tenant's full listings and say nothing about them.
    #[test]
    fn a_default_snapshot_goes_into_a_tenant_that_has_only_the_shipped_content() {
        let source = world();
        let dir = Scratch::new("permute-predefined-import");
        export_default(&source, &dir);
        let target = stock();
        target.know(["own", "in-snip"].map(str::to_string));
        let plan = import_as(&target, &dir, false, false);
        assert_eq!(plan.notes(), [""; 0], "{}", plan.out);
        let run = import_as(&target, &dir, true, false);
        if run.result.is_err() {
            failed("predefined-import", "the import failed", &run);
        }
        assert_eq!(run.notes(), [""; 0], "{}", run.out);
        assert!(!run.out.contains("shipped-rule"), "{}", run.out);
        assert!(!run.out.contains("delete "), "{}", run.out);
        check_writes(&target);
        // The tenant was never asked for the shipped snippet.
        assert_eq!(asked_for(&target, "snippet=shipped"), 0);
        assert_eq!(diff_as(&dir, &target, false), ["no differences"]);
        let again = import_as(&target, &dir, false, false);
        assert!(
            again.summary().starts_with("nothing to do"),
            "{}",
            again.out
        );
        // Its export is the snapshot, byte for byte.
        let back = Scratch::new("permute-predefined-back");
        export_default(&target.fork(), &back);
        assert_eq!(files_of(&back), files_of(&dir));
    }

    #[test]
    fn a_diff_with_a_default_snapshot_shows_the_tenants_own_changes_and_nothing_shipped() {
        let source = world();
        let dir = Scratch::new("permute-predefined-diff");
        export_default(&source, &dir);
        assert_eq!(diff_as(&dir, &source.fork(), false), ["no differences"]);
        // The vendor changes its snippet, and the tenant gets an address.
        let later = source.fork();
        put(
            &later,
            "addresses",
            Home::snippet(SHIPPED),
            json!({"name": "shipped-later", "fqdn": "later.example"}),
        );
        put(
            &later,
            "addresses",
            Home::folder("Leaf"),
            json!({"name": "new", "fqdn": "new.example"}),
        );
        assert_eq!(
            diff_as(&dir, &later.fork(), false),
            ["A Leaf/addresses/new"]
        );
        // With the flag the tenant is read in full, and what the snapshot
        // left out is one line and never an add.
        let shown = diff_as(&dir, &later.fork(), true);
        assert_eq!(shown.len(), 2, "{shown:#?}");
        assert_eq!(shown[0], "A Leaf/addresses/new");
        assert!(
            shown[1].starts_with("? predefined content: ")
                && shown[1].contains("1 predefined snippet(s)"),
            "{shown:#?}"
        );
    }

    #[test]
    fn a_snapshot_with_predefined_content_is_compared_with_a_tenant_read_in_full() {
        let source = world();
        let dir = Scratch::new("permute-predefined-kept-diff");
        export_to(&source, &dir);
        let tenant = source.fork();
        assert_eq!(diff_as(&dir, &tenant, false), ["no differences"]);
        assert!(asked_for(&tenant, "snippet=shipped") > 0);
    }

    /// The delete check still works on the tenant's own objects: the
    /// snapshot lacks an address that a rule it holds still names.
    #[test]
    fn a_delete_of_an_own_object_that_an_own_rule_names_is_still_refused() {
        let source = world();
        let dir = Scratch::new("permute-predefined-delete");
        export_default(&source, &dir);
        for folder in ["Mid", "Leaf"] {
            let path = dir.join(folder).join("addresses.yaml");
            let kept: Vec<Value> =
                snapshot::read_collection_if_present(&dir.join(folder), "addresses")
                    .unwrap()
                    .unwrap()
                    .into_iter()
                    .filter(|v| v["name"] != "own")
                    .collect();
            std::fs::write(&path, crate::yaml::emit(&Value::Array(kept))).unwrap();
        }
        let run = import_as(&source.fork(), &dir, false, false);
        let error = format!("{:#}", run.result.expect_err("the plan must fail"));
        assert!(
            error.contains("own") && error.contains("own-rule"),
            "{error}"
        );
    }

    /// A plan with a delete reads the rule collections of the predefined
    /// snippets attached to the tenant's folders, and no other collection
    /// of them, so their rules are referrers in the delete check. A plan
    /// without a delete reads nothing of them. With the flag they are read
    /// with every collection, as before. (Until the review of item 32 the
    /// rules were not read and the plan had a note that said so.)
    #[test]
    fn a_plan_with_a_delete_reads_the_rules_of_the_shipped_snippets() {
        let source = world();
        let dir = Scratch::new("permute-predefined-unread");
        export_default(&source, &dir);
        let unchanged = source.fork();
        let run = import_as(&unchanged, &dir, false, false);
        run.result.as_ref().expect("the plan works");
        assert_eq!(asked_for(&unchanged, "snippet=shipped"), 0);

        let target = source.fork();
        put(
            &target,
            "addresses",
            Home::folder("Leaf"),
            json!({"name": "extra", "fqdn": "extra.example"}),
        );
        let run = import_as(&target, &dir, false, false);
        run.result.as_ref().expect("the plan works");
        assert!(
            run.out.contains("delete Leaf/addresses/extra"),
            "{}",
            run.out
        );
        let notes = run.notes();
        assert!(notes.is_empty(), "{notes:#?}");
        let rulebases = client::snippet_collections(&client::select_collections(&[]).unwrap())
            .into_iter()
            .filter(|c| c.rulebase().is_some())
            .count();
        assert_eq!(rulebases, 10);
        assert_eq!(asked_for(&target, "snippet=shipped"), rulebases);
        assert!(!run.out.contains("shipped-rule"), "{}", run.out);

        let target = target.fork();
        let run = import_as(&target, &dir, false, true);
        run.result.as_ref().expect("the plan works");
        assert!(asked_for(&target, "snippet=shipped") > rulebases);
        assert!(
            run.out.contains("delete Leaf/addresses/extra"),
            "{}",
            run.out
        );
        let notes = run.notes();
        assert_eq!(notes.len(), 1, "{notes:#?}");
        assert!(notes[0].starts_with("? predefined content: "), "{notes:#?}");
        assert!(!run.out.contains("shipped-rule"), "{}", run.out);
        assert!(!run.out.contains("shipped-addr\n"), "{}", run.out);
    }

    /// The port check reads the tenant's full listing: an interface of the
    /// predefined snippet holds the port the snapshot's interface wants.
    #[test]
    fn a_port_that_an_interface_of_a_shipped_snippet_holds_is_still_seen() {
        let ethernet =
            |name: &str, port: &str| json!({"name": name, "default_value": port, "layer3": {}});
        let e = "ethernet-interfaces";
        let source = stock();
        put(
            &source,
            e,
            Home::folder("Mid"),
            ethernet("$mine", "ethernet1/1"),
        );
        let dir = Scratch::new("permute-predefined-port");
        export_default(&source, &dir);
        let target = stock();
        put(
            &target,
            e,
            Home::snippet(SHIPPED),
            ethernet("$eth-shipped", "ethernet1/1"),
        );
        target.know(["$mine".to_string()]);
        let run = import_as(&target, &dir, false, false);
        run.result.as_ref().expect("the plan works");
        assert!(
            !run.out.contains("create Mid/ethernet-interfaces"),
            "{}",
            run.out
        );
        let notes = run.notes();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("$eth-shipped") && n.contains("ethernet1/1")),
            "{notes:#?}"
        );
    }

    /// Review of item 32. The snippet is the source tenant's own, and the
    /// target tenant lists a snippet of that name as predefined (a snippet
    /// one tenant shares with another is read-only there). The comparison
    /// takes the snippet out as shipped content and takes the target's
    /// locked definition out too, so the snapshot's definition reads as a
    /// snippet the tenant lacks: the plan creates a snippet under a name
    /// the tenant has, and no line says that the snapshot's objects of it
    /// were not compared.
    #[test]
    fn rev32_a_snippet_that_is_read_only_in_the_target_is_noted_and_not_created() {
        let source = world();
        let dir = Scratch::new("permute-rev32-shared-snippet");
        export_default(&source, &dir);
        let files = files_of(&dir);
        assert!(
            text(&files, &format!("snippets/{SNIPPET}/addresses.yaml")).contains("in-snip"),
            "the snapshot holds the custom snippet"
        );

        let target = Sim::new(&[("All", ""), ("Mid", "All"), ("Leaf", "Mid")]);
        target.add_predefined_snippet(SHIPPED);
        target.add_predefined_snippet(SNIPPET);
        target.attach("All", SHIPPED);
        target.attach("Mid", SNIPPET);
        let run = import_as(&target, &dir, false, false);
        let out = match &run.result {
            Ok(()) => run.out.clone(),
            Err(e) => format!("{}\nerror: {e:#}", run.out),
        };
        assert!(
            !out.contains(&format!("create tenant setup/snippets/{SNIPPET}")),
            "{out}"
        );
        let notes = run.notes();
        assert!(
            notes.iter().any(|n| n.contains(SNIPPET)),
            "no note about the snippet: {notes:#?}\n{out}"
        );
    }

    /// Review of item 32: a delete that only a rule of a predefined snippet
    /// names is refused, as it was before item 32, also without
    /// `--with-predefined`: a plan with a delete reads the rules of the
    /// locked snippets. (The reviewer's `rev32_ok_` test pinned that the
    /// delete was planned with a note; this test replaces it.)
    #[test]
    fn rev32_a_delete_that_only_a_shipped_rule_names_is_refused() {
        let source = world();
        let dir = Scratch::new("permute-rev32-shipped-referrer");
        export_default(&source, &dir);
        let target = source.fork();
        put(
            &target,
            "addresses",
            Home::folder("All"),
            json!({"name": "extra", "fqdn": "extra.example"}),
        );
        target.seed(
            "security-rules",
            Home::snippet(SHIPPED),
            &rule("shipped-uses-extra", &["extra"]),
        );
        for with_predefined in [false, true] {
            let run = import_as(&target.fork(), &dir, false, with_predefined);
            let error = format!("{:#}", run.result.expect_err("the plan must fail"));
            assert!(
                error.contains("extra") && error.contains("shipped-uses-extra"),
                "{error}"
            );
        }
    }
}

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
mod fix34sec {
    use super::*;

    /// The fix pass drops every item with a `device` key from a folder
    /// listing for every purpose, the import pull included. Such an item
    /// can still name a folder object (an address group scoped to a
    /// firewall that lists an address of the folder). The planner's
    /// delete check no longer sees it, and nothing says that references
    /// from device-scoped objects were not checked, so the plan deletes
    /// the address without a note; only the API's 409 can stop it. Before
    /// the fix pass the planner saw the item and refused the delete.
    #[test]
    fn fix34sec_a_device_scoped_referrer_does_not_let_a_delete_pass_unchecked() {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "addresses",
            Home::folder("Mid"),
            &json!({"name": "victim", "ip_netmask": "10.0.0.1/32"}),
        );
        sim.seed(
            "address-groups",
            Home::folder("Mid"),
            &json!({"name": "fw-group", "static": ["victim"], "device": "007951000123456"}),
        );
        let dir = Scratch::new("fix34sec-device-referrer");
        export_to(&sim.emptied(), &dir);
        let run = import_into(&sim, &dir, false);
        let deletes_victim = run
            .out
            .lines()
            .any(|l| l.starts_with("delete") && l.contains("victim"));
        let said = run.result.is_err()
            || run
                .notes()
                .iter()
                .any(|n| n.contains("device") || n.contains("not checked"));
        assert!(
            !deletes_victim || said,
            "the plan deletes an address a device-scoped group names, without a word:\n{}\n{}",
            run.out,
            run.notices
        );
    }
}

mod device_referrers {
    use super::*;

    /// The problem line of a delete that an object scoped to a device
    /// blocks names the folder, the collection, and a count, and neither
    /// the object nor its device, either of which can be a serial number.
    #[test]
    fn a_delete_named_by_a_device_scoped_object_fails_without_naming_it() {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "addresses",
            Home::folder("Mid"),
            &json!({"name": "victim", "ip_netmask": "10.0.0.1/32"}),
        );
        sim.seed(
            "address-groups",
            Home::folder("Mid"),
            &json!({"name": "007951000654321", "static": ["victim"], "device": "007951000123456"}),
        );
        let dir = Scratch::new("device-referrer-line");
        export_to(&sim.emptied(), &dir);
        let run = import_into(&sim, &dir, false);
        let text = format!("{:?}", run.result);
        assert!(
            text.contains("cannot delete Mid/addresses/victim")
                && text.contains("an object scoped to a device (Mid/address-groups, 1 such"),
            "{text}"
        );
        assert!(!text.contains("007951000"), "{text}");
        assert!(!run.out.contains("007951000") && !run.notices.contains("007951000"));
    }
}

/// Bug review of the second fix pass of item 34 (fix34b-bug).
#[cfg(test)]
mod fix34b {
    use super::*;

    /// The objects scoped to a device are referrers of the delete check,
    /// but the check whether a name still resolves after the plan reads
    /// only the folder listings, which hold no object scoped to a device.
    /// When the device has its own object of the deleted name (a device
    /// override of a folder address), the device's group still resolves
    /// the name after the folder object goes, and the plan fails all the
    /// same. That a device-scoped object resolves a device-scoped
    /// reference first is PAN-OS semantics and was not seen on a tenant.
    ///
    /// Changed by the coordinator's decision of 2026-12-17: the delete
    /// stays blocked (fail safe), and the test pins that the problem line
    /// says to change the object in the tenant and not in the snapshot.
    #[test]
    fn fix34b_a_device_reference_that_its_own_device_object_resolves_does_not_block_a_delete() {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "addresses",
            Home::folder("Mid"),
            &json!({"name": "victim", "ip_netmask": "10.0.0.1/32"}),
        );
        sim.seed(
            "addresses",
            Home::folder("Mid"),
            &json!({"name": "victim", "ip_netmask": "10.9.9.9/32", "device": "007951000123456"}),
        );
        sim.seed(
            "address-groups",
            Home::folder("Mid"),
            &json!({"name": "grp", "static": ["victim"], "device": "007951000123456"}),
        );
        let dir = Scratch::new("fix34b-device-override");
        export_to(&sim.emptied(), &dir);
        let run = import_into(&sim, &dir, false);
        let text = format!("{:?}", run.result);
        assert!(
            text.contains("cannot delete Mid/addresses/victim")
                && text.contains("change that object in the tenant first")
                && !text.contains("snapshot's source"),
            "the problem line does not say to change the device's object in the tenant: {text}"
        );
        assert!(!text.contains("007951000"), "{text}");
    }
}

/// Bug review of item 52.
mod rev52_bugs {
    use super::*;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const OTHER: &str =
        "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";

    /// A snapshot of the one folder `Mobile Users` that keeps secrets and
    /// holds `profiles` as its agent profiles, in that order.
    fn agent_snapshot(dir: &Path, profiles: &[Value]) {
        let m = snapshot::Manifest {
            tsg_id: TSG.to_string(),
            exported_at: "2026-12-23T00:00:00Z".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            folders: vec![snapshot::FolderEntry::plain("Mobile Users")],
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: vec!["agent-profiles".to_string()],
            collections: vec!["agent-profiles".to_string()],
            before_discovery: false,
            snippets: None,
            tenant: None,
            converted_from: None,
            snippet_filter: Vec::new(),
            without_predefined: None,
            secrets_kept: true,
            tenant_secrets: false,
            files: None,
        };
        std::fs::create_dir_all(dir.join("Mobile Users")).unwrap();
        snapshot::write_manifest(dir, &m).unwrap();
        snapshot::write_collection(&dir.join("Mobile Users"), "agent-profiles", profiles).unwrap();
    }

    /// The order listing of a rulebase-like collection prints the key of
    /// two entries that share a label as JSON, and the key of an entry
    /// without a name is its whole content. `agent-profiles` is ordered and
    /// has secret paths, so a stored secret is printed by `diff`.
    #[test]
    fn rev52_the_order_listing_of_nameless_entries_prints_no_stored_secret() {
        let base = Scratch::new("rev52-order");
        let one = json!({"folder": "Mobile Users", "agent_ui": {"passcode": STORED}});
        let two = json!({"folder": "Mobile Users", "agent_ui": {"passcode": OTHER}});
        let (a, b) = (base.join("a"), base.join("b"));
        agent_snapshot(&a, &[one.clone(), two.clone()]);
        agent_snapshot(&b, &[two, one]);
        let mut out = Vec::new();
        let mut none = |_: &str| -> Result<(ScmClient, String)> { unreachable!() };
        diff::run_in(
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            &[],
            &[],
            &[],
            &mut none,
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("order changed"), "{text}");
        assert!(!text.contains("-AQ=="), "{text}");
    }

    /// In a snapshot that keeps secrets, an object whose secret the API
    /// lists in another form (a local user) is still left to the user. The
    /// note must not say that a snapshot never contains a secret.
    #[test]
    fn rev52_the_note_for_an_unwritable_secret_does_not_say_a_snapshot_never_holds_one() {
        let base = Scratch::new("rev52-note");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "bgp-auth-profiles",
            Home::folder("Mid"),
            &json!({"name": "u", "secret": "********"}),
        );
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &kept, &[], &[]).unwrap();
        let plan = import_into(&sim.emptied(), &kept, false);
        assert!(
            plan.out
                .contains("? Mid/bgp-auth-profiles/u: it holds a secret"),
            "{}",
            plan.out
        );
        assert!(
            !plan.out.contains("which a snapshot never contains"),
            "{}",
            plan.out
        );
    }

    /// `diff tenant:a tenant:b` reads both sides with their stored
    /// secrets, so a changed secret is a difference between two reads of
    /// one tenant. Two different tenants store one secret in two forms
    /// (seen live, item 66), so between them a stored secret is not
    /// compared (second review of the secrets area).
    #[test]
    fn rev52_two_reads_of_a_tenant_differ_in_a_secret_and_two_tenants_are_not_compared_in_it() {
        let radius = |secret: &str| {
            json!({"name": "r", "protocol": {"PAP": {}},
                   "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": secret}]})
        };
        let one = Sim::new(&[("All", ""), ("Mid", "All")]);
        one.seed(
            "radius-server-profiles",
            Home::folder("Mid"),
            &radius(STORED),
        );
        let two = Sim::new(&[("All", ""), ("Mid", "All")]);
        two.seed(
            "radius-server-profiles",
            Home::folder("Mid"),
            &radius(OTHER),
        );
        let diff_as = |other_tsg: &str| {
            let mut connect = |name: &str| -> Result<(ScmClient, String)> {
                Ok(match name {
                    "one" => (one.client(), TSG.to_string()),
                    _ => (two.client(), other_tsg.to_string()),
                })
            };
            let mut out = Vec::new();
            diff::run_in(
                "tenant:one",
                "tenant:two",
                &[],
                &[],
                &[],
                &mut connect,
                &mut out,
            )
            .unwrap();
            String::from_utf8(out).unwrap()
        };
        let text = diff_as(TSG);
        assert!(!text.contains("-AQ=="), "{text}");
        assert!(
            text.contains("M Mid/radius-server-profiles/r\n"),
            "two reads of a tenant with different secrets compare as equal:\n{text}"
        );
        let text = diff_as("999");
        assert!(!text.contains("-AQ=="), "{text}");
        assert!(
            !text.contains("M Mid/radius-server-profiles/r\n"),
            "the stored forms of two tenants were compared:\n{text}"
        );
    }

    /// The user docs and the module comment of the plan file still state
    /// the rules of before item 52.
    #[test]
    fn rev52_the_docs_do_not_state_the_secret_rules_of_before() {
        let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let commands = flat(include_str!("../docs/commands.md"));
        for stale in [
            "a value in a secret field is never sent, whatever it is",
            "`import` cannot see that a secret differs between the snapshot and the tenant",
            "an update is not planned either when the tenant's object has a secret and the \
             snapshot's object lacks the field",
        ] {
            assert!(!commands.contains(stale), "docs/commands.md: {stale}");
        }
        let planfile = flat(&include_str!("planfile.rs").replace("//!", ""));
        assert!(
            !planfile.contains("It holds no secret"),
            "src/planfile.rs says a plan file holds no secret"
        );
    }
}

// Goes into src/permute.rs, after `mod secrets52 { .. }`.
/// Mutation review of item 52 (stored secrets): what the tests of the
/// change did not tell from a mutant.
mod rev52_mut {
    use super::*;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const OTHER: &str =
        "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";
    const RADIUS: &str = "radius-server-profiles";

    fn radius(secret: &str) -> Value {
        json!({"name": "r", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": secret}]})
    }

    fn source() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(RADIUS, Home::folder("Mid"), &radius(STORED));
        sim
    }

    /// A tenant whose one object with a secret is in a snippet attached to
    /// `Mid`.
    fn snippet_source() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet(SNIPPET);
        sim.attach("Mid", SNIPPET);
        sim.seed(RADIUS, Home::snippet(SNIPPET), &radius(STORED));
        sim
    }

    fn export_keeping(sim: &Sim, out: &Path, keep: bool) {
        let mut client = sim.client().with_stored_secrets(keep);
        export::export_of(&mut client, TSG, out, &[], &[]).unwrap();
    }

    fn set_secret(sim: &Sim, secret: &str) {
        sim.edit(|objects| {
            for o in objects.iter_mut().filter(|o| o.path.ends_with(RADIUS)) {
                o.value = radius(secret).as_object().unwrap().clone();
            }
        });
    }

    fn sent_bodies(sim: &Sim) -> String {
        sim.written()
            .iter()
            .filter_map(|w| w.body.as_ref().map(Value::to_string))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Puts `secret` in place of the placeholder in a collection file.
    fn type_secret(file: &Path, secret: &str) {
        let text = std::fs::read_to_string(file).unwrap();
        assert!(text.contains(snapshot::SECRET_PLACEHOLDER), "{text}");
        let quoted = format!("\"{}\"", snapshot::SECRET_PLACEHOLDER);
        let typed = match text.contains(&quoted) {
            true => text.replace(&quoted, &format!("\"{secret}\"")),
            false => text.replace(snapshot::SECRET_PLACEHOLDER, &format!("\"{secret}\"")),
        };
        assert!(typed.contains(secret), "{typed}");
        std::fs::write(file, typed).unwrap();
    }

    /// `diff a b` of two snapshot directories.
    fn diff_dirs(a: &Path, b: &Path) -> String {
        let mut out = Vec::new();
        let mut none = |_: &str| -> Result<(ScmClient, String)> { unreachable!() };
        diff::run_in(
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            &[],
            &[],
            &[],
            &mut none,
            &mut out,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    fn limits(brief: bool) -> Limits<'static> {
        Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief,
            folders: &[],
            exact_folders: false,
        }
    }

    /// The command's own client is the only place that asks for stored
    /// secrets in an export, and no test can call it without a tenant, so
    /// the line is pinned in the source.
    #[test]
    fn rev52_mut_the_export_command_asks_for_stored_secrets() {
        let source = include_str!("export/mod.rs");
        let start = source.find("\npub fn run(").expect("export::run");
        let end = start
            + source[start..]
                .find("\n}\n")
                .expect("the end of export::run");
        let run = &source[start..end];
        assert!(run.contains("ScmClient::connect(tenant)"), "{run}");
        assert!(run.contains(".with_stored_secrets(true)"), "{run}");
    }

    /// The objects of a snippet keep their stored secrets in an export
    /// that keeps them, as the objects of a folder do.
    #[test]
    fn rev52_mut_an_export_keeps_the_stored_secrets_of_a_snippet_too() {
        let base = Scratch::new("rev52-mut-snippet-export");
        let sim = snippet_source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        let file = kept
            .join("snippets")
            .join(SNIPPET)
            .join(format!("{RADIUS}.yaml"));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains(STORED), "{text}");
        assert!(diff_of(&kept, &sim).contains("no differences"));
        let plain = base.join("plain");
        export_keeping(&sim, &plain, false);
        let file = plain
            .join("snippets")
            .join(SNIPPET)
            .join(format!("{RADIUS}.yaml"));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            !text.contains("-AQ==") && text.contains(snapshot::SECRET_PLACEHOLDER),
            "{text}"
        );
    }

    /// A stored form typed into the snippet file of a snapshot that does
    /// not say it keeps secrets is the placeholder to `diff` and `import`.
    #[test]
    fn rev52_mut_a_stored_form_typed_into_a_snippet_file_of_a_default_snapshot_is_hidden() {
        let base = Scratch::new("rev52-mut-snippet-typed");
        let sim = snippet_source();
        let plain = base.join("plain");
        export_keeping(&sim, &plain, false);
        let file = plain
            .join("snippets")
            .join(SNIPPET)
            .join(format!("{RADIUS}.yaml"));
        type_secret(&file, OTHER);
        let text = diff_of(&plain, &sim);
        assert!(
            text.contains("no differences") && !text.contains("-AQ=="),
            "{text}"
        );
        let target = sim.emptied();
        let done = import_into(&target, &plain, true);
        done.result.as_ref().unwrap();
        assert!(!done.out.contains("-AQ=="), "{}", done.out);
        assert!(!sent_bodies(&target).contains("-AQ=="));
    }

    /// A snapshot without `secrets: kept` hands out no stored form, also
    /// one typed into it, when the other side keeps secrets.
    #[test]
    fn rev52_mut_a_stored_form_typed_into_a_default_snapshot_is_hidden_from_a_snapshot_with_secrets(
    ) {
        let base = Scratch::new("rev52-mut-typed-mixed");
        let sim = source();
        let (kept, plain) = (base.join("kept"), base.join("plain"));
        export_keeping(&sim, &kept, true);
        export_keeping(&sim, &plain, false);
        type_secret(&plain.join("Mid").join(format!("{RADIUS}.yaml")), OTHER);
        for (a, b) in [(&kept, &plain), (&plain, &kept)] {
            let text = diff_dirs(a, b);
            assert!(
                text.contains("no differences") && !text.contains("-AQ=="),
                "{text}"
            );
        }
    }

    /// The body `diff` prints for an object without a name shows no
    /// stored secret.
    #[test]
    fn rev52_mut_the_printed_body_of_a_nameless_object_shows_no_stored_secret() {
        let base = Scratch::new("rev52-mut-nameless");
        let sim = source();
        let (a, b) = (base.join("a"), base.join("b"));
        export_keeping(&sim, &a, true);
        export_keeping(&sim, &b, true);
        let file = b.join("Mid").join(format!("{RADIUS}.yaml"));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("  name: r\n"), "{text}");
        std::fs::write(&file, text.replace("  name: r\n", "")).unwrap();
        let text = diff_dirs(&a, &b);
        assert!(
            text.contains(&format!("A Mid/{RADIUS}/(no name)\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!("  +    secret: {}\n", snapshot::SECRET_SHOWN)),
            "{text}"
        );
        assert!(!text.contains("-AQ=="), "{text}");
    }

    /// The short plan shows a changed secret as a change and prints
    /// neither value, the note counts an update that sends a secret, and
    /// the update is sent with the snapshot's stored form.
    #[test]
    fn rev52_mut_an_update_of_a_secret_is_shown_without_it_in_both_plan_forms_and_sent() {
        let base = Scratch::new("rev52-mut-update");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        set_secret(&sim, OTHER);
        for brief in [true, false] {
            let (mut out, mut notices) = (Vec::new(), Vec::new());
            import::run_for(
                "x",
                kept.to_str().unwrap(),
                &limits(brief),
                Mode::DryRun,
                &mut connect_to(&sim),
                &mut out,
                &mut notices,
            )
            .unwrap();
            let text = String::from_utf8(out).unwrap() + &String::from_utf8(notices).unwrap();
            assert!(!text.contains("-AQ=="), "brief {brief}: {text}");
            assert!(
                text.contains(&format!("-    secret: {}", snapshot::SECRET_SHOWN)),
                "brief {brief}: {text}"
            );
            assert!(
                text.contains(&format!("+    secret: {}", snapshot::SECRET_SHOWN_CHANGED)),
                "brief {brief}: {text}"
            );
            assert!(
                text.contains(
                    "note: 1 operation(s) send a secret in the form the snapshot holds it"
                ),
                "brief {brief}: {text}"
            );
        }
        assert!(sim.written().is_empty());
        let done = import_into(&sim, &kept, true);
        done.result.as_ref().unwrap();
        assert!(!done.out.contains("-AQ=="), "{}", done.out);
        let sent = sent_bodies(&sim);
        assert!(sent.contains(STORED) && !sent.contains(OTHER), "{sent}");
        assert!(diff_of(&kept, &sim).contains("no differences"));
    }

    /// A snapshot with secrets that is imported into a folder of another
    /// name (`--map-folder`) still sends them.
    #[test]
    fn rev52_mut_a_renamed_folder_of_a_snapshot_with_secrets_keeps_them() {
        let base = Scratch::new("rev52-mut-renamed");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        let target = Sim::new(&[("All", ""), ("Other", "All")]);
        let map = ["Mid=Other".to_string()];
        let limits = Limits {
            map_folders: &map,
            ..limits(false)
        };
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        import::run_for(
            "x",
            kept.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::Yes),
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        )
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains(&format!("create Other/{RADIUS}/r")), "{out}");
        assert!(!out.contains("-AQ=="), "{out}");
        assert!(sent_bodies(&target).contains(STORED));
    }

    /// A plan saved from a snapshot with secrets (`--plan-out`) is sent
    /// with them by `--apply-plan`, and neither run prints one.
    #[test]
    fn rev52_mut_a_saved_plan_of_a_snapshot_with_secrets_is_sent_with_them() {
        let base = Scratch::new("rev52-mut-saved");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        let target = sim.emptied();
        let path = base.join("plan.json");
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        import::run_saving(
            "x",
            kept.to_str().unwrap(),
            &limits(false),
            Mode::DryRun,
            Some(&path),
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        )
        .unwrap();
        assert!(target.written().is_empty());
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        import::run_saved(
            "x",
            &path,
            Consent::Yes,
            false,
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap() + &String::from_utf8(notices).unwrap();
        assert!(!text.contains("-AQ=="), "{text}");
        assert!(
            text.contains(&format!("+    secret: {}", snapshot::SECRET_SHOWN)),
            "{text}"
        );
        assert!(sent_bodies(&target).contains(STORED));
        assert!(diff_of(&kept, &target).contains("no differences"));
    }
}

/// Security review of item 53 (password hashes and tenant-level secrets).
#[cfg(test)]
mod rev53_sec {
    use super::*;

    /// A text that only looks like a password hash, in a field that is no
    /// secret, is ordinary content: a snapshot without kept secrets sends
    /// it as it is and never the placeholder in its place.
    #[test]
    fn rev53_sec_a_hash_like_text_in_an_ordinary_field_is_not_sent_as_the_placeholder() {
        const LOOKS: &str = "$1$abcdefgh$0123456789abcdefghijkl";
        let base = Scratch::new("rev53-sec-hashlike");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "addresses",
            Home::folder("Mid"),
            &json!({"name": "a", "fqdn": "a.example.com", "description": LOOKS}),
        );
        let out = base.join("plain");
        let mut client = sim.client().with_stored_secrets(false);
        export::export_of(&mut client, TSG, &out, &[], &[]).unwrap();
        let target = sim.emptied();
        let done = import_into(&target, &out, true);
        done.result.as_ref().unwrap();
        let sent: Vec<String> = target
            .written()
            .iter()
            .filter_map(|w| w.body.as_ref().map(Value::to_string))
            .collect();
        assert!(
            !sent
                .iter()
                .any(|b| b.contains(snapshot::SECRET_PLACEHOLDER)),
            "the placeholder was sent to the tenant: {sent:?}"
        );
    }
}

mod rev53_bugs {
    use super::*;

    /// A snapshot written by item 52 (`secrets: kept`) holds the placeholder
    /// for a local user's password. Its own unchanged tenant must still diff
    /// clean and plan nothing, as it did before item 53.
    #[test]
    fn rev53_bug_a_snapshot_of_item_52_still_matches_its_unchanged_tenant() {
        let base = Scratch::new("rev53-bug-kept");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "local-users",
            Home::folder("Mid"),
            &json!({"name": "u", "password": "********"}),
        );
        let dir = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap();
        let manifest = dir.join("manifest.yaml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        assert!(text.contains("secrets: all\n"), "{text}");
        std::fs::write(&manifest, text.replace("secrets: all\n", "secrets: kept\n")).unwrap();
        let users = dir.join("Mid").join("local-users.yaml");
        let text = std::fs::read_to_string(&users).unwrap();
        let hidden = crate::yaml::emit(&json!({"password": (snapshot::SECRET_PLACEHOLDER)}));
        let old: String = text
            .lines()
            .map(|l| match l.trim_start().starts_with("password: ") {
                true => format!("  {}\n", hidden.trim_end()),
                false => format!("{l}\n"),
            })
            .collect();
        assert_ne!(old, text, "the export held a hash");
        std::fs::write(&users, old).unwrap();

        let same = diff_of(&dir, &sim);
        assert!(same.contains("no differences"), "{same}");
        let plan = import_into(&sim, &dir, false);
        plan.result.as_ref().unwrap();
        assert!(plan.notes().is_empty(), "{}", plan.out);
        assert!(plan.summary().starts_with("nothing to do"), "{}", plan.out);
    }
}

/// Item 54: certificates with their private keys.
mod certificates54 {
    use super::*;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    const CA: &str = "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----";

    fn source() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "server", "public_key": PEM}),
        );
        sim.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "ca", "public_key": CA}),
        );
        sim.seed(
            "tls-service-profiles",
            Home::folder("Mid"),
            &json!({"name": "tls", "certificate": "server"}),
        );
        sim.know(["server".to_string()]);
        sim.give_key("server");
        sim
    }

    fn export_keeping(sim: &Sim, out: &Path, keep: bool) {
        let mut client = sim.client().with_stored_secrets(keep);
        export::export_of(&mut client, TSG, out, &[], &[]).unwrap();
    }

    fn file(dir: &Path, folder: &str) -> String {
        std::fs::read_to_string(dir.join(folder).join("certificates.yaml")).unwrap()
    }

    /// An export holds the encrypted key and the passphrase of a
    /// certificate that has a key, and nothing more for one that has none.
    /// The certificate is exported once although two folders list it, and
    /// an export that keeps no secrets asks for no key.
    #[test]
    fn an_export_holds_the_key_of_a_certificate_that_has_one() {
        let base = Scratch::new("cert54-export");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        for folder in ["All", "Mid"] {
            let text = file(&kept, folder);
            assert_eq!(text.matches("private_key: ").count(), 1, "{text}");
            assert_eq!(text.matches("passphrase: scmk1-").count(), 1, "{text}");
            assert!(text.contains("ENCRYPTED PRIVATE KEY"), "{text}");
        }
        let exports = |sim: &Sim| {
            sim.written()
                .iter()
                .filter(|w| w.url.ends_with(":export"))
                .count()
        };
        assert_eq!(exports(&sim), 2, "one request per certificate");

        let plain_sim = source();
        let plain = base.join("plain");
        export_keeping(&plain_sim, &plain, false);
        assert!(!file(&plain, "All").contains("private_key"));
        assert_eq!(exports(&plain_sim), 0);
    }

    /// A renewed certificate is replaced under its name while a profile
    /// names it, and a certificate the tenant holds without its key gets
    /// the key of the snapshot, both by the import request (seen live).
    #[test]
    fn a_certificate_is_replaced_in_place_and_gets_its_key() {
        let base = Scratch::new("cert72-replace");
        let dir = base.join("snap");
        export_keeping(&source(), &dir, true);
        for held in [CA, PEM] {
            let target = Sim::new(&[("All", ""), ("Mid", "All")]);
            for (name, pem) in [("server", held), ("ca", CA)] {
                target.seed(
                    "certificates",
                    Home::folder("All"),
                    &json!({"name": name, "public_key": pem}),
                );
            }
            target.seed(
                "tls-service-profiles",
                Home::folder("Mid"),
                &json!({"name": "tls", "certificate": "server"}),
            );
            target.know(["server".to_string()]);
            let run = import_into(&target, &dir, true);
            assert!(run.result.is_ok(), "{:?}\n{}", run.result, run.out);
            let sent: Vec<String> = target
                .written()
                .into_iter()
                .filter(|w| !w.url.ends_with(":export"))
                .map(|w| w.url)
                .collect();
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert!(sent[0].ends_with("/certificates:import"), "{sent:?}");
            assert!(target.has_key("server"));
            let again = import_into(&target, &dir, false);
            assert!(again.out.contains("nothing to do"), "{}", again.out);
        }
    }

    /// What an older snapshot did not read is a `?` line and exit status 1,
    /// as for every other collection an older export lacks, and never a
    /// silent `no differences`.
    #[test]
    fn rev72_bug_a_segment_an_older_snapshot_did_not_read_gets_a_line() {
        let base = Scratch::new("rev72-segments-diff");
        let dir = base.join("snap");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        export_to(&sim, &dir);
        let manifest = dir.join("manifest.yaml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        let version = crate::scratch::version_line();
        std::fs::write(&manifest, text.replace(&version, "tool_version: \"0.3.0\"")).unwrap();
        sim.seed(
            "device-context-segments",
            Home::folder("Mid"),
            &json!({"name": "seg"}),
        );
        let out = diff_of(&dir, &sim);
        assert!(out.contains("Mid/device-context-segments"), "{out}");
    }

    /// Before 0.4 an export read the device context segments for the root
    /// folder alone, so such a snapshot plans no delete of one elsewhere.
    #[test]
    fn an_older_snapshot_says_nothing_about_a_segment_below_the_root() {
        let base = Scratch::new("item72-segments");
        let dir = base.join("snap");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        export_to(&sim, &dir);
        sim.seed(
            "device-context-segments",
            Home::folder("Mid"),
            &json!({"name": "seg"}),
        );
        let now = import_into(&sim, &dir, false);
        assert!(
            now.out.contains("delete Mid/device-context-segments/seg"),
            "{}",
            now.out
        );
        let manifest = dir.join("manifest.yaml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        let version = crate::scratch::version_line();
        assert!(text.contains(&version), "{text}");
        std::fs::write(&manifest, text.replace(&version, "tool_version: \"0.3.0\"")).unwrap();
        let old = import_into(&sim, &dir, false);
        assert!(
            !old.out.contains("delete Mid/device-context-segments/seg"),
            "{}",
            old.out
        );
    }

    /// The API encrypts a key anew for every export. A second export into
    /// the same directory keeps the key it already holds for an unchanged
    /// certificate, so the snapshot stays byte-identical, and the tenant
    /// diffs clean against it although no listing holds a key.
    #[test]
    fn a_second_export_keeps_the_bytes_and_the_tenant_diffs_clean() {
        let base = Scratch::new("cert54-again");
        let sim = source();
        let dir = base.join("snap");
        export_keeping(&sim, &dir, true);
        let first = file(&dir, "All");
        export_keeping(&sim, &dir, true);
        assert_eq!(file(&dir, "All"), first);
        let other = base.join("other");
        export_keeping(&sim, &other, true);
        assert_ne!(
            file(&other, "All"),
            first,
            "another passphrase, another key text"
        );
        let same = diff_of(&dir, &sim);
        assert!(same.contains("no differences"), "{same}");
        let between = diff_of(&other, &sim);
        assert!(between.contains("no differences"), "{between}");
    }

    /// Mutation review of item 67. An apply with `--yes` at a terminal
    /// (`Consent::YesAsking`) still asks for the key file of a
    /// certificate that is used with its key, asks no confirmation, and
    /// creates the certificate with the key of the file.
    #[test]
    fn rev67_mut_yes_at_a_terminal_still_asks_for_the_key_file() {
        let base = Scratch::new("rev67-mut-yes-key");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "server", "public_key": PEM}),
        );
        sim.seed(
            "tls-service-profiles",
            Home::folder("Mid"),
            &json!({"name": "tls", "certificate": "server"}),
        );
        sim.know(["server".to_string()]);
        let dir = base.join("snap");
        export_keeping(&sim, &dir, true);
        std::fs::create_dir_all(base.join("keys")).unwrap();
        let key = base.join("keys").join("server.key");
        std::fs::write(
            &key,
            "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let target = sim.emptied();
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
        let mut input = std::io::Cursor::new(format!("{}\n", key.display()));
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let result = import::run_for(
            "x",
            dir.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::YesAsking(&mut input)),
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        );
        let notices = String::from_utf8(notices).unwrap();
        assert!(result.is_ok(), "{result:?}\n{notices}");
        assert!(
            notices.contains("All/certificates/server is used with its private key"),
            "{notices}"
        );
        assert!(!notices.contains("[y/N]"), "{notices}");
        assert!(target.has_key("server"));
    }

    /// An import creates the certificate with its key before the profile
    /// that names it, prints neither key nor passphrase, and the tenant
    /// then holds the key. The certificate without a key arrives too.
    #[test]
    fn an_import_creates_a_certificate_with_its_key() {
        let base = Scratch::new("cert54-import");
        let sim = source();
        let dir = base.join("snap");
        export_keeping(&sim, &dir, true);
        let target = sim.emptied();
        let done = import_into(&target, &dir, true);
        done.result.as_ref().unwrap();
        for text in [&done.out, &done.notices] {
            assert!(
                !text.contains("scmk1-") && !text.contains("ENCRYPTED"),
                "{text}"
            );
        }
        assert!(target.has_key("server") && !target.has_key("ca"));
        let urls: Vec<String> = target.written().iter().map(|w| w.url.clone()).collect();
        let at = |needle: &str| urls.iter().position(|u| u.contains(needle)).unwrap();
        assert!(
            at("certificates:import") < at("tls-service-profiles"),
            "{urls:?}"
        );
        let after = diff_of(&dir, &target);
        assert!(after.contains("no differences"), "{after}");
        // The new tenant gives the key out again.
        let again = base.join("again");
        export_keeping(&target, &again, true);
        assert_eq!(file(&again, "All").matches("private_key: ").count(), 1);
    }

    /// A snapshot without kept secrets (an older one) never sends a key
    /// that someone typed into it: the certificate is left with a note.
    #[test]
    fn a_key_typed_into_a_snapshot_without_secrets_is_never_sent() {
        let base = Scratch::new("cert54-typed");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        let plain = base.join("plain");
        export_keeping(&sim, &plain, false);
        std::fs::copy(
            kept.join("All").join("certificates.yaml"),
            plain.join("All").join("certificates.yaml"),
        )
        .unwrap();
        let target = sim.emptied();
        let done = import_into(&target, &plain, true);
        assert!(
            !target.written().iter().any(|w| {
                w.body
                    .as_ref()
                    .is_some_and(|b| b.to_string().contains("key_file"))
            }),
            "{:?}",
            done.out
        );
        assert!(!target.has_key("server"));
    }
}

/// Bug review of item 54 (certificates with private keys).
#[cfg(test)]
mod rev54_bugs {
    use super::*;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

    fn exports(sim: &Sim) -> usize {
        sim.written()
            .iter()
            .filter(|w| w.url.ends_with(":export"))
            .count()
    }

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

    /// A default export leaves out what SCM ships with, so it must not
    /// ask the API for the private key of a certificate of a predefined
    /// snippet that a folder lists: the copy is dropped right after.
    #[test]
    fn rev54_bug_no_key_is_exported_for_a_certificate_the_export_leaves_out() {
        let base = Scratch::new("rev54-bug-shipped");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_predefined_snippet("shipped");
        sim.attach("All", "shipped");
        sim.seed(
            "certificates",
            Home::snippet("shipped"),
            &json!({"name": "vendor-ca", "public_key": PEM}),
        );
        sim.give_key("vendor-ca");
        let out = base.join("snap");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_default(&mut client, TSG, &out, &[], &[], &[]).unwrap();
        let held = std::fs::read_to_string(out.join("All").join("certificates.yaml"));
        assert!(
            !held.is_ok_and(|text| text.contains("vendor-ca")),
            "the shipped certificate is left out"
        );
        assert_eq!(exports(&sim), 0, "{:?}", sim.written());
    }

    /// A snippet certificate.
    #[test]
    fn rev54_ok_a_snippet_certificate_round_trips_with_its_key() {
        let base = Scratch::new("rev54-x-snippet");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet("s");
        sim.attach("Mid", "s");
        sim.seed(
            "certificates",
            Home::snippet("s"),
            &json!({"name": "in-snip", "public_key": PEM}),
        );
        sim.give_key("in-snip");
        let dir = base.join("snap");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap();
        assert_eq!(exports(&sim), 1, "{:?}", sim.written());
        let target = sim.emptied();
        let done = import_into(&target, &dir, true);
        done.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}", done.out));
        assert!(target.has_key("in-snip"), "{}", done.out);
        let after = diff_of(&dir, &target);
        assert!(after.contains("no differences"), "{after}");
        let again = import_into(&target, &dir, false);
        assert!(
            again.summary().starts_with("nothing to do"),
            "{}",
            again.out
        );
    }

    /// A saved plan.
    #[test]
    fn rev54_ok_a_saved_plan_sends_the_key() {
        let base = Scratch::new("rev54-x-saved");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "server", "public_key": PEM}),
        );
        sim.give_key("server");
        let dir = base.join("snap");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap();
        let target = sim.emptied();
        let path = base.join("plan.json");
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        import::run_saving(
            "x",
            dir.to_str().unwrap(),
            &limits(),
            Mode::DryRun,
            Some(&path),
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        )
        .unwrap();
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        import::run_saved(
            "x",
            &path,
            Consent::Yes,
            false,
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap() + &String::from_utf8(notices).unwrap();
        assert!(
            !text.contains("scmk1-") && !text.contains("ENCRYPTED"),
            "{text}"
        );
        assert!(target.has_key("server"), "{text}");
    }

    /// A snapshot that holds no key for a certificate cannot say whether
    /// the certificate has one in its tenant (an export that keeps no
    /// secrets, a snapshot from before keys were exported, a key the API
    /// refused to give). The import creates the certificate without a
    /// key, which nothing can repair but a delete by hand, so the plan
    /// must say so.
    #[test]
    fn rev54_bug_a_certificate_created_without_a_key_is_said_in_the_plan() {
        let base = Scratch::new("rev54-bug-keyless");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "server", "public_key": PEM}),
        );
        sim.give_key("server");
        let dir = base.join("plain");
        let mut client = sim.client().with_stored_secrets(false);
        export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap();
        let target = sim.emptied();
        let done = import_into(&target, &dir, false);
        assert!(
            done.out.contains("create All/certificates/server"),
            "{}",
            done.out
        );
        let text = format!("{}{}", done.out, done.notices);
        assert!(
            text.contains("private key") || text.contains("without its key"),
            "the plan creates a certificate without its key and says nothing:\n{text}"
        );
    }

    /// The API can leave a certificate behind without its key when it
    /// refuses the key of an import (seen live). The next import must not
    /// say that the tenant matches a snapshot that holds the key.
    #[test]
    fn rev54_bug_a_certificate_left_without_its_key_is_not_nothing_to_do() {
        let base = Scratch::new("rev54-bug-half");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "server", "public_key": PEM}),
        );
        sim.give_key("server");
        let dir = base.join("snap");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap();
        // The target holds the certificate as a refused key import left it.
        let target = sim.emptied();
        target.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "server", "public_key": PEM}),
        );
        assert!(!target.has_key("server"));
        let done = import_into(&target, &dir, false);
        let text = format!("{}{}", done.out, done.notices);
        assert!(
            !done.summary().starts_with("nothing to do") || text.contains("key"),
            "the tenant's certificate has no key, the snapshot's has one, and the plan says:\n{text}"
        );
    }
}

// Goes at the end of src/permute.rs, as a new module after `mod certificates54` (the file itself is `#[cfg(test)]` in src/main.rs).
#[cfg(test)]
mod rev54_mut {
    use super::*;
    use crate::auth::test_support::{authenticator, FakeClock};
    use crate::http::{HttpError, Request, Response, Transport};

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    const CA: &str = "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----";

    fn source() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        for (name, pem) in [("server", PEM), ("ca", CA)] {
            sim.seed(
                "certificates",
                Home::folder("All"),
                &json!({"name": name, "public_key": pem}),
            );
        }
        sim.give_key("server");
        sim
    }

    fn exports(sim: &Sim) -> usize {
        sim.written()
            .iter()
            .filter(|w| w.url.ends_with(":export"))
            .count()
    }

    fn pull_keeping(client: &mut ScmClient, purpose: Purpose) -> Pulled {
        let wanted = Wanted::for_export(client::default_collections().collect());
        export::pull(client, TSG, &[], &wanted, purpose).expect("the pull works")
    }

    fn certificates(pulled: &Pulled) -> String {
        let items: Vec<Value> = pulled
            .files
            .iter()
            .filter(|(_, name, _)| *name == "certificates")
            .flat_map(|(_, _, items)| items.clone())
            .collect();
        Value::Array(items).to_string()
    }

    /// A tenant that refuses every key export with HTTP 400, as the API
    /// does for a key that may not be exported.
    struct NoExport(Sim);

    impl Transport for NoExport {
        fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
            match req.url.ends_with(":export") {
                true => Ok(Response {
                    status: 400,
                    headers: Vec::new(),
                    body: br#"{"_errors": [{"code": "API_I00013", "message": "no"}]}"#.to_vec(),
                }),
                false => self.0.send(req),
            }
        }
    }

    /// A pull for a comparison or an import plan asks for no key, also
    /// with a client that keeps secrets; only an export does.
    #[test]
    fn rev54_mut_only_an_export_asks_for_keys() {
        let sim = source();
        let mut client = sim.client().with_stored_secrets(true);
        let pulled = pull_keeping(&mut client, Purpose::Diff);
        assert_eq!(exports(&sim), 0, "{:?}", sim.written());
        assert!(!certificates(&pulled).contains("private_key"));
        // An import asks too, and marks a certificate without a key.
        let sim = source();
        let mut client = sim.client().with_stored_secrets(true);
        let pulled = pull_keeping(&mut client, Purpose::Import);
        assert_eq!(exports(&sim), 2);
        assert!(certificates(&pulled).contains("private_key"));
        let sim = source();
        let mut client = sim.client().with_stored_secrets(true);
        let pulled = pull_keeping(&mut client, Purpose::Export { previous: None });
        assert_eq!(exports(&sim), 2);
        assert!(certificates(&pulled).contains("private_key"));
        assert!(pulled.warnings.is_empty(), "{:?}", pulled.warnings);
    }

    /// When the API refuses the exports, the export goes on, the
    /// certificates are in the snapshot without a key, and one warning
    /// of the pull counts them.
    #[test]
    fn rev54_mut_a_refused_key_export_is_a_warning_of_the_pull() {
        let sim = source();
        let mut client = ScmClient::new(
            Box::new(NoExport(sim.clone())),
            authenticator(&FakeClock::new()),
        )
        .with_stored_secrets(true);
        let pulled = pull_keeping(&mut client, Purpose::Export { previous: None });
        let text = certificates(&pulled);
        assert!(
            text.contains("server") && !text.contains("private_key"),
            "{text}"
        );
        let about: Vec<&String> = pulled
            .warnings
            .iter()
            .filter(|w| w.contains("private key"))
            .collect();
        assert_eq!(about.len(), 1, "{:?}", pulled.warnings);
        assert!(
            about[0].contains("refused to export 2 object(s) of certificates"),
            "{}",
            about[0]
        );
    }

    /// The certificate of a snippet gets its key in the snippet's file.
    #[test]
    fn rev54_mut_a_certificate_of_a_snippet_is_exported_with_its_key() {
        let base = Scratch::new("rev54-mut-snippet");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet("s");
        sim.seed(
            "certificates",
            Home::snippet("s"),
            &json!({"name": "inner", "public_key": PEM}),
        );
        sim.give_key("inner");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &base.join("snap"), &[], &[]).unwrap();
        let text = std::fs::read_to_string(base.join("snap/snippets/s/certificates.yaml")).unwrap();
        assert_eq!(text.matches("private_key: ").count(), 1, "{text}");
        assert_eq!(text.matches("passphrase: scmk1-").count(), 1, "{text}");
        assert_eq!(exports(&sim), 1);
    }
}

/// Security review of item 56 (new passwords for created local users).
#[cfg(test)]
mod rev56_sec {
    use super::*;

    const KNOWN: &str = "scmp1-00112233445566778899aabbccddeeff";
    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const RADIUS: &str = "radius-server-profiles";

    fn source() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            RADIUS,
            Home::folder("Mid"),
            &json!({"name": "r", "protocol": {"PAP": {}},
                "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": STORED}]}),
        );
        sim.seed(
            "local-users",
            Home::folder("Mid"),
            &json!({"name": "u", "password": "********"}),
        );
        sim
    }

    fn export_keeping(sim: &Sim, out: &Path, keep: bool) {
        let mut client = sim.client().with_stored_secrets(keep);
        export::export_of(&mut client, TSG, out, &[], &[]).unwrap();
    }

    /// Puts `value` in place of the value of every `key:` line of a
    /// collection file of the folder `Mid`.
    fn type_into(dir: &Path, collection: &str, key: &str, value: &str) {
        let path = dir.join("Mid").join(format!("{collection}.yaml"));
        let text = std::fs::read_to_string(&path).unwrap();
        let mut hits = 0;
        let edited: Vec<String> = text
            .lines()
            .map(|l| match l.trim_start().strip_prefix(&format!("{key}: ")) {
                Some(_) => {
                    hits += 1;
                    let indent = l.len() - l.trim_start().len();
                    format!("{}{key}: {value}", " ".repeat(indent))
                }
                None => l.to_string(),
            })
            .collect();
        assert!(hits > 0, "{text}");
        std::fs::write(&path, edited.join("\n") + "\n").unwrap();
    }

    fn sent_bodies(sim: &Sim) -> String {
        sim.written()
            .iter()
            .filter_map(|w| w.body.as_ref().map(Value::to_string))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// A text in the form of a made password that someone typed into a
    /// snapshot is no password scmuggler made in this run. The plan says
    /// the user gets "a new random password", so the create must carry a
    /// fresh one and never the text of the file.
    #[test]
    fn rev56_sec_a_password_typed_into_a_snapshot_is_not_sent_as_a_new_random_one() {
        let base = Scratch::new("rev56-sec-typed");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        type_into(&kept, "local-users", "password", KNOWN);
        let target = sim.emptied();
        import::passwords_into(Some(&base));
        let done = import_into(&target, &kept, true);
        import::passwords_into(None);
        let sent = sent_bodies(&target);
        assert!(
            !sent.contains(KNOWN),
            "the create carried the password of the snapshot file, and the plan said:\n{}\n{}",
            done.out,
            done.notices
        );
    }

    /// The same text never replaces the password of a user the tenant
    /// already has: no update of a local user sends a password.
    #[test]
    fn rev56_sec_ok_a_password_typed_into_a_snapshot_never_overwrites_a_user_of_the_tenant() {
        let base = Scratch::new("rev56-sec-update");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        type_into(&kept, "local-users", "password", KNOWN);
        let target = sim.fork();
        import::passwords_into(Some(&base));
        let done = import_into(&target, &kept, true);
        import::passwords_into(None);
        let sent = sent_bodies(&target);
        assert!(
            !sent.contains(KNOWN),
            "an update set a password from the snapshot file on an existing user:\n{}\n{}",
            done.out,
            done.notices
        );
    }

    /// The form of a made password at a secret path of another collection
    /// (the shared secret of a RADIUS server) is a text typed by hand and
    /// is never sent.
    #[test]
    fn rev56_sec_the_password_form_at_another_secret_path_is_not_sent() {
        let base = Scratch::new("rev56-sec-radius");
        let sim = source();
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        type_into(&kept, RADIUS, "secret", KNOWN);
        let target = sim.emptied();
        import::passwords_into(Some(&base));
        let done = import_into(&target, &kept, true);
        import::passwords_into(None);
        let sent = sent_bodies(&target);
        assert!(
            !sent.contains(KNOWN),
            "a typed text was sent as the RADIUS secret:\n{}",
            done.out
        );
    }

    /// Control: a snapshot that keeps no secrets hands out the placeholder
    /// for the typed text, so the user gets a fresh password.
    #[test]
    fn rev56_sec_ok_a_snapshot_without_secrets_never_sends_a_typed_password() {
        let base = Scratch::new("rev56-sec-plain");
        let sim = source();
        let plain = base.join("plain");
        export_keeping(&sim, &plain, false);
        type_into(&plain, "local-users", "password", KNOWN);
        type_into(&plain, RADIUS, "secret", &format!("\"{STORED}\""));
        let target = sim.emptied();
        import::passwords_into(Some(&base));
        let done = import_into(&target, &plain, true);
        import::passwords_into(None);
        let sent = sent_bodies(&target);
        assert!(!sent.contains(KNOWN) && !sent.contains(STORED), "{sent}");
        let all = format!(
            "{}{}{:?}",
            done.out,
            done.notices,
            done.result.as_ref().err().map(|e| format!("{e:#}"))
        );
        assert!(!all.contains("scmp1-"), "{all}");
        assert!(sent.contains("scmp1-"), "{sent}\n{all}");
    }

    /// A plan saved with `--plan-out` whose only secret is a password
    /// scmuggler made is sent by `--apply-plan`: the passwords file it
    /// writes must not list a user whose create the client itself refused.
    #[test]
    fn rev56_sec_a_saved_plan_with_a_made_password_is_sent() {
        let base = Scratch::new("rev56-sec-saved");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "local-users",
            Home::folder("Mid"),
            &json!({"name": "u", "password": "********"}),
        );
        let plain = base.join("plain");
        export_keeping(&sim, &plain, false);
        let target = sim.emptied();
        let path = base.join("plan.json");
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
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        import::run_saving(
            "x",
            plain.to_str().unwrap(),
            &limits,
            Mode::DryRun,
            Some(&path),
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        )
        .unwrap();
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        import::passwords_into(Some(&base));
        let result = import::run_saved(
            "x",
            &path,
            Consent::Yes,
            false,
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        );
        import::passwords_into(None);
        let text = String::from_utf8(out).unwrap() + &String::from_utf8(notices).unwrap();
        assert!(!text.contains("scmp1-"), "{text}");
        assert!(
            result.is_ok(),
            "{:?}\n{text}",
            result.err().map(|e| format!("{e:#}"))
        );
        assert!(sent_bodies(&target).contains("scmp1-"), "{text}");
    }
}

/// Bug review of items 55 and 56.
#[cfg(test)]
mod rev56_bugs {
    use super::*;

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

    fn sent_bodies(sim: &Sim) -> String {
        sim.written()
            .iter()
            .filter_map(|w| w.body.as_ref().map(Value::to_string))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// A tenant whose only object is a local user, exported.
    fn exported(base: &Path) -> (Sim, std::path::PathBuf) {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "local-users",
            Home::folder("Mid"),
            &json!({"name": "u", "password": "********"}),
        );
        let dir = base.join("snap");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap();
        (sim, dir)
    }

    fn saved(target: &Sim, dir: &Path, path: &Path) {
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        import::run_saving(
            "x",
            dir.to_str().unwrap(),
            &limits(),
            Mode::DryRun,
            Some(path),
            &mut connect_to(target),
            &mut out,
            &mut notices,
        )
        .unwrap();
        assert!(target.written().is_empty());
    }

    /// A plan that creates a local user and is saved with `--plan-out` is
    /// sent by `--apply-plan` like any other: the create carries the
    /// password the plan file holds.
    #[test]
    fn rev56_bug_a_saved_plan_with_a_new_password_is_sent() {
        let base = Scratch::new("rev56-bug-saved");
        let (sim, dir) = exported(&base);
        let target = sim.emptied();
        let path = base.join("plan.json");
        saved(&target, &dir, &path);
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let result = import::run_saved(
            "x",
            &path,
            Consent::Yes,
            false,
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        assert!(result.is_ok(), "{result:?}\n{out}");
        assert!(out.contains("applied all 1 operation(s)"), "{out}");
        assert!(
            sent_bodies(&target).contains(snapshot::PASSWORD_PREFIX),
            "{:?}",
            target.written()
        );
    }

    /// When the passwords file cannot be written, nothing is sent, and the
    /// saved plan is still there to be sent from another directory.
    #[test]
    fn rev56_bug_a_passwords_file_that_cannot_be_written_does_not_spend_the_saved_plan() {
        let base = Scratch::new("rev56-bug-spent");
        let (sim, dir) = exported(&base);
        let target = sim.emptied();
        let path = base.join("plan.json");
        saved(&target, &dir, &path);
        import::passwords_into(Some(&base.join("no-such-directory")));
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let result = import::run_saved(
            "x",
            &path,
            Consent::Yes,
            false,
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        );
        import::passwords_into(None);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("nothing was sent to the tenant"), "{error}");
        assert!(target.written().is_empty());
        assert!(
            path.exists(),
            "the plan file was moved to .sent although nothing was sent: {error}"
        );
    }
}

/// Mutation review of items 55 and 56.
#[cfg(test)]
mod rev56_mut {
    use super::*;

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

    fn passwords_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("scmuggler-passwords-"))
            .collect()
    }

    /// When a saved plan cannot be moved aside, nothing is sent, and the
    /// passwords file that was written first is removed again: no file of
    /// passwords for users that were never created is left.
    #[test]
    fn rev56_mut_a_plan_that_cannot_be_spent_leaves_no_passwords_file() {
        let base = Scratch::new("rev56-mut-unspent");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "local-users",
            Home::folder("Mid"),
            &json!({"name": "u", "password": "********"}),
        );
        let dir = base.join("snap");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap();
        let target = sim.emptied();
        let path = base.join("plan.json");
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        import::run_saving(
            "x",
            dir.to_str().unwrap(),
            &limits(),
            Mode::DryRun,
            Some(&path),
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        )
        .unwrap();
        // The place the plan file is moved to is taken by a directory
        // with an entry, so the move fails.
        std::fs::create_dir_all(base.join("plan.json.sent").join("taken")).unwrap();
        let files = base.join("passwords");
        std::fs::create_dir_all(&files).unwrap();
        import::passwords_into(Some(&files));
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let result = import::run_saved(
            "x",
            &path,
            Consent::Yes,
            false,
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        );
        import::passwords_into(None);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("nothing was sent to the tenant"), "{error}");
        assert!(error.contains("cannot move the plan file aside"), "{error}");
        assert!(target.written().is_empty());
        assert!(path.exists());
        assert_eq!(passwords_files(&files), Vec::<String>::new());
        let notices = String::from_utf8(notices).unwrap();
        assert!(!notices.contains("scmuggler-passwords-"), "{notices}");

        // Control: with the place free the same plan is sent and its
        // passwords file stays.
        std::fs::remove_dir_all(base.join("plan.json.sent")).unwrap();
        import::passwords_into(Some(&files));
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let result = import::run_saved(
            "x",
            &path,
            Consent::Yes,
            false,
            &mut connect_to(&target),
            &mut out,
            &mut notices,
        );
        import::passwords_into(None);
        result.unwrap();
        assert_eq!(passwords_files(&files).len(), 1);
        assert_eq!(target.written().len(), 1);
    }

    /// A local user of a snippet gets a new password too, and the file
    /// names the snippet as its place.
    #[test]
    fn rev56_mut_a_user_of_a_snippet_is_listed_under_its_snippet() {
        let base = Scratch::new("rev56-mut-snippet");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet("extra");
        sim.attach("Mid", "extra");
        sim.seed(
            "local-users",
            Home::snippet("extra"),
            &json!({"name": "su", "password": "********"}),
        );
        let dir = base.join("snap");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &dir, &[], &[]).unwrap();
        let target = sim.emptied();
        let files = base.join("passwords");
        std::fs::create_dir_all(&files).unwrap();
        import::passwords_into(Some(&files));
        let done = import_into(&target, &dir, true);
        import::passwords_into(None);
        done.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:#}\n{}", done.out));
        let names = passwords_files(&files);
        assert_eq!(names.len(), 1, "{names:?}\n{}", done.out);
        let text = std::fs::read_to_string(files.join(&names[0])).unwrap();
        assert!(
            text.contains("place: snippet extra\n") && text.contains("name: su\n"),
            "{text}"
        );
        assert!(!text.contains("place: folder"), "{text}");
    }
}

/// Item 59: a text the API lists at a secret field (a header value of an
/// HTTP server profile) is kept by an export and sent back by an import.
#[cfg(test)]
mod listed59 {
    use super::*;

    const HTTP: &str = "http-server-profiles";
    const VALUE: &str = "Bearer invented-header-value";

    fn profile(value: &str) -> Value {
        json!({"name": "hook", "server": [{"name": "s1", "address": "192.0.2.5"}],
               "format": {"system": {"headers": [{"name": "Authorization", "value": value}]}}})
    }

    fn source(value: &str) -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(HTTP, Home::folder("Mid"), &profile(value));
        sim
    }

    fn export_keeping(sim: &Sim, out: &Path, keep: bool) {
        let mut client = sim.client().with_stored_secrets(keep);
        export::export_of(&mut client, TSG, out, &[], &[]).unwrap();
    }

    fn file(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("Mid").join(format!("{HTTP}.yaml"))).unwrap()
    }

    /// The export holds the value in the plain form and never as text, the
    /// snapshot matches its tenant, and an import into a tenant without
    /// the profile sends the text and shows none of it.
    #[test]
    fn a_listed_value_is_kept_and_sent_back() {
        let base = Scratch::new("listed59-roundtrip");
        let sim = source(VALUE);
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        let text = file(&kept);
        assert!(text.contains(snapshot::PLAIN_PREFIX), "{text}");
        assert!(!text.contains("invented-header-value"), "{text}");
        assert!(diff_of(&kept, &sim).contains("no differences"));

        let target = sim.emptied();
        let done = import_into(&target, &kept, true);
        assert!(!done.out.contains("invented-header-value"), "{}", done.out);
        assert!(!done.out.contains(snapshot::PLAIN_PREFIX), "{}", done.out);
        assert!(done.out.contains("value: <secret>"), "{}", done.out);
        let stored = target.objects();
        let hook = stored.iter().find(|o| o.value["name"] == "hook").unwrap();
        assert_eq!(hook.value["format"]["system"]["headers"][0]["value"], VALUE);
        assert!(diff_of(&kept, &target).contains("no differences"));
    }

    /// A value that changed in the tenant is a difference, and the diff
    /// shows neither value.
    #[test]
    fn a_changed_value_is_a_difference_that_shows_no_value() {
        let base = Scratch::new("listed59-changed");
        let sim = source(VALUE);
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        let other = source("Bearer another-invented-value");
        let text = diff_of(&kept, &other);
        assert!(text.contains("M Mid/http-server-profiles/hook"), "{text}");
        assert!(!text.contains("invented"), "{text}");
        assert!(!text.contains(snapshot::PLAIN_PREFIX), "{text}");
    }

    /// A snapshot from before such values were kept holds the placeholder
    /// in their place. It still matches its tenant, and an export without
    /// secrets still holds the placeholder.
    #[test]
    fn a_snapshot_with_the_placeholder_still_matches_its_tenant() {
        let base = Scratch::new("listed59-older");
        let sim = source(VALUE);
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        let path = kept.join("Mid").join(format!("{HTTP}.yaml"));
        let text = file(&kept);
        let form = snapshot::plain(VALUE);
        assert!(text.contains(&form), "{text}");
        std::fs::write(
            &path,
            text.replace(&form, &format!("\"{}\"", snapshot::SECRET_PLACEHOLDER)),
        )
        .unwrap();
        assert!(diff_of(&kept, &sim).contains("no differences"));
        let hidden = base.join("hidden");
        export_keeping(&sim, &hidden, false);
        let text = file(&hidden);
        assert!(text.contains(snapshot::SECRET_PLACEHOLDER), "{text}");
        assert!(!text.contains(snapshot::PLAIN_PREFIX), "{text}");
    }

    /// A mask of asterisks, which is how the API shows a secret it does
    /// not give out, is never taken for the secret.
    #[test]
    fn a_mask_is_never_kept_as_a_value() {
        let base = Scratch::new("listed59-mask");
        let sim = source("********");
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        let text = file(&kept);
        assert!(text.contains(snapshot::SECRET_PLACEHOLDER), "{text}");
        assert!(
            !text.contains(snapshot::PLAIN_PREFIX) && !text.contains("****"),
            "{text}"
        );
    }

    /// Security review of item 59: a header value the tenant lists as
    /// `scmx1-6869` is a text like any other. The export leaves it as it
    /// is, the snapshot then reads as the plain form of `hi`, and the
    /// import writes `hi` into the target while the plan shows `<secret>`.
    #[test]
    fn rev59_sec_a_listed_value_in_the_plain_form_reaches_the_target_unchanged() {
        let base = Scratch::new("rev59-sec-lookalike");
        let listed = "scmx1-6869";
        let sim = source(listed);
        let kept = base.join("kept");
        export_keeping(&sim, &kept, true);
        let target = sim.emptied();
        let done = import_into(&target, &kept, true);
        let stored = target.objects();
        let hook = stored.iter().find(|o| o.value["name"] == "hook");
        let value = hook.map(|h| h.value["format"]["system"]["headers"][0]["value"].clone());
        assert!(
            value.is_none() || value == Some(Value::from(listed)),
            "the target got {value:?} for the listed {listed:?}: {}",
            done.out
        );
    }
}

/// Bug review of item 59.
#[cfg(test)]
mod rev59_bugs {
    use super::*;

    const HTTP: &str = "http-server-profiles";
    const VALUE: &str = "Bearer invented-header-value";

    fn profile(value: &str) -> Value {
        json!({"name": "hook", "server": [{"name": "s1", "address": "192.0.2.5"}],
               "format": {"system": {"headers": [{"name": "Authorization", "value": value}]}}})
    }

    fn source(value: &str) -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(HTTP, Home::folder("Mid"), &profile(value));
        sim
    }

    fn export_keeping(sim: &Sim, out: &Path) {
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, out, &[], &[]).unwrap();
    }

    fn header_of(sim: &Sim) -> Value {
        let stored = sim.objects();
        let hook = stored.iter().find(|o| o.value["name"] == "hook").unwrap();
        hook.value["format"]["system"]["headers"][0]["value"].clone()
    }

    /// A header value that was cleared in the tenant is a difference: the
    /// snapshot holds a text and the tenant an empty one.
    #[test]
    fn rev59_bug_a_value_cleared_in_the_tenant_is_a_difference() {
        let base = Scratch::new("rev59-cleared");
        let sim = source(VALUE);
        let kept = base.join("kept");
        export_keeping(&sim, &kept);
        let cleared = source("");
        let text = diff_of(&kept, &cleared);
        assert!(text.contains("M Mid/http-server-profiles/hook"), "{text}");
        let plan = import_into(&cleared, &kept, false);
        assert!(!plan.out.contains("nothing to do"), "{}", plan.out);
    }

    /// An empty header value is no hidden secret, so a profile that has
    /// one is still created by an import.
    #[test]
    fn rev59_bug_a_profile_with_an_empty_value_is_still_imported() {
        let base = Scratch::new("rev59-empty");
        let sim = source("");
        let kept = base.join("kept");
        export_keeping(&sim, &kept);
        let target = sim.emptied();
        let done = import_into(&target, &kept, true);
        assert!(
            target.objects().iter().any(|o| o.value["name"] == "hook"),
            "{}",
            done.out
        );
        assert_eq!(header_of(&target), "");
    }

    /// A text the tenant lists that happens to look like the plain form
    /// comes back as the text it was.
    #[test]
    fn rev59_bug_a_listed_text_that_looks_like_the_plain_form_keeps_its_text() {
        let base = Scratch::new("rev59-lookalike");
        let sim = source("scmx1-41");
        let kept = base.join("kept");
        export_keeping(&sim, &kept);
        let target = sim.emptied();
        let done = import_into(&target, &kept, true);
        done.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}", done.out));
        assert_eq!(header_of(&target), "scmx1-41", "{}", done.out);
    }
}

/// Mutation review of item 59: the export of a snippet keeps a listed
/// text too.
#[cfg(test)]
mod rev59_mut {
    use super::*;

    const HTTP: &str = "http-server-profiles";

    fn profile(address: &str) -> Value {
        json!({"name": "hook", "server": [{"name": "s1", "address": address}],
               "format": {"system": {"headers": [
                   {"name": "Authorization", "value": "Bearer invented-header-value"}]}}})
    }

    #[test]
    fn rev59_mut_a_listed_value_of_a_snippet_object_is_kept() {
        let base = Scratch::new("rev59-mut-snippet");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet(SNIPPET);
        sim.seed(HTTP, Home::snippet(SNIPPET), &profile("192.0.2.5"));
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &kept, &[], &[]).unwrap();
        let path = kept
            .join(snapshot::snippet_dir(SNIPPET))
            .join(format!("{HTTP}.yaml"));
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.contains(snapshot::PLAIN_PREFIX), "{text}");
        assert!(!text.contains("invented-header-value"), "{text}");
        assert!(diff_of(&kept, &sim).contains("no differences"));
    }

    /// A change outside the secret field of an object with a kept text is
    /// reported, through an export and a diff against the tenant.
    #[test]
    fn rev59_mut_a_change_next_to_a_kept_value_is_reported() {
        let base = Scratch::new("rev59-mut-next");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(HTTP, Home::folder("Mid"), &profile("192.0.2.5"));
        let kept = base.join("kept");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &kept, &[], &[]).unwrap();
        let other = Sim::new(&[("All", ""), ("Mid", "All")]);
        other.seed(HTTP, Home::folder("Mid"), &profile("192.0.2.9"));
        let text = diff_of(&kept, &other);
        assert!(text.contains("M Mid/http-server-profiles/hook"), "{text}");
        assert!(!text.contains("invented"), "{text}");
    }
}

/// Bug review of item 60: the three infrastructure collections end to end
/// against the model tenant.
#[cfg(test)]
mod rev60_bugs {
    use super::*;

    const MU: &str = "Mobile Users";
    const RN: &str = "Remote Networks";

    fn tenant() -> Sim {
        Sim::new(&[("All", ""), (MU, "All"), (RN, "All")])
    }

    fn allocation(mbps: u32) -> Value {
        json!({"name": "region", "allocated_bandwidth": mbps, "spn_name_list": ["spn-1"]})
    }

    fn infra(dns: &str) -> Value {
        json!({"name": "portal.example", "dns_servers": [{"name": "d", "primary": dns}]})
    }

    fn sent(sim: &Sim) -> Vec<(Method, String)> {
        sim.written()
            .iter()
            .map(|w| (w.method, w.url.split("/v1/").nth(1).unwrap().to_string()))
            .collect()
    }

    #[test]
    fn rev60_bug_the_three_collections_are_updated_end_to_end() {
        let source = tenant();
        source.seed("bandwidth-allocations", Home::folder(RN), &allocation(100));
        source.seed(
            "mobile-agent-infrastructure-settings",
            Home::folder(MU),
            &infra("10.0.0.2"),
        );
        source.seed(
            "mobile-agent-locations",
            Home::folder(MU),
            &json!({"region": [{"name": "americas", "locations": ["us-east-1"]}]}),
        );
        let target = tenant();
        target.seed("bandwidth-allocations", Home::folder(RN), &allocation(50));
        target.seed(
            "mobile-agent-infrastructure-settings",
            Home::folder(MU),
            &infra("10.0.0.1"),
        );
        target.seed(
            "mobile-agent-locations",
            Home::folder(MU),
            &json!({"region": [{"name": "americas", "locations": ["us-west-2"]}]}),
        );
        let dir = Scratch::new("permute-rev60-update");
        export_to(&source, &dir);

        let run = import_into(&target, &dir, true);

        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}\n{}", run.out, run.notices));
        assert!(
            run.out.contains("applied all 3 operation(s)"),
            "{}",
            run.out
        );
        assert!(run.notes().is_empty(), "{:?}", run.notes());
        check_writes(&target);
        let mut requests = sent(&target);
        requests.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(
            requests,
            [
                (Method::Put, "bandwidth-allocations".to_string()),
                (
                    Method::Put,
                    "infrastructure-settings?folder=Mobile%20Users".to_string()
                ),
                (Method::Put, "locations?folder=Mobile%20Users".to_string()),
            ]
        );
        let text = diff_of(&dir, &target);
        assert!(text.ends_with("\nno differences\n"), "{text}");
    }

    #[test]
    fn rev60_bug_a_bandwidth_allocation_is_created_end_to_end() {
        let source = tenant();
        source.seed("bandwidth-allocations", Home::folder(RN), &allocation(100));
        let target = tenant();
        let dir = Scratch::new("permute-rev60-create");
        export_to(&source, &dir);

        let run = import_into(&target, &dir, true);

        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}\n{}", run.out, run.notices));
        assert_eq!(
            sent(&target),
            [(Method::Post, "bandwidth-allocations".to_string())]
        );
        check_writes(&target);
        // The SPN names are the server's: a create leaves them out, so the
        // new allocation differs from the snapshot in that list alone.
        let body = target.written()[0].body.clone().unwrap();
        assert!(body.get("spn_name_list").is_none(), "{body:?}");
        let again = import_into(&target, &dir, false);
        assert!(again.out.contains("nothing to do"), "{}", again.out);
    }

    /// What is never created or deleted gets its note and nothing is sent.
    #[test]
    fn rev60_bug_what_is_not_created_or_deleted_is_noted_and_not_sent() {
        let source = tenant();
        let target = tenant();
        target.seed("bandwidth-allocations", Home::folder(RN), &allocation(50));
        target.seed(
            "mobile-agent-infrastructure-settings",
            Home::folder(MU),
            &infra("10.0.0.1"),
        );
        let dir = Scratch::new("permute-rev60-none");
        export_to(&source, &dir);
        let run = import_into(&target, &dir, true);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}\n{}", run.out, run.notices));
        // The allocation goes, with the names the server keeps with it.
        let sent = target.written();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert!(
            sent[0]
                .url
                .ends_with("bandwidth-allocations?name=region&spn_name_list=spn-1"),
            "{}",
            sent[0].url
        );
        assert_eq!(run.notes().len(), 1, "{:?}", run.notes());
    }
}

/// The write shapes of roadmap item 60 against the model: a bandwidth
/// allocation by name without a folder, the mobile user infrastructure
/// settings by name with the folder in the query, and the locations
/// replaced whole with the folder in the query.
mod rev60_mut {
    use super::*;

    const MU: &str = "Mobile Users";
    const RN: &str = "Remote Networks";
    const BANDWIDTH: &str = "bandwidth-allocations";
    const INFRA: &str = "mobile-agent-infrastructure-settings";
    const LOCATIONS: &str = "mobile-agent-locations";

    fn tenant() -> Sim {
        Sim::new(&[("All", ""), (MU, "All"), (RN, "All")])
    }

    fn allocation(name: &str, mbps: u32) -> Value {
        json!({"name": name, "allocated_bandwidth": mbps, "spn_name_list": ["spn"]})
    }

    fn infra(suffix: &str) -> Value {
        json!({"name": "portal", "dns_servers": [{"name": "d", "dns_suffix": [suffix]}]})
    }

    fn locations(place: &str) -> Value {
        json!({"region": [{"name": "americas", "locations": [place]}]})
    }

    fn seeded(mbps: u32, suffix: &str, place: &str) -> Sim {
        let sim = tenant();
        sim.seed(BANDWIDTH, Home::folder(RN), &allocation("region", mbps));
        sim.seed(INFRA, Home::folder(MU), &infra(suffix));
        sim.seed(LOCATIONS, Home::folder(MU), &locations(place));
        sim
    }

    #[test]
    fn rev60_mut_an_import_updates_the_three_infrastructure_collections_with_their_own_requests() {
        let source = seeded(100, "b.example", "b");
        let target = seeded(50, "a.example", "a");
        target.seed(BANDWIDTH, Home::folder(RN), &allocation("extra", 10));
        let dir = Scratch::new("permute-rev60-mut");
        export_to(&source, &dir);

        let run = import_into(&target, &dir, true);

        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}\n{}", run.out, run.notices));
        assert!(
            run.out.contains("applied all 4 operation(s)"),
            "{}",
            run.out
        );
        assert!(run.notes().is_empty(), "{:?}", run.notes());
        check_writes(&target);
        let sent: Vec<(Method, String, Value)> = target
            .written()
            .into_iter()
            .filter(|w| w.method != Method::Delete)
            .map(|w| {
                (
                    w.method,
                    w.url.split("/config/").nth(1).unwrap().to_string(),
                    w.body.expect("a body"),
                )
            })
            .collect();
        assert_eq!(
            sent,
            [
                (
                    Method::Put,
                    "deployment/v1/bandwidth-allocations".to_string(),
                    allocation("region", 100)
                ),
                (
                    Method::Put,
                    "mobile-agent/v1/infrastructure-settings?folder=Mobile%20Users".to_string(),
                    infra("b.example")
                ),
                (
                    Method::Put,
                    "mobile-agent/v1/locations?folder=Mobile%20Users".to_string(),
                    locations("b")
                ),
            ]
        );
        let diff = diff_of(&dir, &target);
        let lines: Vec<&str> = diff
            .lines()
            .filter(|l| {
                ["A ", "M ", "D ", "O ", "? "]
                    .iter()
                    .any(|p| l.starts_with(p))
            })
            .collect();
        assert!(lines.is_empty(), "{lines:?}");
        let again = import_into(&target, &dir, false);
        again.result.as_ref().unwrap();
        assert_eq!(again.notes().len(), 0, "{}", again.out);
        assert!(
            !again.out.lines().any(|l| {
                ["create ", "update ", "delete "]
                    .iter()
                    .any(|p| l.starts_with(p))
            }),
            "{}",
            again.out
        );
    }

    /// The one entry of the infrastructure settings is the same entry under
    /// another name, so equal content is no difference.
    #[test]
    fn rev60_mut_an_infrastructure_entry_of_another_name_is_the_same_entry() {
        let source = tenant();
        source.seed(
            INFRA,
            Home::folder(MU),
            &json!({"name": "ours", "dns_servers": []}),
        );
        let target = tenant();
        target.seed(
            INFRA,
            Home::folder(MU),
            &json!({"name": "theirs", "dns_servers": []}),
        );
        let dir = Scratch::new("permute-rev60-mut-names");
        export_to(&source, &dir);

        let run = import_into(&target, &dir, true);

        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}\n{}", run.out, run.notices));
        assert!(run.notes().is_empty(), "{:?}", run.notes());
        assert!(target.written().is_empty(), "{:?}", target.written());
    }

    /// The model keeps an object that is written by name without a folder
    /// in the folder its collection is bound to, and still asks for the
    /// folder of every other object that is written by name.
    #[test]
    fn rev60_mut_the_model_takes_the_bound_folder_only_where_a_write_names_none() {
        use crate::http::{Request, Transport};
        let sim = seeded(50, "a.example", "a");
        sim.seed(
            "tunnel-profiles",
            Home::folder(MU),
            &json!({"name": "tp", "os": ["any"]}),
        );
        let mut client = sim.client();
        let of = |name: &str| client::collection_named(name).unwrap().1;
        client
            .update_named(of(BANDWIDTH), RN, &allocation("region", 75))
            .unwrap();
        let listed = client.list_collection(of(BANDWIDTH), RN).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["allocated_bandwidth"], json!(75));
        let api = "https://api.strata.paloaltonetworks.com/config/mobile-agent/v1";
        for (path, name) in [
            ("tunnel-profiles", "tp"),
            ("infrastructure-settings", "portal"),
        ] {
            let bare = format!("{api}/{path}");
            let answer = sim
                .send(&Request::put(&bare).json(&json!({"name": name})))
                .unwrap();
            assert_eq!(answer.status, 400, "{path} without a folder");
            let with_folder = format!("{bare}?folder=Mobile%20Users");
            let answer = sim
                .send(&Request::put(&with_folder).json(&json!({"name": name})))
                .unwrap();
            assert_eq!(answer.status, 200, "{path} with its folder");
        }
    }
}

/// Item 61: the settings a folder names (the decryption settings, the
/// autoscale settings) are created, replaced, and deleted by their folder.
#[cfg(test)]
mod settings61 {
    use super::*;

    const SSL: &str = "ssl-decryption-settings";
    const AUTOSCALE: &str = "autoscale";

    fn tenant() -> Sim {
        Sim::new(&[("All", ""), ("Mid", "All")])
    }

    fn ssl(flag: bool) -> Value {
        json!({"ssl_decrypt": {"tcp_use_ts": flag}})
    }

    fn sent(sim: &Sim) -> Vec<(Method, String)> {
        sim.written()
            .iter()
            .map(|w| (w.method, w.url.split("/v1/").nth(1).unwrap().to_string()))
            .collect()
    }

    /// A folder's own settings are created with a `POST`, replaced with a
    /// `PUT` on the collection path, and deleted with the folder in the
    /// query, and the tenant matches the snapshot after each step.
    #[test]
    fn the_settings_of_a_folder_are_created_replaced_and_deleted() {
        let base = Scratch::new("settings61");
        let source = tenant();
        source.seed(SSL, Home::folder("Mid"), &ssl(true));
        source.seed(
            AUTOSCALE,
            Home::folder("Mid"),
            &json!({"virtualization": {}}),
        );
        let dir = base.join("snap");
        export_to(&source, &dir);

        let target = tenant();
        let run = import_into(&target, &dir, true);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}", run.out));
        let mut created = sent(&target);
        created.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(
            created,
            [
                (Method::Post, AUTOSCALE.to_string()),
                (Method::Post, SSL.to_string()),
            ]
        );
        check_writes(&target);
        assert!(diff_of(&dir, &target).ends_with("\nno differences\n"));

        let changed = tenant();
        changed.seed(SSL, Home::folder("Mid"), &ssl(false));
        changed.seed(
            AUTOSCALE,
            Home::folder("Mid"),
            &json!({"virtualization": {}}),
        );
        let run = import_into(&changed, &dir, true);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}", run.out));
        assert_eq!(sent(&changed), [(Method::Put, SSL.to_string())]);
        let body = changed.written()[0].body.clone().unwrap();
        assert_eq!(body["folder"], "Mid");
        assert!(diff_of(&dir, &changed).ends_with("\nno differences\n"));

        let empty = base.join("empty");
        export_to(&tenant(), &empty);
        let run = import_into(&changed, &empty, true);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}", run.out));
        let mut deleted = sent(&changed)[1..].to_vec();
        deleted.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(
            deleted,
            [
                (Method::Delete, format!("{AUTOSCALE}?folder=Mid")),
                (Method::Delete, format!("{SSL}?folder=Mid")),
            ]
        );
        assert!(diff_of(&empty, &changed).ends_with("\nno differences\n"));
    }

    /// A snapshot of a version from before such settings were stored as a
    /// folder's own object may lack settings the tenant had, so their
    /// delete is not planned from it.
    #[test]
    fn an_older_snapshot_never_deletes_the_settings_of_a_folder() {
        let base = Scratch::new("settings61-older");
        let older = base.join("older");
        export_to(&tenant(), &older);
        let manifest = older.join("manifest.yaml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        let now = format!("{}\n", crate::scratch::version_line());
        assert!(text.contains(&now), "{text}");
        std::fs::write(&manifest, text.replace(&now, "tool_version: \"0.1.0\"\n")).unwrap();
        let target = tenant();
        target.seed(SSL, Home::folder("Mid"), &ssl(true));
        let run = import_into(&target, &older, true);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}", run.out));
        assert!(target.written().is_empty(), "{:?}", sent(&target));
        assert!(
            run.out.contains("did not store a folder's own settings"),
            "{}",
            run.out
        );
        assert!(snapshot::stores_own_settings("0.2.0") && snapshot::stores_own_settings("1.0.3"));
        assert!(!snapshot::stores_own_settings("0.1.9") && !snapshot::stores_own_settings("x"));
    }
}

/// Bug review of item 61.
#[cfg(test)]
mod rev61_bugs {
    use super::*;

    const SSL: &str = "ssl-decryption-settings";

    /// Until item 61 an export stored the own decryption settings of a
    /// folder as the API lists them, with `snippet: default` (a snapshot
    /// that holds predefined content). Such a snapshot, compared with or
    /// imported into the tenant it was taken from, must not report or
    /// plan the delete of those very settings.
    #[test]
    fn rev61_bug_a_snapshot_from_before_item_61_does_not_delete_the_settings_it_holds() {
        let base = Scratch::new("rev61-old-snapshot");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_predefined_snippet("default");
        sim.attach("All", "default");
        sim.seed(
            SSL,
            Home::folder("Mid"),
            &json!({"ssl_decrypt": {"tcp_use_ts": true}}),
        );
        let dir = base.join("snap");
        export_to(&sim, &dir);
        let file = dir.join("Mid").join(format!("{SSL}.yaml"));
        let now = std::fs::read_to_string(&file).unwrap();
        assert_eq!(now, "- folder: Mid\n  ssl_decrypt:\n    tcp_use_ts: true\n");
        // The form the export of before item 61 wrote for this object.
        std::fs::write(
            &file,
            "- folder: Mid\n  snippet: default\n  ssl_decrypt:\n    tcp_use_ts: true\n",
        )
        .unwrap();
        let run = import_into(&sim, &dir, false);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}", run.out));
        assert!(
            !run.out.contains(&format!("delete Mid/{SSL}")),
            "the plan deletes the settings the snapshot holds:\n{}",
            run.out
        );
        let diff = diff_of(&dir, &sim);
        assert!(!diff.contains(&format!("D Mid/{SSL}")), "{diff}");
    }
}

#[cfg(test)]
mod rev61_sec {
    use super::*;

    const SSL: &str = "ssl-decryption-settings";

    fn tenant() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_predefined_snippet("default");
        sim.attach("All", "default");
        sim
    }

    /// A snapshot that an export before item 61 made with predefined
    /// content holds a folder's own decryption settings as the API lists
    /// them, with `snippet: default`. The tenant still holds the same
    /// settings. The import must not plan their delete.
    #[test]
    fn rev61_sec_a_snapshot_from_before_item_61_does_not_delete_own_settings() {
        let base = Scratch::new("rev61-sec-old-snapshot");
        let sim = tenant();
        sim.seed(
            SSL,
            Home::folder("Mid"),
            &json!({"ssl_decrypt": {"tcp_use_ts": true}}),
        );
        let dir = base.join("snap");
        export_to(&sim, &dir);
        let file = dir.join("Mid").join(format!("{SSL}.yaml"));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("folder: Mid\n"), "{text}");
        let old = text.replace("folder: Mid\n", "folder: Mid\n  snippet: default\n");
        std::fs::write(&file, old).unwrap();

        let run = import_into(&sim, &dir, false);
        assert!(
            !run.out.contains(&format!("delete Mid/{SSL}")),
            "the plan deletes decryption settings that did not change:\n{}",
            run.out
        );
    }

    /// The instrumentation key of the autoscale settings is never printed
    /// by a plan that creates them.
    #[test]
    fn rev61_sec_ok_the_plan_masks_the_instrumentation_key() {
        let base = Scratch::new("rev61-sec-key");
        let source = tenant();
        source.seed(
            "autoscale",
            Home::folder("Mid"),
            &json!({"azure_advanced_metrics": {"instrumentation_key": "0123-instr-key-value-4567"}}),
        );
        let dir = base.join("snap");
        let mut client = source.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &dir, &[], &[]).expect("the export works");
        let run = import_into(&tenant(), &dir, false);
        assert!(run.out.contains("autoscale"), "{}", run.out);
        assert!(
            !run.out.contains("0123-instr-key-value-4567")
                && !run.notices.contains("0123-instr-key-value-4567"),
            "{}",
            run.out
        );
    }
}

/// Mutation review of item 61.
#[cfg(test)]
mod rev61_mut {
    use super::*;

    const SSL: &str = "ssl-decryption-settings";
    const AUTOSCALE: &str = "autoscale";

    fn tenant() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet("mine");
        sim
    }

    fn filled() -> Sim {
        let sim = tenant();
        let home = Home::snippet("mine");
        sim.seed(
            SSL,
            home.clone(),
            &json!({"ssl_decrypt": {"tcp_use_ts": true}}),
        );
        sim.seed(AUTOSCALE, home, &json!({"virtualization": {}}));
        sim
    }

    /// The settings a folder names have no request for a snippet: a plan
    /// that would create, change, or delete those of a snippet says so
    /// for each and sends nothing.
    #[test]
    fn rev61_mut_the_settings_of_a_snippet_are_noted_and_never_written() {
        let base = Scratch::new("rev61-mut-snippet");
        let with = base.join("with");
        export_to(&filled(), &with);
        let without = base.join("without");
        export_to(&tenant(), &without);
        let changed = filled();
        changed.edit(|objects| {
            for o in objects.iter_mut().filter(|o| o.path.ends_with(SSL)) {
                o.value = json!({"ssl_decrypt": {"tcp_use_ts": false}})
                    .as_object()
                    .unwrap()
                    .clone();
            }
        });
        for (what, target, dir, noted) in [
            ("create", tenant(), &with, vec![AUTOSCALE, SSL]),
            ("update", changed, &with, vec![SSL]),
            ("delete", filled(), &without, vec![AUTOSCALE, SSL]),
        ] {
            let run = import_into(&target, dir, true);
            run.result
                .as_ref()
                .unwrap_or_else(|e| panic!("{what}: {e:?}\n{}", run.out));
            assert!(
                target.written().is_empty(),
                "{what}: {:?}",
                target.written()
            );
            let mut notes: Vec<&str> = run
                .notes()
                .into_iter()
                .filter(|n| n.contains("by the folder that holds them"))
                .collect();
            notes.sort();
            let wanted: Vec<String> = noted
                .iter()
                .map(|c| {
                    format!(
                        "? snippet mine/{c}/settings: the API changes {c} by the folder that \
                         holds them, and scmuggler has no request for those of a snippet; not \
                         planned"
                    )
                })
                .collect();
            assert_eq!(notes, wanted, "{what}:\n{}", run.out);
        }
    }
}

/// End-of-round bug review, part B (items 52 to 61).
#[cfg(test)]
mod final_bugs {
    use super::*;

    /// The passwords file says where each new user is: `folder <name>` or
    /// `snippet <name>`. `import::target_place` tells the two apart by the
    /// text of the label, so a user of a folder whose name begins with
    /// `snippet ` (a valid folder name) is listed as a user of a snippet.
    #[test]
    fn final_bug_a_folder_named_like_a_snippet_is_a_folder_in_the_passwords_file() {
        let base = Scratch::new("final-bug-place");
        let sim = Sim::new(&[("All", ""), ("snippet x", "All")]);
        sim.seed(
            "local-users",
            Home::folder("snippet x"),
            &json!({"name": "u", "password": "********"}),
        );
        let dir = base.join("snap");
        export_to(&sim, &dir);
        let target = sim.emptied();
        import::passwords_into(Some(&base));
        let done = import_into(&target, &dir, true);
        import::passwords_into(None);
        done.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}", done.out));
        let file = std::fs::read_dir(&*base)
            .unwrap()
            .filter_map(|e| e.ok())
            .find(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("scmuggler-passwords-")
            })
            .unwrap_or_else(|| panic!("{}", done.notices));
        let text = std::fs::read_to_string(file.path()).unwrap();
        assert!(text.contains("place: folder snippet x\n"), "{text}");
    }
}

/// End-of-round bug review, part A.
#[cfg(test)]
mod final_bugs_a {
    use super::*;

    /// Items 52 and 58 together: a side that keeps no secrets hands out
    /// the placeholder in place of every guarded text wherever it sits
    /// (`snapshot::without_stored`), and nothing stops a write whose body
    /// holds the placeholder outside a secret path. An import from a
    /// snapshot without secrets therefore writes the literal text
    /// `<secret not exported>` over a field of the tenant that holds a
    /// text in the stored form at a path the registry does not list.
    #[test]
    fn final_bug_a_stored_form_text_outside_a_secret_field_is_not_overwritten_with_the_placeholder()
    {
        let base = Scratch::new("final-bug-placeholder-sent");
        let stored = format!("{}{}", snapshot::STORED_SECRET_PREFIX, "A".repeat(40));
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "addresses",
            Home::folder("Mid"),
            &json!({"name": "a1", "fqdn": "a.example", "description": (stored.clone())}),
        );
        let snap = base.join("snap");
        export_to(&sim, &snap);

        let target = sim.fork();
        target.edit(|objects| {
            for o in objects.iter_mut().filter(|o| o.value["name"] == "a1") {
                o.value.insert("fqdn".to_string(), Value::from("b.example"));
            }
        });
        let done = import_into(&target, &snap, true);
        for o in target.objects().iter().filter(|o| o.value["name"] == "a1") {
            assert_ne!(
                o.value["description"],
                Value::from(snapshot::SECRET_PLACEHOLDER),
                "the update wrote the placeholder over the tenant's text: {}",
                done.out
            );
        }

        let empty = sim.emptied();
        let done = import_into(&empty, &snap, true);
        for o in empty.objects().iter().filter(|o| o.value["name"] == "a1") {
            assert_ne!(
                o.value["description"],
                Value::from(snapshot::SECRET_PLACEHOLDER),
                "the create wrote the placeholder as the description: {}",
                done.out
            );
        }
    }

    /// Item 59: a mask is a run of one character that is no letter or
    /// digit, and a run of length one counts. A header value `*` is then
    /// the placeholder in the snapshot, so the profile is never imported
    /// and a change of the value to or from `*` is no difference.
    #[test]
    fn final_bug_a_value_of_one_character_is_no_mask() {
        let base = Scratch::new("final-bug-one-character");
        let profile = |value: &str| {
            json!({"name": "hook", "server": [{"name": "s1", "address": "192.0.2.5"}],
                "format": {"system": {"headers":
                    [{"name": "Access-Control-Allow-Origin", "value": value}]}}})
        };
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed("http-server-profiles", Home::folder("Mid"), &profile("*"));
        let snap = base.join("snap");
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, &snap, &[], &[]).unwrap();

        let other = Sim::new(&[("All", ""), ("Mid", "All")]);
        other.seed(
            "http-server-profiles",
            Home::folder("Mid"),
            &profile("https://portal.example"),
        );
        let text = diff_of(&snap, &other);
        assert!(
            text.contains("M Mid/http-server-profiles/hook"),
            "a changed header value is no difference: {text}"
        );

        let empty = sim.emptied();
        let done = import_into(&empty, &snap, true);
        assert!(
            empty.objects().iter().any(|o| o.value["name"] == "hook"),
            "the profile was not imported: {}",
            done.out
        );
    }
}

/// Bug review of item 63: the model tenant against the live facts of the
/// three collections that item made writable.
mod rev63_bugs {
    use super::*;

    const SAAS: &str = "saas-tenant-restrictions";
    const INFRA: &str = "shared-infrastructure-settings";

    fn restriction(domain: &str) -> Value {
        json!({"name": "r", "domains": [domain]})
    }

    /// Seen live: a restriction is listed with its id, updated by name
    /// with the folder in the body, and deleted by its id. The model must
    /// take the three writes of an import, or no permutation test can
    /// cover the collection.
    #[test]
    fn rev63_bug_the_model_takes_the_writes_of_a_saas_tenant_restriction() {
        let folders = [("All", ""), ("Mid", "All")];
        let source = Sim::new(&folders);
        source.seed(SAAS, Home::folder("Mid"), &restriction("a.example"));
        let created = Scratch::new("rev63-saas-created");
        export_to(&source, &created);
        let target = Sim::new(&folders);
        let empty = Scratch::new("rev63-saas-empty");
        export_to(&target, &empty);

        let run = import_into(&target, &created, true);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("create: {e:?}\n{}\n{}", run.out, run.notices));
        assert!(diff_of(&created, &target).ends_with("\nno differences\n"));

        source.edit(|objects| {
            for o in objects.iter_mut().filter(|o| o.name() == "r") {
                o.value.insert("domains".to_string(), json!(["b.example"]));
            }
        });
        let changed = Scratch::new("rev63-saas-changed");
        export_to(&source, &changed);
        let run = import_into(&target, &changed, true);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("update: {e:?}\n{}\n{}", run.out, run.notices));
        assert!(diff_of(&changed, &target).ends_with("\nno differences\n"));

        let run = import_into(&target, &empty, true);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("delete: {e:?}\n{}\n{}", run.out, run.notices));
        assert!(diff_of(&empty, &target).ends_with("\nno differences\n"));
        check_writes(&target);
    }

    /// Seen live: the `PUT` of the shared infrastructure settings takes
    /// four keys, two under hyphenated names, and answers the whole
    /// object, so the server's own keys stay and a listing afterwards has
    /// the listed names. An import of a changed AS number must therefore
    /// end in a clean diff against the model too.
    #[test]
    fn rev63_bug_the_model_keeps_the_servers_keys_of_the_infrastructure_settings() {
        let settings = |asn: &str| {
            json!({"infrastructure_subnet": "192.0.2.0/24", "infra_bgp_as": asn,
                   "connector_connector_blocks": ["198.51.100.0/24"],
                   "loopback_ips": ["192.0.2.1"],
                   "tunnel_monitor_ip_address": "192.0.2.2"})
        };
        let folders = [("All", ""), ("Shared", "All")];
        let source = Sim::new(&folders);
        source.seed(INFRA, Home::folder("Shared"), &settings("65001"));
        let target = Sim::new(&folders);
        target.seed(INFRA, Home::folder("Shared"), &settings("65000"));
        let dir = Scratch::new("rev63-infra");
        export_to(&source, &dir);

        let run = import_into(&target, &dir, true);
        run.result
            .as_ref()
            .unwrap_or_else(|e| panic!("{e:?}\n{}\n{}", run.out, run.notices));
        assert!(
            run.out.contains("applied all 1 operation(s)"),
            "{}",
            run.out
        );
        let after = diff_of(&dir, &target);
        assert!(after.ends_with("\nno differences\n"), "{after}");
    }
}

/// Security review of item 64, end to end against the model tenant.
mod rev64_sec {
    use super::*;

    /// A snapshot that holds a rule in both rulebase files (an export from
    /// before the review fixes of item 9 wrote one) never creates that
    /// rule. When the order of the rulebase differs too, the import
    /// deletes the tenant's rule for its place and never creates it again:
    /// after the apply the tenant is without a rule both sides hold.
    #[test]
    fn rev64_sec_an_apply_never_removes_a_rule_that_both_sides_hold() {
        let collection = "nat-rules";
        let base = nat_rules("r", &["inh"], 0).remove(0);
        let (_, c) = client::collection_named(collection).unwrap();
        let post = c.other_rulebase().unwrap().name;
        let names = [collection.to_string(), post.to_string()];
        let reading = Wanted {
            collections: client::select_collections(&names).unwrap(),
            tenant_level: false,
            snippets: None,
            tenant_with_folders: false,
            only_snippets: Vec::new(),
            parents: std::collections::BTreeMap::new(),
            exact_folders: false,
            predefined: true,
        };
        let source = ordered_world(collection, &base, &["b", "a"]);
        let target = ordered_world(collection, &base, &["a", "b"]);
        let read = |sim: &Sim, purpose: Purpose| {
            export::pull(&mut sim.client(), TSG, &[], &reading, purpose).unwrap()
        };
        let mut held = read(&source, Purpose::Export { previous: None });
        // The older export: the rule `a` of `Mid` is in the post file too.
        let rule = held
            .files
            .iter()
            .find(|(dir, name, _)| dir == "Mid" && *name == collection)
            .and_then(|(_, _, items)| {
                items
                    .iter()
                    .find(|v| v.get("name").and_then(Value::as_str) == Some("a"))
                    .cloned()
            })
            .expect("the rule a of Mid");
        let file = held
            .files
            .iter_mut()
            .find(|(dir, name, _)| dir == "Mid" && *name == post)
            .expect("the post file of Mid");
        file.2.push(rule);
        let snap = Snapshot::pulled("snap", copy_of(&held.manifest, &held.files));
        let mut live = read(&target, Purpose::Import);
        let ids = std::mem::take(&mut live.ids);
        let tree = std::mem::take(&mut live.tree);
        let live = Snapshot::pulled("tenant:x", live);
        let home = Home::folder("Mid");
        let before = target.order(collection, &home);
        let plan = import::plan_in(&live, &snap, &ids, &tree, Some(&reading.collections)).unwrap();
        import::execute(&plan, &mut target.client(), &mut Vec::new());
        let after = target.order(collection, &home);
        let mut sorted = (before.clone(), after.clone());
        sorted.0.sort();
        sorted.1.sort();
        assert_eq!(
            sorted.0,
            sorted.1,
            "the tenant held {before:?} and holds {after:?} after the apply\n{}",
            import::render(&plan)
        );
    }
}

/// Security review of item 66: no stored secret of another tenant may
/// reach a request body.
mod rev66_sec {
    use super::*;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const FOLDERS: &[(&str, &str)] = &[
        ("All", ""),
        ("Mid", "All"),
        ("Shared", "All"),
        ("Remote Networks", "Shared"),
        ("Service Connections", "Shared"),
        ("Mobile Users", "Shared"),
    ];

    fn with_stored(v: &mut Value) {
        match v {
            Value::String(s) if s == "example-secret-value" => *v = Value::from(STORED),
            Value::Array(members) => members.iter_mut().for_each(with_stored),
            Value::Object(map) => map.values_mut().for_each(with_stored),
            _ => {}
        }
    }

    fn sent(sim: &Sim) -> Vec<String> {
        sim.written()
            .iter()
            .filter_map(|w| w.body.as_ref().map(crate::json::to_string))
            .collect()
    }

    fn export_from(sim: &Sim, tsg: &str, out: &Path) {
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, tsg, out, &[], &[]).unwrap();
    }

    /// Every secret-bearing collection of the registry, with its fixture
    /// and a stored secret at each secret place, exported from one tenant
    /// and applied to another.
    #[test]
    fn rev66_sec_no_stored_secret_of_another_tenant_is_in_any_write_body() {
        let base = Scratch::new("rev66-sec-all");
        let sim = Sim::new(FOLDERS);
        let mut seeded = Vec::new();
        for c in client::default_collections().filter(|c| !c.secret.paths.is_empty()) {
            for mut item in client::fixture_items(c).into_iter().take(1) {
                with_stored(&mut item);
                let Some(map) = item.as_object_mut() else {
                    continue;
                };
                for key in ["id", "folder", "snippet"] {
                    map.remove(key);
                }
                if !crate::json::to_string(&item).contains(STORED) {
                    continue;
                }
                let home = c.list.bound_to.first().copied().unwrap_or("Mid");
                sim.seed(c.name, Home::folder(home), &item);
                seeded.push(c.name);
            }
        }
        assert!(seeded.len() > 20, "{seeded:?}");
        let kept = base.join("kept");
        export_from(&sim, "999", &kept);
        let target = sim.emptied();
        let run = import_into(&target, &kept, true);
        let leaked: Vec<String> = target
            .written()
            .iter()
            .filter(|w| {
                w.body
                    .as_ref()
                    .is_some_and(|b| crate::json::to_string(b).contains("-AQ=="))
            })
            .map(|w| format!("{:?} {}", w.method, w.url))
            .collect();
        assert!(
            leaked.is_empty(),
            "stored secrets of tenant 999 were sent: {leaked:#?}\nresult: {:?}",
            run.result
        );
    }

    /// The same for objects the target already has (updates).
    #[test]
    fn rev66_sec_no_stored_secret_of_another_tenant_is_in_any_update_body() {
        let base = Scratch::new("rev66-sec-upd");
        let sim = Sim::new(FOLDERS);
        for c in client::default_collections().filter(|c| !c.secret.paths.is_empty()) {
            for mut item in client::fixture_items(c).into_iter().take(1) {
                with_stored(&mut item);
                let Some(map) = item.as_object_mut() else {
                    continue;
                };
                for key in ["id", "folder", "snippet"] {
                    map.remove(key);
                }
                if !crate::json::to_string(&item).contains(STORED) {
                    continue;
                }
                let home = c.list.bound_to.first().copied().unwrap_or("Mid");
                sim.seed(c.name, Home::folder(home), &item);
            }
        }
        let kept = base.join("kept");
        export_from(&sim, "999", &kept);
        // The target holds every object with another description or
        // comment, so each differs outside its secret.
        let target = sim.fork();
        target.edit(|objects| {
            for o in objects.iter_mut().filter(|o| !o.marker) {
                for key in ["description", "comment"] {
                    o.value
                        .insert(key.to_string(), Value::from("changed in the target"));
                }
            }
        });
        let run = import_into(&target, &kept, true);
        let leaked: Vec<String> = target
            .written()
            .iter()
            .filter(|w| {
                w.body
                    .as_ref()
                    .is_some_and(|b| crate::json::to_string(b).contains("-AQ=="))
            })
            .map(|w| format!("{:?} {}", w.method, w.url))
            .collect();
        assert!(
            leaked.is_empty(),
            "stored secrets of tenant 999 were sent: {leaked:#?}\nresult: {:?}",
            run.result
        );
    }

    /// A stored-form text outside the secret paths of the registry (a
    /// secret field the registry does not know, or a description).
    #[test]
    fn rev66_sec_a_stored_text_outside_the_secret_paths_is_not_sent_to_another_tenant() {
        let base = Scratch::new("rev66-sec-outside");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "addresses",
            Home::folder("Mid"),
            &json!({"name": "a", "fqdn": "a.example", "description": STORED}),
        );
        let kept = base.join("kept");
        export_from(&sim, "999", &kept);
        let target = sim.emptied();
        let run = import_into(&target, &kept, true);
        let bodies = sent(&target).join("\n");
        assert!(!bodies.contains("-AQ=="), "{bodies}\n{}", run.out);
    }

    /// An object the snapshot holds without a `folder` key counts as
    /// defined in the listed folder and is planned there.
    #[test]
    fn rev66_sec_an_object_without_a_folder_key_keeps_no_foreign_stored_secret() {
        let base = Scratch::new("rev66-sec-nofolder");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "radius-server-profiles",
            Home::folder("Mid"),
            &json!({"name": "r", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": STORED}]}),
        );
        let kept = base.join("kept");
        export_from(&sim, "999", &kept);
        let file = kept.join("Mid").join("radius-server-profiles.yaml");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("- folder: Mid\n  name: r\n"), "{text}");
        std::fs::write(
            &file,
            text.replace("- folder: Mid\n  name: r\n", "- name: r\n"),
        )
        .unwrap();
        private(&file);
        let target = sim.emptied();
        let run = import_into(&target, &kept, true);
        let bodies = sent(&target).join("\n");
        assert!(!bodies.contains("-AQ=="), "{bodies}\n{}", run.out);
    }

    /// A stored-form text at the key a create fills anew (the password of
    /// a local user) is skipped by the file of missing secrets.
    #[test]
    fn rev66_sec_a_stored_text_at_a_skipped_key_is_not_sent_to_another_tenant() {
        let base = Scratch::new("rev66-sec-skipped");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "local-users",
            Home::folder("Mid"),
            &json!({"name": "u", "password": "********"}),
        );
        let kept = base.join("kept");
        export_from(&sim, "999", &kept);
        let file = kept.join("Mid").join("local-users.yaml");
        let text = std::fs::read_to_string(&file).unwrap();
        let line = text
            .lines()
            .find(|l| l.trim_start().starts_with("password:"))
            .unwrap()
            .to_string();
        let text = text.replace(
            &line,
            &format!("  password: \"{STORED}\"\n  disabled: true"),
        );
        std::fs::write(&file, text).unwrap();
        private(&file);
        // The target has the user, so the import updates it.
        let target = sim.fork();
        let run = import_into(&target, &kept, true);
        let bodies = sent(&target).join("\n");
        assert!(!bodies.contains("-AQ=="), "{bodies}\n{}", run.out);
    }

    fn radius() -> Value {
        json!({"name": "r", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": STORED}]})
    }

    fn run(sim: &Sim, from: &Path, apply: bool, brief: bool) -> Imported {
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief,
            folders: &[],
            exact_folders: false,
        };
        let mode = match apply {
            true => Mode::Apply(Consent::Yes),
            false => Mode::DryRun,
        };
        let result = import::run_for(
            "x",
            from.to_str().unwrap(),
            &limits,
            mode,
            &mut connect_to(sim),
            &mut out,
            &mut notices,
        );
        Imported {
            result,
            out: String::from_utf8(out).unwrap(),
            notices: String::from_utf8(notices).unwrap(),
        }
    }

    /// A plan file that holds a stored secret of another tenant (one the
    /// version before item 66 saved; the tool version is the same) is
    /// sent by `--apply-plan` without a look at whose secret it is.
    #[test]
    fn rev66_sec_a_saved_plan_with_a_secret_another_tenant_stored_is_not_sent() {
        let base = Scratch::new("rev66-sec-saved");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed("radius-server-profiles", Home::folder("Mid"), &radius());
        let kept = base.join("kept");
        export_from(&sim, TSG, &kept);
        let target = sim.emptied();
        let path = base.join("plan.json");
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
        import::run_saving(
            "x",
            kept.to_str().unwrap(),
            &limits,
            Mode::DryRun,
            Some(&path),
            &mut connect_to(&target),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap();
        // The same plan as the earlier version saved it for a snapshot of
        // tenant 999.
        let key = target.client().plan_key();
        let text = crate::planfile::read(&path).unwrap();
        let saved = crate::planfile::decode(&text, &key).unwrap();
        let mut plan = saved.plan;
        assert!(crate::planfile::encode(&plan, saved.planned_at, &key).contains("-AQ=="));
        plan.source.1 = "999".to_string();
        std::fs::remove_file(&path).unwrap();
        crate::planfile::write(&path, &plan, saved.planned_at, &key).unwrap();
        let result = import::run_saved(
            "x",
            &path,
            Consent::Yes,
            false,
            &mut connect_to(&target),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        let bodies = sent(&target).join("\n");
        assert!(!bodies.contains("-AQ=="), "{result:?}\n{bodies}");
    }

    /// The file of missing secrets holds secrets as plain text, so one
    /// that group or others can read is refused or at least named, as
    /// the config file with the client secret is.
    #[cfg(unix)]
    #[test]
    fn rev66_sec_a_file_of_missing_secrets_that_others_can_read_is_not_taken_silently() {
        use std::os::unix::fs::PermissionsExt;
        let base = Scratch::new("rev66-sec-mode");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed("radius-server-profiles", Home::folder("Mid"), &radius());
        let kept = base.join("kept");
        export_from(&sim, "999", &kept);
        let file = kept.join(snapshot::MISSING_SECRETS_FILE);
        std::fs::write(
            &file,
            "Mid/radius-server-profiles/r/server[s1].secret: \"given by the user\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let target = sim.emptied();
        let plan = run(&target, &kept, false, false);
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        let text = format!("{}{}", plan.out, plan.notices);
        assert!(
            plan.result.is_err() || mode == 0o600 || text.contains("others can read"),
            "mode {mode:o}\n{text}"
        );
    }

    /// The snapshot directory can come from someone else, with a file of
    /// missing secrets in it. Before the user confirms, both forms of the
    /// plan say which objects get a secret from that file.
    #[test]
    fn rev66_sec_the_plan_names_the_objects_whose_secret_comes_from_the_file() {
        let base = Scratch::new("rev66-sec-planted");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed("radius-server-profiles", Home::folder("Mid"), &radius());
        sim.seed(
            "addresses",
            Home::folder("Mid"),
            &json!({"name": "a", "fqdn": "a.example"}),
        );
        let kept = base.join("kept");
        export_from(&sim, "999", &kept);
        std::fs::write(
            kept.join(snapshot::MISSING_SECRETS_FILE),
            "Mid/radius-server-profiles/r/server[s1].secret: \"known to the planter\"\n",
        )
        .unwrap();
        private(&kept.join(snapshot::MISSING_SECRETS_FILE));
        let target = sim.emptied();
        for brief in [false, true] {
            let plan = run(&target, &kept, false, brief);
            assert!(plan.result.is_ok(), "{:?}", plan.result);
            assert!(!plan.out.contains("known to the planter"), "{}", plan.out);
            let told = plan.out.lines().any(|l| {
                l.contains(snapshot::MISSING_SECRETS_FILE) && l.contains("radius-server-profiles/r")
            });
            assert!(told, "brief {brief}:\n{}", plan.out);
        }
    }
}

/// Mutation review of item 72 against the model.
mod rev72_mut {
    use super::*;

    const BOTH: [&str; 2] = [
        "device-context-segments",
        "device-context-segment-association",
    ];

    fn older(dir: &std::path::Path) {
        let manifest = dir.join("manifest.yaml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        let version = crate::scratch::version_line();
        assert!(text.contains(&version), "{text}");
        std::fs::write(&manifest, text.replace(&version, "tool_version: \"0.3.0\"")).unwrap();
    }

    /// A snapshot from before 0.4 says nothing about either device context
    /// collection below the root folder, and still says what it holds of
    /// the root folder.
    #[test]
    fn rev72_mut_an_older_snapshot_speaks_of_the_root_folder_alone() {
        let base = Scratch::new("rev72-mut-everywhere");
        let dir = base.join("snap");
        let source = Sim::new(&[("All", ""), ("Mid", "All")]);
        let target = Sim::new(&[("All", ""), ("Mid", "All")]);
        for c in BOTH {
            source.seed(c, Home::folder("All"), &json!({"name": "wanted"}));
            target.seed(c, Home::folder("All"), &json!({"name": "extra"}));
            target.seed(c, Home::folder("Mid"), &json!({"name": "below"}));
        }
        export_to(&source, &dir);
        let now = import_into(&target, &dir, false).out;
        older(&dir);
        let old = import_into(&target, &dir, false).out;
        for c in BOTH {
            assert!(now.contains(&format!("delete Mid/{c}/below")), "{now}");
            assert!(!old.contains(&format!("delete Mid/{c}/below")), "{old}");
            for line in [
                format!("create All/{c}/wanted"),
                format!("delete All/{c}/extra"),
            ] {
                assert!(now.contains(&line), "{line}\n{now}");
                assert!(old.contains(&line), "{line}\n{old}");
            }
        }
    }
}

/// Review of item 76: a key file given at the prompt counts in the same
/// run, through the whole import and against the model tenant.
#[cfg(test)]
mod rev76 {
    use super::*;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    const OTHER: &str = "-----BEGIN CERTIFICATE-----\nDDDD\n-----END CERTIFICATE-----";
    const KEY: &str = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n";

    fn export_keeping(sim: &Sim, out: &Path) {
        let mut client = sim.client().with_stored_secrets(true);
        export::export_of(&mut client, TSG, out, &[], &[]).unwrap();
    }

    fn key_file(base: &Path) -> std::path::PathBuf {
        std::fs::create_dir_all(base.join("keys")).unwrap();
        let key = base.join("keys").join("server.key");
        std::fs::write(&key, KEY).unwrap();
        key
    }

    /// `import --apply --yes` at a terminal with `answers` typed.
    fn apply_asking(target: &Sim, dir: &Path, answers: &str) -> Imported {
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
        let mut input = std::io::Cursor::new(answers.to_string());
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let result = import::run_for(
            "x",
            dir.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::YesAsking(&mut input)),
            &mut connect_to(target),
            &mut out,
            &mut notices,
        );
        Imported {
            result,
            out: String::from_utf8(out).unwrap(),
            notices: String::from_utf8(notices).unwrap(),
        }
    }

    /// The accepted creates of TLS service profiles, by folder.
    fn profiles_created(sim: &Sim) -> Vec<String> {
        sim.written()
            .iter()
            .filter(|w| w.method == Method::Post && w.status < 300)
            .filter(|w| w.url.contains("tls-service-profiles"))
            .filter_map(|w| Some(w.body.as_ref()?.get("folder")?.as_str()?.to_string()))
            .collect()
    }

    /// The certificate imports, by container, with whether a key went along.
    fn imports(sim: &Sim) -> Vec<(String, bool)> {
        sim.written()
            .iter()
            .filter(|w| w.url.ends_with(":import"))
            .filter_map(|w| {
                let body = w.body.as_ref()?;
                let place = body
                    .get("folder")
                    .or_else(|| body.get("snippet"))?
                    .as_str()?
                    .to_string();
                Some((place, body.get("key_file").is_some()))
            })
            .collect()
    }

    /// The call in `run_saving`: the profile of a folder below, which
    /// names the certificate of the folder above, is created in the run
    /// that gets the key, and a second run has nothing to do.
    #[test]
    fn rev76_mut_the_whole_import_writes_what_uses_the_certificate_in_the_same_run() {
        let base = Scratch::new("rev76-mut-same-run");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "server", "public_key": PEM}),
        );
        sim.seed(
            "tls-service-profiles",
            Home::folder("Mid"),
            &json!({"name": "tls", "certificate": "server"}),
        );
        sim.know(["server".to_string()]);
        let dir = base.join("snap");
        export_keeping(&sim, &dir);
        let key = key_file(&base);
        let target = sim.emptied();
        let done = apply_asking(&target, &dir, &format!("{}\n", key.display()));
        assert!(done.result.is_ok(), "{:?}\n{}", done.result, done.notices);
        assert!(target.has_key("server"));
        assert_eq!(imports(&target), [("All".to_string(), true)]);
        assert_eq!(profiles_created(&target), ["Mid"], "{}", done.out);
        assert!(
            !done.out.contains("without its private key"),
            "{}",
            done.out
        );
        let again = import_into(&target, &dir, false);
        assert!(again.out.contains("nothing to do"), "{}", again.out);
    }

    /// A key for the certificate of one folder is no key for the
    /// certificate of that name in the folder next to it: the second
    /// profile still waits, and the second certificate goes out bare.
    #[test]
    fn rev76_mut_a_key_for_one_folder_is_no_key_for_the_same_name_next_to_it() {
        let base = Scratch::new("rev76-mut-siblings");
        let sim = Sim::new(&[("All", ""), ("A", "All"), ("B", "All")]);
        for folder in ["A", "B"] {
            sim.seed(
                "certificates",
                Home::folder(folder),
                &json!({"name": "server", "public_key": PEM}),
            );
            sim.seed(
                "tls-service-profiles",
                Home::folder(folder),
                &json!({"name": "tls", "certificate": "server"}),
            );
        }
        sim.know(["server".to_string()]);
        let dir = base.join("snap");
        export_keeping(&sim, &dir);
        let key = key_file(&base);
        let target = sim.emptied();
        // The key for the first certificate asked about, none for the second.
        let done = apply_asking(&target, &dir, &format!("{}\n\n", key.display()));
        assert!(done.result.is_ok(), "{:?}\n{}", done.result, done.notices);
        assert!(
            done.notices
                .contains("A/certificates/server is used with its private key")
                && done
                    .notices
                    .contains("B/certificates/server is used with its private key"),
            "{}",
            done.notices
        );
        let first = done.notices.find("A/certificates/server is used").unwrap();
        let second = done.notices.find("B/certificates/server is used").unwrap();
        assert!(first < second, "{}", done.notices);
        assert_eq!(
            imports(&target),
            [("A".to_string(), true), ("B".to_string(), false)]
        );
        assert_eq!(profiles_created(&target), ["A"], "{}", done.out);
    }

    /// The certificate of a snippet: its key from a file counts for the
    /// profile of the folder the snippet is attached to.
    #[test]
    fn rev76_mut_a_key_for_a_certificate_of_a_snippet_counts_in_the_folder() {
        let base = Scratch::new("rev76-mut-snippet");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet("certs");
        sim.attach("Mid", "certs");
        sim.seed(
            "certificates",
            Home::snippet("certs"),
            &json!({"name": "server", "public_key": PEM}),
        );
        sim.seed(
            "tls-service-profiles",
            Home::folder("Mid"),
            &json!({"name": "tls", "certificate": "server"}),
        );
        sim.know(["server".to_string()]);
        let dir = base.join("snap");
        export_keeping(&sim, &dir);
        let key = key_file(&base);
        let target = sim.emptied();
        let done = apply_asking(&target, &dir, &format!("{}\n", key.display()));
        assert!(done.result.is_ok(), "{:?}\n{}", done.result, done.notices);
        assert_eq!(imports(&target), [("certs".to_string(), true)]);
        assert_eq!(profiles_created(&target), ["Mid"], "{}", done.out);
    }

    /// The tenant holds another certificate of the name without a key:
    /// the plan replaces it, the key of the file goes with the
    /// replacement, and the profile is written in the same run.
    #[test]
    fn rev76_mut_a_key_for_a_replaced_certificate_counts_in_the_same_run() {
        let base = Scratch::new("rev76-mut-replace");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "server", "public_key": PEM}),
        );
        sim.seed(
            "tls-service-profiles",
            Home::folder("Mid"),
            &json!({"name": "tls", "certificate": "server"}),
        );
        sim.know(["server".to_string()]);
        let dir = base.join("snap");
        export_keeping(&sim, &dir);
        let key = key_file(&base);
        let target = sim.emptied();
        target.seed(
            "certificates",
            Home::folder("All"),
            &json!({"name": "server", "public_key": OTHER}),
        );
        // Without a key the profile waits, as before item 76.
        let bare = target.fork();
        let waits = apply_asking(&bare, &dir, "\n");
        assert!(
            waits.result.is_ok(),
            "{:?}\n{}",
            waits.result,
            waits.notices
        );
        assert!(profiles_created(&bare).is_empty(), "{}", waits.out);
        let done = apply_asking(&target, &dir, &format!("{}\n", key.display()));
        assert!(done.result.is_ok(), "{:?}\n{}", done.result, done.notices);
        assert_eq!(imports(&target), [("All".to_string(), true)]);
        assert!(target.has_key("server"));
        assert_eq!(profiles_created(&target), ["Mid"], "{}", done.out);
    }
}

/// Review of item 76: a tenant that answers the path of a collection with
/// the HTTP 404 of a path it does not serve, as a model tenant behind a
/// transport that gives that answer.
#[cfg(test)]
mod rev76_unserved {
    use super::*;
    use crate::auth::test_support::{authenticator, FakeClock};
    use crate::http::{HttpError, Request, Response, Transport};

    const STEERING: &str = "/config/device/v1/steering-rules";
    const HA_INTERFACES: &str = "/config/device/v1/ha-interface-profiles";

    /// The model tenant without one collection: every request for its
    /// path is answered as a path that does not exist.
    struct Without(Sim, &'static str);

    impl Transport for Without {
        fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
            match req.url.contains(self.1) {
                true => Ok(Response {
                    status: 404,
                    headers: Vec::new(),
                    body: br#"{"statusCode": 404, "error": "Not Found"}"#.to_vec(),
                }),
                false => self.0.send(req),
            }
        }
    }

    fn import_without(path: &'static str, target: &Sim, from: &Path, apply: bool) -> Imported {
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
        let mode = match apply {
            true => Mode::Apply(Consent::Yes),
            false => Mode::DryRun,
        };
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            let transport = Without(target.clone(), path);
            let client = ScmClient::new(Box::new(transport), authenticator(&FakeClock::new()));
            Ok((client, TSG.to_string()))
        };
        let result = import::run_for(
            "x",
            from.to_str().unwrap(),
            &limits,
            mode,
            &mut connect,
            &mut out,
            &mut notices,
        );
        Imported {
            result,
            out: String::from_utf8(out).unwrap(),
            notices: String::from_utf8(notices).unwrap(),
        }
    }

    /// A snapshot of a tenant that serves the steering rules goes into a
    /// tenant that does not. For a folder the tenant side says that it
    /// does not list the collection, so the rule of the folder is not
    /// planned. For a snippet the tenant side reads as holding none, so
    /// the rule of the snippet is planned as a create, which the tenant
    /// answers with the same HTTP 404, and the apply stops there.
    #[test]
    fn rev76_bug_a_snippet_object_of_a_collection_the_tenant_does_not_serve_is_not_planned() {
        let base = Scratch::new("rev76-bug-unserved-snippet");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet("custom");
        sim.attach("Mid", "custom");
        sim.seed(
            "steering-rules",
            Home::folder("Mid"),
            &json!({"name": "of-folder"}),
        );
        sim.seed(
            "steering-rules",
            Home::snippet("custom"),
            &json!({"name": "of-snippet"}),
        );
        sim.seed("tags", Home::folder("Mid"), &json!({"name": "tag"}));
        let dir = base.join("snap");
        export_to(&sim, &dir);
        let target = sim.emptied();
        let plan = import_without(STEERING, &target, &dir, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(
            !plan.out.contains("create Mid/steering-rules/of-folder"),
            "{}",
            plan.out
        );
        assert!(
            !plan
                .out
                .contains("create snippet custom/steering-rules/of-snippet"),
            "a create the tenant can only answer with HTTP 404 is planned:\n{}",
            plan.out
        );
        let done = import_without(STEERING, &target, &dir, true);
        assert!(done.result.is_ok(), "{:?}\n{}", done.result, done.out);
    }

    /// The same two tenants in `diff`. The reviewer asked that a snippet be
    /// no more "empty" than a folder. A tenant that does not serve the
    /// collection is known to hold none of it, so what the snapshot holds
    /// is a difference in both places, and neither is a `?` line.
    #[test]
    fn rev76_bug_what_a_tenant_does_not_serve_is_a_difference_for_a_snippet_as_for_a_folder() {
        let base = Scratch::new("rev76-bug-unserved-diff");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet("custom");
        sim.attach("Mid", "custom");
        sim.seed(
            "steering-rules",
            Home::snippet("custom"),
            &json!({"name": "of-snippet"}),
        );
        sim.seed(
            "steering-rules",
            Home::folder("Mid"),
            &json!({"name": "of-folder"}),
        );
        let dir = base.join("snap");
        export_to(&sim, &dir);
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            let transport = Without(sim.clone(), STEERING);
            let client = ScmClient::new(Box::new(transport), authenticator(&FakeClock::new()));
            Ok((client, TSG.to_string()))
        };
        let mut out = Vec::new();
        let dir_text = dir.to_str().unwrap().to_string();
        diff::run(&dir_text, "tenant:x", &[], &mut connect, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        for line in [
            "D snippet custom/steering-rules/of-snippet",
            "D Mid/steering-rules/of-folder",
        ] {
            assert!(text.contains(line), "{text}");
        }
        assert!(!text.contains("steering-rules: not available"), "{text}");
    }

    /// A plan that deletes something gets no note about references from
    /// a collection the tenant does not serve, and the delete is planned.
    #[test]
    fn rev76_mut_a_delete_gets_no_note_about_a_collection_the_tenant_does_not_serve() {
        let base = Scratch::new("rev76-mut-unserved-note");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        let dir = base.join("snap");
        export_to(&sim, &dir);
        let target = sim.fork();
        target.seed("tags", Home::folder("Mid"), &json!({"name": "extra"}));
        let plan = import_without(STEERING, &target, &dir, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(plan.out.contains("delete Mid/tags/extra"), "{}", plan.out);
        assert!(!plan.out.contains("tenant:x did not list"), "{}", plan.out);
    }

    /// The lab tenant serves the HA templates and not the HA interface
    /// profiles. A template of the snapshot names an interface profile of
    /// the snapshot, which such a tenant can never hold: the profile is
    /// not planned (the tenant did not list the collection), and the
    /// template is planned all the same, with no note, although no object
    /// of that name can be there. The model tenant refuses it as it
    /// refuses every write that names an object it does not hold, and the
    /// apply stops.
    #[test]
    fn rev76_bug_what_names_an_object_of_a_collection_the_tenant_does_not_serve_is_not_sent() {
        let base = Scratch::new("rev76-bug-unserved-reference");
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            "ha-interface-profiles",
            Home::folder("Mid"),
            &json!({"name": "ifp"}),
        );
        sim.seed(
            "ha-templates",
            Home::folder("Mid"),
            &json!({"name": "tpl", "ha_interface_profile": "ifp"}),
        );
        sim.know(["ifp".to_string()]);
        let dir = base.join("snap");
        export_to(&sim, &dir);
        let target = sim.emptied();
        let plan = import_without(HA_INTERFACES, &target, &dir, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(
            !plan.out.contains("create Mid/ha-interface-profiles/ifp"),
            "{}",
            plan.out
        );
        assert!(
            !plan.out.contains("create Mid/ha-templates/tpl"),
            "{}",
            plan.out
        );
        let done = import_without(HA_INTERFACES, &target, &dir, true);
        assert!(done.result.is_ok(), "{:?}\n{}", done.result, done.out);
    }
}

/// Second review of item 76 (the form after the fixes).
#[cfg(test)]
mod rev76b {
    use super::*;
    use crate::auth::test_support::{authenticator, FakeClock};
    use crate::http::{HttpError, Request, Response, Transport};

    const STEERING: &str = "/config/device/v1/steering-rules";
    const SSL: &str = "ssl-decryption-settings";

    /// The model tenant without one collection: every request for its
    /// path is answered as a path that does not exist.
    struct Without(Sim, &'static str);

    impl Transport for Without {
        fn send(&self, req: &Request) -> std::result::Result<Response, HttpError> {
            match req.url.contains(self.1) {
                true => Ok(Response {
                    status: 404,
                    headers: Vec::new(),
                    body: br#"{"statusCode": 404, "error": "Not Found"}"#.to_vec(),
                }),
                false => self.0.send(req),
            }
        }
    }

    fn client_without(sim: &Sim, path: &'static str) -> ScmClient {
        let transport = Without(sim.clone(), path);
        ScmClient::new(Box::new(transport), authenticator(&FakeClock::new()))
    }

    fn with_steering_rules() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.add_snippet("custom");
        sim.attach("Mid", "custom");
        sim.seed(
            "steering-rules",
            Home::folder("Mid"),
            &json!({"name": "of-folder"}),
        );
        sim.seed(
            "steering-rules",
            Home::snippet("custom"),
            &json!({"name": "of-snippet"}),
        );
        sim.seed("tags", Home::folder("Mid"), &json!({"name": "tag"}));
        sim
    }

    fn limited_to<'a>(collections: &'a [String]) -> Limits<'a> {
        Limits {
            map_folders: &[],
            collections,
            snippets: &[],
            with_predefined: false,
            override_inherited: false,
            use_inherited: false,
            brief: false,
            folders: &[],
            exact_folders: false,
        }
    }

    /// `diff <snapshot> tenant:x --collection steering-rules` against a
    /// tenant that does not serve the steering rules. The design says that
    /// such a tenant is known to hold none, so what the snapshot holds is
    /// a difference. With the selection limited to collections the tenant
    /// does not serve, every folder is refused for everything it was asked,
    /// so the pull takes the tenant for one that refuses every folder and
    /// the diff ends in an error.
    #[test]
    fn rev76b_a_diff_limited_to_a_collection_the_tenant_does_not_serve_still_compares() {
        let base = Scratch::new("rev76b-unserved-alone");
        let sim = with_steering_rules();
        let dir = base.join("snap");
        export_to(&sim, &dir);
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            Ok((client_without(&sim, STEERING), TSG.to_string()))
        };
        let mut out = Vec::new();
        let result = diff::run_in(
            dir.to_str().unwrap(),
            "tenant:x",
            &[],
            &["steering-rules".to_string()],
            &[],
            &mut connect,
            &mut out,
        );
        let text = String::from_utf8(out).unwrap();
        assert!(result.is_ok(), "{result:?}\n{text}");
        assert!(text.contains("D Mid/steering-rules/of-folder"), "{text}");
    }

    /// Control: the same selection in an import, which reads more
    /// collections for its reference check, gets the note and no error.
    #[test]
    fn rev76b_ok_an_import_limited_to_a_collection_the_tenant_does_not_serve_gets_its_note() {
        let base = Scratch::new("rev76b-unserved-alone-import");
        let sim = with_steering_rules();
        let dir = base.join("snap");
        export_to(&sim, &dir);
        let target = sim.emptied();
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let only = ["steering-rules".to_string()];
        let mut connect = |_: &str| -> Result<(ScmClient, String)> {
            Ok((client_without(&target, STEERING), TSG.to_string()))
        };
        let result = import::run_for(
            "x",
            dir.to_str().unwrap(),
            &limited_to(&only),
            Mode::DryRun,
            &mut connect,
            &mut out,
            &mut notices,
        );
        let text = String::from_utf8(out).unwrap();
        assert!(result.is_ok(), "{result:?}\n{text}");
        assert!(text.contains("does not serve steering-rules"), "{text}");
    }

    /// A snapshot that was exported while the tenant did not serve the
    /// steering rules (or answered the question with a passing HTTP 404
    /// twice) records the collection as refused for every folder, so an
    /// import of it never deletes a steering rule of a folder. For a
    /// snippet the same snapshot reads as "the snippet holds none", and
    /// the import plans the delete of the snippet's steering rule.
    #[test]
    fn rev76b_a_snapshot_made_while_a_path_was_not_served_deletes_nothing_of_it_in_a_snippet() {
        let base = Scratch::new("rev76b-unserved-then-served");
        let sim = with_steering_rules();
        let dir = base.join("snap");
        let mut client = client_without(&sim, STEERING);
        export::export_of(&mut client, TSG, &dir, &[], &[]).expect("the export works");
        let plan = import_into(&sim, &dir, false);
        assert!(plan.result.is_ok(), "{:?}\n{}", plan.result, plan.out);
        assert!(
            !plan.out.contains("delete Mid/steering-rules/of-folder"),
            "{}",
            plan.out
        );
        assert!(
            !plan
                .out
                .contains("delete snippet custom/steering-rules/of-snippet"),
            "the rule of the snippet is deleted on the word of a snapshot that never read \
             it:\n{}",
            plan.out
        );
    }

    /// The same snapshot in `diff`: the folder gets a `?` line and the
    /// snippet an `A` line, as if the snapshot knew that the snippet holds
    /// no steering rule.
    #[test]
    fn rev76b_a_snapshot_made_while_a_path_was_not_served_says_nothing_about_a_snippet() {
        let base = Scratch::new("rev76b-unserved-then-served-diff");
        let sim = with_steering_rules();
        let dir = base.join("snap");
        let mut client = client_without(&sim, STEERING);
        export::export_of(&mut client, TSG, &dir, &[], &[]).expect("the export works");
        let text = diff_of(&dir, &sim);
        assert!(
            !text.contains("A snippet custom/steering-rules/of-snippet"),
            "{text}"
        );
    }

    fn with_decryption_settings() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All")]);
        sim.seed(
            SSL,
            Home::folder("Mid"),
            &json!({"ssl_decrypt": {"tcp_use_ts": true}}),
        );
        sim
    }

    /// Puts an exclusion list into the decryption settings of `Mid`, as a
    /// snapshot from before item 76 holds it.
    fn with_exclusion_list(dir: &Path) {
        let file = dir.join("Mid").join(format!("{SSL}.yaml"));
        let text = std::fs::read_to_string(&file).unwrap();
        let mut items = crate::yaml::parse(&text).unwrap();
        let Value::Array(list) = &mut items else {
            panic!("no list: {text}")
        };
        let Some(Value::Object(settings)) = list[0].get_mut("ssl_decrypt") else {
            panic!("no settings: {text}")
        };
        settings.insert(
            "ssl_exclude_cert".to_string(),
            json!([{"name": "*.example.com", "exclude": true}]),
        );
        std::fs::write(&file, crate::yaml::emit(&items)).unwrap();
    }

    /// A snapshot from before item 76 holds the exclusion list the listing
    /// repeats inside the decryption settings (`ssl_exclude_cert`). The
    /// tenant side is now read without it, so such a snapshot must still
    /// match the tenant it was exported from.
    #[test]
    fn rev76b_an_older_snapshot_with_the_exclusion_list_in_its_settings_still_matches() {
        let base = Scratch::new("rev76b-older-exclusions");
        let sim = with_decryption_settings();
        let dir = base.join("snap");
        export_to(&sim, &dir);
        with_exclusion_list(&dir);
        let text = diff_of(&dir, &sim);
        assert!(text.ends_with("\nno differences\n"), "{text}");
    }

    /// The same snapshot in an import: nothing to do, and no `?` line.
    #[test]
    fn rev76b_an_older_snapshot_with_the_exclusion_list_imports_as_nothing_to_do() {
        let base = Scratch::new("rev76b-older-exclusions-import");
        let sim = with_decryption_settings();
        let dir = base.join("snap");
        export_to(&sim, &dir);
        with_exclusion_list(&dir);
        let plan = import_into(&sim, &dir, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(plan.out.contains("nothing to do"), "{}", plan.out);
        assert!(!plan.out.contains("? Mid/"), "{}", plan.out);
    }

    /// Marks the snapshot in `dir` as one `convert` wrote.
    fn as_converted(dir: &Path) {
        let file = dir.join("manifest.yaml");
        let mut manifest = crate::yaml::parse(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let Value::Object(keys) = &mut manifest else {
            panic!("no manifest")
        };
        keys.insert("converted_from".to_string(), Value::from("panorama"));
        let Some(Value::Array(tenant)) = keys.get_mut("tenant") else {
            panic!("no tenant key")
        };
        tenant.push(json!({"api": "Converted_From_Panorama", "collections": []}));
        std::fs::write(&file, crate::yaml::emit(&manifest)).unwrap();
    }

    /// A snapshot that `convert` wrote before item 76 holds the exclusions
    /// of Panorama only inside the decryption settings, which no request
    /// stores. The settings are created without the list, and the plan
    /// says so. (The reviewer's form of this test used an exported
    /// snapshot, which holds the exclusions as objects of their own, so
    /// that nothing is lost there and nothing is said.)
    #[test]
    fn rev76b_exclusions_inside_the_settings_of_an_older_conversion_are_named_in_the_plan() {
        let base = Scratch::new("rev76b-older-exclusions-create");
        let sim = with_decryption_settings();
        let dir = base.join("snap");
        export_to(&sim, &dir);
        with_exclusion_list(&dir);
        let target = sim.emptied();
        let plan = import_into(&target, &dir, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(
            plan.out.contains("create Mid/ssl-decryption-settings"),
            "{}",
            plan.out
        );
        assert!(!plan.out.contains("ssl_exclude_cert"), "{}", plan.out);
        as_converted(&dir);
        let plan = import_into(&target, &dir, false);
        assert!(plan.result.is_ok(), "{:?}", plan.result);
        assert!(
            plan.out
                .contains("`ssl_decrypt.ssl_exclude_cert` is not written")
                && plan.out.contains("convert the Panorama config again"),
            "{}",
            plan.out
        );
    }
}

#[cfg(test)]
mod rev2s;

#[cfg(test)]
mod revrel;
