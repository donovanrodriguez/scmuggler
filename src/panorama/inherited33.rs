use super::*;
use crate::diff;
use crate::import::{self, Consent, Limits, Mode};
use crate::json::json;
use crate::scratch::Scratch;
use crate::sim::{Home, Sim};

const RULE: &str = "<pre-rulebase><security><rules><entry name='R'><from><member>any\
                        </member></from><to><member>any</member></to><source><member>any\
                        </member></source><destination><member>any</member></destination>\
                        <application><member>any</member></application><service><member>any\
                        </member></service><action>allow</action></entry></rules></security>\
                        </pre-rulebase>";

/// One device group with the addresses `X` (as the tenant has it in
/// `All`), `Y` (other content than the tenant's), `P` (an address group
/// of the tenant has that name), and `Z` (new), a group that names `X`
/// and `Z`, and the rule `R`, which the tenant also has in `All`.
fn config(addresses: &[&str], more: &str) -> Element {
    let entries: String = addresses
        .iter()
        .map(|n| {
            format!(
                "<entry name='{n}'><fqdn>{}.example.com</fqdn></entry>",
                n.to_lowercase()
            )
        })
        .collect();
    xml::parse(&format!(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address>{entries}</address>{more}</entry></device-group>\
             </entry></devices></config>"
    ))
    .unwrap()
}

fn full() -> Element {
    config(
        &["X", "Y", "Z", "P"],
        &format!(
            "<address-group><entry name='G'><static><member>X</member><member>Z</member>\
                 </static></entry></address-group>{RULE}"
        ),
    )
}

fn opts(folder: Option<&str>) -> Options {
    Options {
        shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
        device_groups: folder
            .map(|f| vec![("DG".to_string(), f.to_string())])
            .unwrap_or_default(),
        ..Options::default()
    }
}

fn tenant(existing: bool) -> Sim {
    let mut folders = vec![("All", ""), ("ngfw-shared", "All")];
    if existing {
        folders.push(("Existing", "ngfw-shared"));
    }
    let sim = Sim::new(&folders);
    let all = || Home::folder("All");
    sim.seed(
        "addresses",
        all(),
        &json!({"name": "X", "fqdn": "x.example.com"}),
    );
    sim.seed(
        "addresses",
        all(),
        &json!({"name": "Y", "fqdn": "other.example.com"}),
    );
    sim.seed(
        "address-groups",
        all(),
        &json!({"name": "P", "static": ["X"]}),
    );
    sim.seed(
        "security-rules",
        all(),
        &json!({"name": "R", "action": "allow", "from": ["any"], "to": ["any"],
                    "source": ["any"], "destination": ["any"], "application": ["any"],
                    "service": ["any"]}),
    );
    sim.know(["X", "Y", "Z", "P", "G"].map(str::to_string));
    sim
}

fn written(base: &Scratch, root: &Element, opts: &Options) -> std::path::PathBuf {
    let dir = base.join("converted");
    let c = convert(root, opts).unwrap();
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
    dir
}

fn diff_of(sim: &Sim, dir: &std::path::Path) -> (bool, String) {
    diff_in(sim, dir, &[])
}

fn diff_in(sim: &Sim, dir: &std::path::Path, only: &[String]) -> (bool, String) {
    let mut out = Vec::new();
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let same = diff::run_in(
        dir.to_str().unwrap(),
        "tenant:lab",
        only,
        &[],
        &[],
        &mut connect,
        &mut out,
    )
    .unwrap();
    (same, String::from_utf8(out).unwrap())
}

fn import_of(sim: &Sim, dir: &std::path::Path, mode: Mode, limits: &Limits) -> String {
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        limits,
        mode,
        &mut connect,
        &mut out,
        &mut notices,
    );
    let out = String::from_utf8(out).unwrap();
    result.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
    out
}

fn plain() -> Limits<'static> {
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

#[test]
fn diff_says_which_converted_objects_a_folder_above_provides() {
    let base = Scratch::new("inherited33-diff");
    let sim = tenant(true);
    let dir = written(&base, &full(), &opts(Some("Existing")));
    let (same, text) = diff_of(&sim, &dir);
    assert!(!same, "{text}");
    assert!(
        text.contains(
            "= Existing/addresses/X: already provided by folder `All` with the same content\n"
        ),
        "{text}"
    );
    assert!(!text.contains("D Existing/addresses/X\n"), "{text}");
    assert!(
        text.contains(
            "~ Existing/addresses/Y: folder `All` has this object with other content, and \
                 creating it here would override it\n"
        ),
        "{text}"
    );
    // The converted side is the left one.
    assert!(text.contains("-fqdn: y.example.com"), "{text}");
    assert!(text.contains("+fqdn: other.example.com"), "{text}");
    assert!(
        text.contains(
            "~ Existing/addresses/P: folder `All` has an object of this name in \
                 address-groups"
        ),
        "{text}"
    );
    assert!(text.contains("D Existing/addresses/Z\n"), "{text}");
    // Since item 47 a pre rule that a folder above holds with the same
    // content, with no rule of the folder above it, is provided too.
    assert!(
        text.contains(
            "= Existing/security-rules/R: already provided by folder `All` with the same \
                 content\n"
        ),
        "{text}"
    );
    assert!(!text.contains("D Existing/security-rules/R"), "{text}");
}

#[test]
fn an_object_a_folder_above_provides_alone_is_no_difference() {
    let base = Scratch::new("inherited33-clean");
    let sim = bare_tenant();
    sim.seed(
        "addresses",
        Home::folder("All"),
        &json!({"name": "X", "fqdn": "x.example.com"}),
    );
    let dir = written(&base, &config(&["X"], ""), &opts(Some("Existing")));
    // The model tenant's folder definition has an empty description the
    // conversion lacks, so the comparison is limited to the folder.
    let (same, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
    assert!(same, "{text}");
    assert!(
        text.ends_with(
            "= Existing/addresses/X: already provided by folder `All` with the same content\n\
                 no differences in what was compared; 1 provided by a folder above\n"
        ),
        "{text}"
    );
}

#[test]
fn a_new_folder_is_compared_with_the_folder_above_it_that_the_tenant_has() {
    let base = Scratch::new("inherited33-new");
    let sim = tenant(false);
    let dir = written(&base, &full(), &opts(None));
    let (_, text) = diff_of(&sim, &dir);
    assert!(
        text.contains("= DG/addresses/X: already provided by folder `All` with the same content\n"),
        "{text}"
    );
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    assert!(!plan.contains("create DG/addresses/X\n"), "{plan}");
    assert!(plan.contains("create DG/addresses/Z\n"), "{plan}");
    // The new folder's group names `X`, which the model tenant resolves
    // in `All`, so every write is taken.
    import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
    assert!(sim.written().iter().all(|w| w.status < 300));
    assert_eq!(sim.objects().iter().filter(|o| o.name() == "X").count(), 1);
}

#[test]
fn an_object_a_snippet_provides_is_named_after_the_snippet() {
    let base = Scratch::new("inherited33-snippet");
    let sim = tenant(true);
    sim.add_snippet("custom");
    sim.attach("ngfw-shared", "custom");
    sim.seed(
        "addresses",
        Home::snippet("custom"),
        &json!({"name": "S", "fqdn": "s.example.com"}),
    );
    let dir = written(&base, &config(&["S"], ""), &opts(Some("Existing")));
    let (_, text) = diff_of(&sim, &dir);
    assert!(
        text.contains(
            "= Existing/addresses/S: already provided by snippet `custom` with the same \
                 content\n"
        ),
        "{text}"
    );
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    assert!(!plan.contains("create Existing/addresses/S\n"), "{plan}");
}

#[test]
fn an_import_creates_nothing_a_folder_above_provides() {
    let base = Scratch::new("inherited33-import");
    let sim = tenant(true);
    let dir = written(&base, &full(), &opts(Some("Existing")));
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    for name in ["X", "Y", "P"] {
        assert!(
            !plan.contains(&format!("create Existing/addresses/{name}\n")),
            "{plan}"
        );
    }
    assert!(plan.contains("create Existing/addresses/Z\n"), "{plan}");
    assert!(
        plan.contains("create Existing/address-groups/G\n"),
        "{plan}"
    );
    // Since item 47 the rule `All` already holds is not created again.
    assert!(
        !plan.contains("create Existing/security-rules/R\n"),
        "{plan}"
    );
    assert!(
        plan.contains(
            "? Existing/security-rules: 1 object(s) (`R`) that a folder above already holds \
                 with the same content"
        ),
        "{plan}"
    );
    assert!(
        plan.contains(
            "? Existing/addresses: 1 object(s) (`X`) that the tenant already has in this \
                 folder, defined in a folder above or in a snippet, with the same content; not \
                 created\n"
        ),
        "{plan}"
    );
    assert!(
        plan.contains(
            "? Existing/addresses: 1 object(s) (`Y`) that the tenant has in this folder \
                 from a folder above or a snippet with other content; creating them here would \
                 override those, so they are not created (--override-inherited creates them, \
                 --use-inherited plans what names them with the tenant's object), and what \
                 names them is held back\n"
        ),
        "{plan}"
    );
    assert!(
        plan.contains("? Existing/addresses: 1 object(s) (`P`) whose name"),
        "{plan}"
    );
    // `G` names `X`, which the tenant lists: no note about a missing
    // reference.
    assert!(!plan.contains("names `X`"), "{plan}");
    import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
    for w in sim.written() {
        let name = w
            .body
            .as_ref()
            .and_then(|b| b["name"].as_str())
            .unwrap_or("");
        assert!(
            !(w.method == crate::http::Method::Post && ["X", "Y", "P"].contains(&name)),
            "{} {}",
            w.url,
            name
        );
        assert!(w.status < 300, "{} {} {}", w.url, name, w.status);
    }
    let objects = sim.objects();
    let copies = objects.iter().filter(|o| o.name() == "X").count();
    assert_eq!(copies, 1);
}

#[test]
fn override_inherited_creates_only_what_differs_from_the_folder_above() {
    let base = Scratch::new("inherited33-override");
    let sim = tenant(true);
    let dir = written(&base, &full(), &opts(Some("Existing")));
    let limits = Limits {
        override_inherited: true,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
        ..plain()
    };
    let plan = import_of(&sim, &dir, Mode::DryRun, &limits);
    assert!(plan.contains("create Existing/addresses/Y\n"), "{plan}");
    assert!(!plan.contains("create Existing/addresses/X\n"), "{plan}");
    assert!(!plan.contains("create Existing/addresses/P\n"), "{plan}");
    assert!(!plan.contains("(`Y`)"), "{plan}");
}

/// sec33: a converted deny rule names `Y` (the tenant's `All` has `Y`
/// with other content) and `P` (an address group of the tenant). Neither
/// object is created, while the rule is, so in the tenant the rule
/// matches the tenant's objects, not the converted ones: what the
/// Panorama rule denied and the tenant's objects lack is no longer
/// denied. The plan must say that for the rule, not only for `Y`/`P`.
#[test]
fn sec33_a_created_rule_that_uses_the_tenants_other_object_is_named_in_a_note() {
    let base = Scratch::new("sec33-rule-meaning");
    let sim = tenant(true);
    let rule = "<pre-rulebase><security><rules><entry name='deny-db'><from><member>any\
                    </member></from><to><member>any</member></to><source><member>any\
                    </member></source><destination><member>Y</member><member>P</member>\
                    </destination><application><member>any</member></application><service>\
                    <member>any</member></service><action>deny</action></entry></rules>\
                    </security></pre-rulebase>";
    let dir = written(&base, &config(&["Y", "P"], rule), &opts(Some("Existing")));
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    // Fix pass (decision 1): a rule that names such an object is held
    // back with it, where this test first wanted it created.
    assert!(
        !plan.contains("create Existing/security-rules/deny-db\n"),
        "{plan}"
    );
    assert!(
        plan.contains(
            "? Existing/security-rules/deny-db: its `destination` names `P`, which a folder \
                 above holds as an object of address-groups; creating this would make it use \
                 the tenant's object, so this create is not planned either\n"
        ),
        "{plan}"
    );
    assert!(!plan.contains("create Existing/addresses/Y\n"), "{plan}");
    let named = plan
        .lines()
        .filter(|l| l.starts_with("? "))
        .any(|l| l.contains("deny-db"));
    assert!(
        named,
        "the rule deny-db is created and will match the tenant's Y and P, which differ \
             from the converted ones, and no note says so:\n{plan}"
    );
}

/// sec33: both sides hold the secret placeholder, so an object with a
/// secret compares equal whatever the tenant's secret is. A `=` line
/// then says "with the same content" for two lists that may log in with
/// other credentials; such an object must not be called the same.
#[test]
fn sec33_an_object_with_a_secret_is_never_called_the_same_content() {
    let base = Scratch::new("sec33-secret");
    let sim = tenant(true);
    sim.seed(
        "external-dynamic-lists",
        Home::folder("All"),
        &json!({"name": "E", "type": {"ip": {"url": "https://e.example.com/l",
                    "auth": {"username": "u", "password": "tenant-secret"}}}}),
    );
    let edl = "<external-list><entry name='E'><type><ip><url>https://e.example.com/l\
                   </url><auth><username>u</username><password>-AQ==converted</password>\
                   </auth></ip></type></entry></external-list>";
    let dir = written(&base, &config(&["Z"], edl), &opts(Some("Existing")));
    let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
    assert!(
        text.contains("Existing/external-dynamic-lists/E"),
        "the list is not compared at all:\n{text}"
    );
    assert!(
        !text.contains("= Existing/external-dynamic-lists/E"),
        "an object whose secret neither side shows is called the same content:\n{text}"
    );
}

/// sec33: the provider search reads both listings of the place for every
/// object only the converted side holds, and a snapshot directory reads
/// its file from disk each time, so a converted folder of a few thousand
/// objects costs a few thousand parses of that file.
#[test]
fn sec33_a_large_converted_folder_is_compared_in_a_few_seconds() {
    let base = Scratch::new("sec33-scale");
    let sim = tenant(true);
    let names: Vec<String> = (0..3000).map(|i| format!("n{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let dir = written(&base, &config(&refs, ""), &opts(Some("Existing")));
    let started = std::time::Instant::now();
    let _ = diff_in(&sim, &dir, &["Existing".to_string()]);
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(20),
        "diff of 3,000 converted objects took {took:?}"
    );
}

/// A model tenant with the folders `All`, `ngfw-shared`, and `Existing`
/// and nothing else (mutation review of item 33).
fn bare_tenant() -> Sim {
    Sim::new(&[
        ("All", ""),
        ("ngfw-shared", "All"),
        ("Existing", "ngfw-shared"),
    ])
}

/// Mutation review: `override_loc` and `override_type` are no part of
/// what a write sends, so a provider that carries them has the same
/// content.
#[test]
fn mut33_a_provider_with_override_keys_has_the_same_content() {
    let base = Scratch::new("mut33-override-keys");
    let sim = bare_tenant();
    sim.seed(
        "addresses",
        Home::folder("All"),
        &json!({"name": "X", "fqdn": "x.example.com",
                    "override_loc": "predefined-snippet", "override_type": "snippet"}),
    );
    let dir = written(&base, &config(&["X"], ""), &opts(Some("Existing")));
    let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
    assert!(
        text.contains(
            "= Existing/addresses/X: already provided by folder `All` with the same content\n"
        ),
        "{text}"
    );
}

/// Mutation review: an address group of the tenant that the folder
/// itself defines is no object a folder above provides; the comparison
/// shows the address as it did before item 33.
#[test]
fn mut33_a_partner_defined_in_the_folder_itself_is_no_provider() {
    let base = Scratch::new("mut33-partner-here");
    let sim = bare_tenant();
    sim.seed(
        "address-groups",
        Home::folder("Existing"),
        &json!({"name": "P", "static": ["p.example.com"]}),
    );
    let dir = written(&base, &config(&["P"], ""), &opts(Some("Existing")));
    let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
    assert!(!text.contains("~ Existing/addresses/P"), "{text}");
    assert!(text.contains("D Existing/addresses/P\n"), "{text}");
}

/// Mutation review: a device group that defines an object `shared` also
/// defines overrides it on purpose, so it is created although the tenant
/// lists an object of that name from `All`.
#[test]
fn mut33_an_object_the_device_group_overrides_on_purpose_is_created() {
    let base = Scratch::new("mut33-own-override");
    let sim = tenant(true);
    let root = xml::parse(
        "<config><shared><address><entry name='X'><fqdn>x.example.com</fqdn></entry>\
             </address></shared><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address><entry name='X'><fqdn>dg.example.com</fqdn></entry>\
             </address></entry></device-group></entry></devices></config>",
    )
    .unwrap();
    let dir = written(&base, &root, &opts(Some("Existing")));
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    assert!(plan.contains("create Existing/addresses/X\n"), "{plan}");
    assert!(!plan.contains("(`X`)"), "{plan}");
}

/// Mutation review: with the tenant on the left the unified diff of a
/// `~` line runs from the tenant's object to the converted one.
#[test]
fn mut33_the_other_diff_direction_shows_the_tenant_first() {
    let base = Scratch::new("mut33-direction");
    let sim = tenant(true);
    let dir = written(&base, &config(&["Y"], ""), &opts(Some("Existing")));
    let mut out = Vec::new();
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    diff::run_in(
        "tenant:lab",
        dir.to_str().unwrap(),
        &["Existing".to_string()],
        &[],
        &[],
        &mut connect,
        &mut out,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("~ Existing/addresses/Y: folder `All` has this object"),
        "{text}"
    );
    assert!(text.contains("-fqdn: other.example.com"), "{text}");
    assert!(text.contains("+fqdn: y.example.com"), "{text}");
}

/// Mutation review: the copy a lower folder lists of a provided object
/// gets no note of its own.
#[test]
fn mut33_a_copy_in_a_lower_folder_gets_no_note() {
    let base = Scratch::new("mut33-copy-note");
    let sim = tenant(true);
    let root = xml::parse(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'><address><entry name='X'><fqdn>x.example.com</fqdn></entry>\
             </address></entry><entry name='DG-C'/></device-group></entry></devices>\
             <readonly><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'/><entry name='DG-C'><parent-dg>DG</parent-dg></entry>\
             </device-group></entry></devices></readonly></config>",
    )
    .unwrap();
    let dir = written(&base, &root, &opts(Some("Existing")));
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    assert!(
        plan.contains("? Existing/addresses: 1 object(s) (`X`) that the tenant already"),
        "{plan}"
    );
    assert!(!plan.contains("? DG-C/addresses:"), "{plan}");
}

/// Mutation review: a note names three objects and counts the rest.
#[test]
fn mut33_a_note_names_three_objects_and_counts_the_rest() {
    let base = Scratch::new("mut33-note-names");
    let sim = bare_tenant();
    for n in ["A1", "A2", "A3", "A4"] {
        let fqdn = format!("{}.example.com", n.to_lowercase());
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": n, "fqdn": fqdn}),
        );
    }
    let dir = written(
        &base,
        &config(&["A1", "A2", "A3", "A4"], ""),
        &opts(Some("Existing")),
    );
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    assert!(
        plan.contains("? Existing/addresses: 4 object(s) (`A1`, `A2`, `A3`, and 1 more) that"),
        "{plan}"
    );
}

fn groups(list: &[(&str, &[&str])]) -> String {
    let entries: String = list
        .iter()
        .map(|(name, members)| {
            let members: String = members
                .iter()
                .map(|m| format!("<member>{m}</member>"))
                .collect();
            format!("<entry name='{name}'><static>{members}</static></entry>")
        })
        .collect();
    format!("<address-group>{entries}</address-group>")
}

/// Fix pass (decision 1): what names an object a folder above holds
/// with other content, or in the partner collection, is held back with
/// it, and so is what names that write. `--override-inherited` creates
/// the object of other content and its referrers, not the partner clash.
#[test]
fn what_names_an_object_a_folder_above_holds_otherwise_is_held_back() {
    let base = Scratch::new("inherited33-held");
    let sim = tenant(true);
    let more = groups(&[
        ("G1", &["Y"]),
        ("G2", &["G1"]),
        ("G3", &["P"]),
        ("G4", &["Z"]),
    ]);
    let dir = written(
        &base,
        &config(&["Y", "P", "Z"], &more),
        &opts(Some("Existing")),
    );
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    for name in ["G1", "G2", "G3"] {
        assert!(
            !plan.contains(&format!("create Existing/address-groups/{name}\n")),
            "{plan}"
        );
    }
    assert!(
        plan.contains("create Existing/address-groups/G4\n"),
        "{plan}"
    );
    for line in [
        "? Existing/address-groups/G1: its `static` names `Y`, which a folder above holds \
             with other content; creating this would make it use the tenant's object, so this \
             create is not planned either\n",
        "? Existing/address-groups/G3: its `static` names `P`, which a folder above holds \
             as an object of address-groups; creating this would make it use the tenant's \
             object, so this create is not planned either\n",
    ] {
        assert!(plan.contains(line), "missing {line:?} in\n{plan}");
    }
    assert!(
        plan.lines().any(|l| l.starts_with(
            "? Existing/address-groups/G2: its `static` \
                names `G1`, which this plan does not create"
        )),
        "{plan}"
    );
    let limits = Limits {
        override_inherited: true,
        use_inherited: false,
        brief: false,
        folders: &[],
        exact_folders: false,
        ..plain()
    };
    let plan = import_of(&sim, &dir, Mode::DryRun, &limits);
    for name in ["G1", "G2"] {
        assert!(
            plan.contains(&format!("create Existing/address-groups/{name}\n")),
            "{plan}"
        );
    }
    assert!(plan.contains("create Existing/addresses/Y\n"), "{plan}");
    assert!(
        !plan.contains("create Existing/address-groups/G3\n"),
        "{plan}"
    );
    // `diff` lists what names the object before an import.
    let (_, text) = diff_of(&sim, &dir);
    assert!(
        text.contains(
            "  named by `Existing/address-groups/G1`, which an import holds back too unless \
                 --use-inherited is given\n"
        ),
        "{text}"
    );
}

/// Item 42: a settings object the tenant already lists in the folder,
/// defined in a folder above or in a snippet, is provided like a named
/// object.
mod settings42 {
    use super::*;

    /// One device group whose template gives a login banner setting.
    fn banner(message: &str) -> Element {
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry></device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 <motd-and-banner><motd-enable>yes</motd-enable><message>{message}</message>\
                 </motd-and-banner></system></deviceconfig></entry></devices></config>\
                 </entry></template></entry></devices></config>"
        ))
        .unwrap()
    }

    fn seed(sim: &Sim, folder: &str, message: &str) {
        sim.seed(
            "motd-banner-settings",
            Home::folder(folder),
            &json!({"motd_and_banner": {"message": message, "motd_enable": true}}),
        );
    }

    fn posts(sim: &Sim) -> usize {
        let written = sim.written();
        written
            .iter()
            .filter(|w| format!("{w:?}").contains("motd-banner-settings"))
            .count()
    }

    #[test]
    fn a_settings_object_a_folder_above_provides_is_not_created() {
        let base = Scratch::new("settings42-same");
        let sim = bare_tenant();
        seed(&sim, "ngfw-shared", "hello");
        let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
        let (_, text) = diff_of(&sim, &dir);
        assert!(
            text.contains(
                "= Existing/motd-banner-settings/settings: already provided by folder \
                     `ngfw-shared` with the same content\n"
            ),
            "{text}"
        );
        assert!(!text.contains("D Existing/motd-banner-settings"), "{text}");
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            !plan.contains("create Existing/motd-banner-settings"),
            "{plan}"
        );
        import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
        assert_eq!(posts(&sim), 0);
    }

    #[test]
    fn a_settings_object_of_other_content_is_created_only_with_the_override_flag() {
        let base = Scratch::new("settings42-other");
        let sim = bare_tenant();
        seed(&sim, "ngfw-shared", "other");
        let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
        let (same, text) = diff_of(&sim, &dir);
        assert!(!same, "{text}");
        assert!(
            text.contains(
                "~ Existing/motd-banner-settings/settings: folder `ngfw-shared` has this \
                     object with other content"
            ),
            "{text}"
        );
        assert!(text.contains("-  message: hello"), "{text}");
        assert!(text.contains("+  message: other"), "{text}");
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            !plan.contains("create Existing/motd-banner-settings"),
            "{plan}"
        );
        assert!(plan.contains("Existing/motd-banner-settings"), "{plan}");
        let used = Limits {
            use_inherited: true,
            brief: false,
            folders: &[],
            exact_folders: false,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &used);
        assert!(
            !plan.contains("create Existing/motd-banner-settings"),
            "{plan}"
        );
        let over = Limits {
            override_inherited: true,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &over);
        assert!(
            plan.contains("create Existing/motd-banner-settings"),
            "{plan}"
        );
        import_of(&sim, &dir, Mode::Apply(Consent::Yes), &over);
        assert_eq!(posts(&sim), 1);
    }

    /// Two folders above give a settings object and only one has the
    /// converted content: which one is in effect was never seen, so the
    /// converted object is not called the same.
    #[test]
    fn two_settings_objects_above_of_which_one_differs_are_other_content() {
        let base = Scratch::new("settings42-two");
        let sim = bare_tenant();
        seed(&sim, "All", "hello");
        seed(&sim, "ngfw-shared", "other");
        let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
        let (_, text) = diff_of(&sim, &dir);
        assert!(!text.contains("= Existing/motd-banner-settings"), "{text}");
        assert!(
            text.contains("~ Existing/motd-banner-settings/settings"),
            "{text}"
        );
        assert!(text.contains("+  message: other"), "{text}");
        let sim = bare_tenant();
        seed(&sim, "All", "other");
        seed(&sim, "ngfw-shared", "hello");
        let (_, text) = diff_of(&sim, &dir);
        assert!(!text.contains("= Existing/motd-banner-settings"), "{text}");
        assert!(text.contains("+  message: other"), "{text}");
    }

    #[test]
    fn a_folder_without_a_settings_object_above_still_gets_the_create() {
        let base = Scratch::new("settings42-none");
        let sim = bare_tenant();
        let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            plan.contains("create Existing/motd-banner-settings"),
            "{plan}"
        );
    }
}

mod rev42_bugs {
    use super::*;

    fn banner_in(groups: &str, message: &str) -> Element {
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 {groups}</device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 <motd-and-banner><motd-enable>yes</motd-enable><message>{message}</message>\
                 </motd-and-banner></system></deviceconfig></entry></devices></config>\
                 </entry></template></entry></devices></config>"
        ))
        .unwrap()
    }

    fn banner(message: &str) -> Element {
        banner_in(
            "<entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry>",
            message,
        )
    }

    fn seed(sim: &Sim, home: Home, message: &str) {
        sim.seed(
            "motd-banner-settings",
            home,
            &json!({"motd_and_banner": {"message": message, "motd_enable": true}}),
        );
    }

    /// Two folders above give the same settings object as the converted
    /// one. The `=` line accounts for both, so the comparison is clean,
    /// as it is for a named object a folder above provides alone.
    #[test]
    fn rev42_bug_two_equal_settings_objects_above_are_no_difference() {
        let base = Scratch::new("rev42-bug-two-equal");
        let sim = bare_tenant();
        seed(&sim, Home::folder("All"), "hello");
        seed(&sim, Home::folder("ngfw-shared"), "hello");
        let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
        let (same, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(
            text.contains("= Existing/motd-banner-settings/settings: already provided"),
            "{text}"
        );
        assert!(
            !text.contains("? Existing/motd-banner-settings"),
            "a provider is counted again as an object only the tenant holds:\n{text}"
        );
        assert!(same, "{text}");
    }

    /// The decryption settings were never written until item 61. Since
    /// then `--override-inherited` creates the converted settings over
    /// the ones the folder inherits, and without the flag the plan
    /// notes them and creates nothing.
    #[test]
    fn rev42_bug_a_never_written_settings_object_is_not_promised_a_create() {
        let base = Scratch::new("rev42-bug-never-written");
        let sim = bare_tenant();
        sim.seed(
            "ssl-decryption-settings",
            Home::folder("ngfw-shared"),
            &json!({"ssl_decrypt": {"root_ca_exclude_list": ["CA-Y"]}}),
        );
        let root = xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><ssl-decrypt><root-ca-exclude-list><member>CA-X</member>\
                 </root-ca-exclude-list></ssl-decrypt></entry></device-group>\
                 </entry></devices></config>",
        )
        .unwrap();
        let dir = written(&base, &root, &opts(Some("Existing")));
        let over = Limits {
            override_inherited: true,
            ..plain()
        };
        let with_flag = import_of(&sim, &dir, Mode::DryRun, &over);
        assert!(
            with_flag.contains("create Existing/ssl-decryption-settings"),
            "{with_flag}"
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            !plan.contains("create Existing/ssl-decryption-settings"),
            "{plan}"
        );
        assert!(
            plan.lines()
                .any(|l| l.starts_with("? Existing/ssl-decryption-settings")),
            "no note:\n{plan}"
        );
    }

    /// Own decryption settings take the place of the inherited ones as a
    /// whole (seen live for item 61), so a plan that creates converted
    /// settings with `--override-inherited` must show the settings the
    /// folder loses, as the note without the flag does.
    #[test]
    fn rev61_sec_an_override_of_decryption_settings_shows_what_it_replaces() {
        let base = Scratch::new("rev61-sec-override");
        let sim = bare_tenant();
        sim.seed(
            "ssl-decryption-settings",
            Home::folder("ngfw-shared"),
            &json!({"ssl_decrypt": {"root_ca_exclude_list": ["CA-Y"],
                        "forward_trust_certificate": {"rsa": "Trusted-CA"}}}),
        );
        let root = xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><ssl-decrypt><root-ca-exclude-list><member>CA-X</member>\
                 </root-ca-exclude-list></ssl-decrypt></entry></device-group>\
                 </entry></devices></config>",
        )
        .unwrap();
        let dir = written(&base, &root, &opts(Some("Existing")));
        let over = Limits {
            override_inherited: true,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &over);
        assert!(
            plan.contains("create Existing/ssl-decryption-settings"),
            "{plan}"
        );
        assert!(
            plan.contains("Trusted-CA") && plan.contains("CA-Y"),
            "the plan does not show the inherited settings the create replaces:\n{plan}"
        );
    }

    /// Two equal providers, a folder's first and a predefined snippet's
    /// second: the content of the snippet's can change with content
    /// updates, and the note and the `=` line must say so whichever is
    /// listed first.
    #[test]
    fn rev42_bug_a_predefined_provider_listed_second_is_still_marked() {
        let base = Scratch::new("rev42-bug-locked-second");
        let sim = bare_tenant();
        sim.add_predefined_snippet("default");
        sim.attach("ngfw-shared", "default");
        seed(&sim, Home::folder("All"), "hello");
        seed(&sim, Home::snippet("default"), "hello");
        let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        let line = plan
            .lines()
            .find(|l| l.starts_with("? Existing/motd-banner-settings:"))
            .unwrap_or_else(|| panic!("no note:\n{plan}"));
        assert!(
            line.contains("(predefined; it can change with content updates)"),
            "{line}"
        );
    }
}

mod rev42_sec {
    use super::*;

    fn banner(message: &str) -> Element {
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry></device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 <motd-and-banner><motd-enable>yes</motd-enable><message>{message}</message>\
                 </motd-and-banner></system></deviceconfig></entry></devices></config>\
                 </entry></template></entry></devices></config>"
        ))
        .unwrap()
    }

    fn seed(sim: &Sim, home: Home, message: &str) {
        sim.seed(
            "motd-banner-settings",
            home,
            &json!({"motd_and_banner": {"message": message, "motd_enable": true}}),
        );
    }

    /// Nothing names a settings object, so no write of the plan carries
    /// the per-write note of `--use-inherited` that shows the tenant's
    /// content. The plan of a `~` settings object must itself say where
    /// the tenant's object comes from and what differs: before item 42
    /// the converted settings were created, and now the folder keeps
    /// the tenant's (another DNS or NTP server, another banner) and the
    /// plan that is confirmed shows neither the provider nor a value.
    #[test]
    fn rev42_sec_the_plan_shows_the_inherited_settings_that_stay_in_effect() {
        let base = Scratch::new("rev42-sec-plan-diff");
        let sim = bare_tenant();
        seed(&sim, Home::folder("ngfw-shared"), "other");
        let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
        for limits in [
            plain(),
            Limits {
                use_inherited: true,
                brief: false,
                folders: &[],
                exact_folders: false,
                ..plain()
            },
        ] {
            let plan = import_of(&sim, &dir, Mode::DryRun, &limits);
            assert!(
                !plan.contains("create Existing/motd-banner-settings"),
                "{plan}"
            );
            assert!(
                plan.lines()
                    .any(|l| l.contains("motd-banner-settings") && l.contains("`ngfw-shared`")),
                "the plan does not say which folder or snippet the settings come from\n{plan}"
            );
            assert!(
                plan.contains("message: other"),
                "the plan does not show the settings that stay in effect\n{plan}"
            );
        }
    }

    /// Two settings objects are listed from above with the converted
    /// content, one from a folder and one from a predefined snippet.
    /// Which is in effect was never seen, and the predefined one can
    /// change with content updates, so the `=` line and the plan note
    /// must say so whichever of the two the listing gives first.
    #[test]
    fn rev42_sec_a_predefined_snippet_among_the_same_settings_is_said() {
        for (n, snippet_at, folder_at) in [(0, "ngfw-shared", "All"), (1, "All", "ngfw-shared")] {
            let base = Scratch::new(&format!("rev42-sec-locked-{n}"));
            let sim = bare_tenant();
            sim.add_predefined_snippet("pre");
            sim.attach(snippet_at, "pre");
            seed(&sim, Home::snippet("pre"), "hello");
            seed(&sim, Home::folder(folder_at), "hello");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let (_, text) = diff_of(&sim, &dir);
            let line = text
                .lines()
                .find(|l| l.starts_with("= Existing/motd-banner-settings/settings"))
                .unwrap_or_else(|| panic!("case {n}: no = line\n{text}"));
            assert!(
                line.contains("content updates"),
                "case {n}: the = line hides the predefined snippet\n{text}"
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(
                !plan.contains("create Existing/motd-banner-settings"),
                "case {n}\n{plan}"
            );
            assert!(
                plan.contains("content updates"),
                "case {n}: the plan hides the predefined snippet\n{plan}"
            );
        }
    }

    /// The same with other content in both: the line and the note name
    /// only the first provider that differs, so a predefined snippet
    /// behind a folder's object is not mentioned.
    #[test]
    fn rev42_sec_a_predefined_snippet_among_the_other_settings_is_said() {
        for (n, snippet_at, folder_at) in [(0, "ngfw-shared", "All"), (1, "All", "ngfw-shared")] {
            let base = Scratch::new(&format!("rev42-sec-locked-other-{n}"));
            let sim = bare_tenant();
            sim.add_predefined_snippet("pre");
            sim.attach(snippet_at, "pre");
            seed(&sim, Home::snippet("pre"), "shipped");
            seed(&sim, Home::folder(folder_at), "other");
            let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
            let (_, text) = diff_of(&sim, &dir);
            assert!(
                text.contains("~ Existing/motd-banner-settings/settings"),
                "case {n}\n{text}"
            );
            assert!(
                text.contains("content updates"),
                "case {n}: the ~ line hides the predefined snippet\n{text}"
            );
            let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
            assert!(
                plan.contains("content updates"),
                "case {n}: the plan hides the predefined snippet\n{plan}"
            );
        }
    }
}

/// Mutation review of item 42 (settings objects a folder above or a
/// snippet provides).
mod rev42_mut {
    use super::*;

    /// One device group whose template gives `system` settings.
    fn system(inner: &str) -> Element {
        xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry></device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 {inner}</system></deviceconfig></entry></devices></config>\
                 </entry></template></entry></devices></config>"
        ))
        .unwrap()
    }

    fn banner(message: &str) -> Element {
        system(&format!(
            "<motd-and-banner><motd-enable>yes</motd-enable><message>{message}</message>\
                 </motd-and-banner>"
        ))
    }

    fn update_server() -> Element {
        system("<update-server>updates.example.com</update-server>")
    }

    fn seed_banner(sim: &Sim, home: Home, message: &str) {
        sim.seed(
            "motd-banner-settings",
            home,
            &json!({"motd_and_banner": {"message": message, "motd_enable": true}}),
        );
    }

    /// Service settings as the converted config has them, with a proxy
    /// password when `secret` is set.
    fn seed_services(sim: &Sim, folder: &str, secret: bool) {
        let mut services = json!({"update_server": "updates.example.com"});
        if secret {
            services.as_object_mut().unwrap().insert(
                "secure_proxy_password".to_string(),
                json!("example-secret-value"),
            );
        }
        sim.seed(
            "service-settings",
            Home::folder(folder),
            &json!({"services": (services)}),
        );
    }

    /// Neither a `=` nor a `~` line, and the create stays planned.
    fn assert_not_provided(sim: &Sim, dir: &std::path::Path) {
        // Changed by the second review of item 42: settings above with a
        // secret are never the same content, and the create that would
        // take their place is not planned without `--override-inherited`
        // (it was planned without a note).
        let (_, text) = diff_of(sim, dir);
        assert!(!text.contains("= Existing/service-settings"), "{text}");
        assert!(text.contains("~ Existing/service-settings"), "{text}");
        assert!(!text.contains("example-secret-value"), "{text}");
        let plan = import_of(sim, dir, Mode::DryRun, &plain());
        assert!(!plan.contains("create Existing/service-settings"), "{plan}");
        assert!(!plan.contains("example-secret-value"), "{plan}");
        assert!(
            plan.contains("? Existing/service-settings: the tenant gives this folder"),
            "{plan}"
        );
    }

    /// The control of the three secret tests: without a secret the
    /// settings object above provides the converted one.
    #[test]
    fn rev42_mut_service_settings_without_a_secret_above_are_provided() {
        let base = Scratch::new("rev42-mut-services-plain");
        let sim = bare_tenant();
        seed_services(&sim, "ngfw-shared", false);
        let dir = written(&base, &update_server(), &opts(Some("Existing")));
        let (_, text) = diff_of(&sim, &dir);
        assert!(
            text.contains(
                "= Existing/service-settings/settings: already provided by folder \
                     `ngfw-shared` with the same content\n"
            ),
            "{text}"
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(!plan.contains("create Existing/service-settings"), "{plan}");
    }

    /// A settings object above that holds a secret provides nothing: a
    /// snapshot cannot say what its content is.
    #[test]
    fn rev42_mut_a_settings_object_above_with_a_secret_provides_nothing() {
        let base = Scratch::new("rev42-mut-services-secret");
        let sim = bare_tenant();
        seed_services(&sim, "ngfw-shared", true);
        let dir = written(&base, &update_server(), &opts(Some("Existing")));
        assert_not_provided(&sim, &dir);
    }

    /// Of two settings objects above, a secret in either one is enough.
    #[test]
    fn rev42_mut_a_secret_in_any_of_two_settings_objects_above_provides_nothing() {
        let base = Scratch::new("rev42-mut-services-two");
        let dir = written(&base, &update_server(), &opts(Some("Existing")));
        let sim = bare_tenant();
        seed_services(&sim, "All", false);
        seed_services(&sim, "ngfw-shared", true);
        assert_not_provided(&sim, &dir);
        let sim = bare_tenant();
        seed_services(&sim, "All", true);
        seed_services(&sim, "ngfw-shared", false);
        assert_not_provided(&sim, &dir);
    }

    /// When more than one settings object above differs, the first of
    /// the listing is the one shown.
    #[test]
    fn rev42_mut_the_first_of_two_differing_settings_objects_is_shown() {
        let base = Scratch::new("rev42-mut-first-differing");
        let sim = bare_tenant();
        seed_banner(&sim, Home::folder("All"), "one");
        seed_banner(&sim, Home::folder("ngfw-shared"), "two");
        let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
        let (_, text) = diff_of(&sim, &dir);
        assert!(
            text.contains(
                "~ Existing/motd-banner-settings/settings: folder `All` has this object \
                     with other content"
            ),
            "{text}"
        );
        assert!(text.contains("+  message: one"), "{text}");
        assert!(!text.contains("message: two"), "{text}");
    }

    /// Every settings object above is compared, not the first two: the
    /// third one is the only one that differs here.
    #[test]
    fn rev42_mut_a_third_settings_object_above_that_differs_is_other_content() {
        let base = Scratch::new("rev42-mut-third");
        let sim = bare_tenant();
        sim.add_snippet("extra");
        sim.attach("ngfw-shared", "extra");
        seed_banner(&sim, Home::folder("All"), "hello");
        seed_banner(&sim, Home::folder("ngfw-shared"), "hello");
        seed_banner(&sim, Home::snippet("extra"), "other");
        let dir = written(&base, &banner("hello"), &opts(Some("Existing")));
        let (same, text) = diff_of(&sim, &dir);
        assert!(!same, "{text}");
        assert!(!text.contains("= Existing/motd-banner-settings"), "{text}");
        assert!(
            text.contains(
                "~ Existing/motd-banner-settings/settings: snippet `extra` has this \
                     object with other content"
            ),
            "{text}"
        );
        assert!(text.contains("+  message: other"), "{text}");
    }

    /// Only a settings object is compared with every object above. A
    /// named object keeps the rule of item 33: the first object of its
    /// name in the listing decides.
    #[test]
    fn rev42_mut_a_named_object_is_still_compared_with_the_first_one_above() {
        let base = Scratch::new("rev42-mut-named");
        let sim = bare_tenant();
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "X", "fqdn": "x.example.com"}),
        );
        sim.seed(
            "addresses",
            Home::folder("ngfw-shared"),
            &json!({"name": "X", "fqdn": "other.example.com"}),
        );
        let dir = written(&base, &config(&["X"], ""), &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(
            text.contains(
                "= Existing/addresses/X: already provided by folder `All` with the same \
                     content\n"
            ),
            "{text}"
        );
        assert!(!text.contains("~ Existing/addresses/X"), "{text}");
    }
}

/// Item 45: what an import of a converted snapshot reads of the tenant.
mod narrow45 {
    use super::*;

    /// A tenant with a folder below the converted one, a snippet
    /// attached above it, and the converted rule `R` in that snippet.
    fn tenant() -> Sim {
        let sim = Sim::new(&[
            ("All", ""),
            ("ngfw-shared", "All"),
            ("Existing", "ngfw-shared"),
            ("Below", "Existing"),
        ]);
        sim.add_snippet("shared-rules");
        sim.attach("ngfw-shared", "shared-rules");
        sim.seed(
            "security-rules",
            Home::snippet("shared-rules"),
            &json!({"name": "R", "action": "allow", "from": ["any"], "to": ["any"],
                        "source": ["any"], "destination": ["any"], "application": ["any"],
                        "service": ["any"]}),
        );
        sim.seed(
            "addresses",
            Home::folder("Below"),
            &json!({"name": "X", "fqdn": "below.example.com"}),
        );
        sim.know(["X", "Y", "Z", "P", "G"].map(str::to_string));
        sim
    }

    fn query(url: &str, key: &str) -> Option<String> {
        let (_, query) = url.split_once('?')?;
        let value = query
            .split('&')
            .find_map(|p| p.strip_prefix(&format!("{key}=")))?;
        Some(value.replace("%20", " "))
    }

    #[test]
    fn a_converted_import_reads_its_folders_the_rules_of_snippets_and_the_setup_api() {
        let base = Scratch::new("narrow45");
        let sim = tenant();
        let dir = written(&base, &full(), &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        let asked = sim.asked();
        // The folder below the converted one is not read.
        let folders: BTreeSet<String> = asked.iter().filter_map(|u| query(u, "folder")).collect();
        assert!(folders.contains("Existing"), "{folders:?}");
        assert!(!folders.contains("Below"), "{folders:?}");
        // Of a snippet only the rule collections are read.
        let of_snippets: Vec<&String> = asked
            .iter()
            .filter(|u| query(u, "snippet").is_some())
            // The one request for the size of the predefined catalog.
            .filter(|u| query(u, "snippet").as_deref() != Some("predefined-snippet"))
            .collect();
        assert!(!of_snippets.is_empty());
        for url in &of_snippets {
            assert!(url.contains("-rules") || url.contains("_rules"), "{url}");
        }
        assert!(
            of_snippets.len() <= 10,
            "{} snippet listings",
            of_snippets.len()
        );
        // No tenant-level API but setup (and the subscription).
        for url in &asked {
            let tenant_level = !url.contains("/config/");
            assert!(
                !tenant_level || url.contains("/subscription/"),
                "a tenant-level API the snapshot does not hold was read: {url}"
            );
        }
        // The snippet's rule is still found, so `R` is not created.
        assert!(!plan.contains("create Existing/security-rules/R"), "{plan}");
        assert!(plan.contains("create Existing/addresses/Z"), "{plan}");
    }
}

/// Mutation review of item 45.
mod rev45_mut {
    use super::*;
    use crate::client::{self, Rulebase};

    /// `diff::rule_provider` looks for a converted rule in the snippet
    /// rules of every rulebase, so a converted import reads the rules
    /// of a snippet for each of the ten rulebase paths, once each, and
    /// not the security rules alone.
    #[test]
    fn rev45_mut_a_converted_import_reads_the_snippet_rules_of_every_rulebase() {
        let base = Scratch::new("rev45-mut-rulebases");
        let sim = Sim::new(&[
            ("All", ""),
            ("ngfw-shared", "All"),
            ("Existing", "ngfw-shared"),
        ]);
        sim.add_snippet("shared-rules");
        sim.attach("ngfw-shared", "shared-rules");
        sim.know(["X", "Y", "Z", "P", "G"].map(str::to_string));
        let dir = written(&base, &full(), &opts(Some("Existing")));
        import_of(&sim, &dir, Mode::DryRun, &plain());
        let of_snippet: Vec<String> = sim
            .asked()
            .into_iter()
            .filter(|url| url.contains("snippet=shared-rules"))
            .collect();
        let rulebases: Vec<&client::Collection> = client::default_collections()
            .filter(|c| c.rulebase() == Some(Rulebase::Pre))
            .collect();
        assert_eq!(rulebases.len(), 10);
        for c in &rulebases {
            let path = format!("/config/{}?", c.path.trim_start_matches("/config/"));
            let asked = of_snippet.iter().filter(|url| url.contains(&path)).count();
            assert_eq!(asked, 1, "{}: {of_snippet:#?}", c.name);
        }
        assert_eq!(of_snippet.len(), 10, "{of_snippet:#?}");
    }
}

// Second security review of the fix pass of item 42 (2026-12-23). Goes into
// `mod inherited33` of src/panorama.rs, right after `mod rev42_mut`.
mod rev2_sec {
    use super::*;

    /// One device group whose template sets the update server.
    fn update_server() -> Element {
        xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry></device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 <update-server>updates.example.com</update-server></system></deviceconfig>\
                 </entry></devices></config></entry></template></entry></devices></config>",
        )
        .unwrap()
    }

    /// The folder above gives the converted folder service settings that
    /// hold a proxy password, so their content cannot be compared and
    /// `provider` answers nothing. The converted settings object is then
    /// planned as an ordinary create in the folder, where it takes the
    /// place of the inherited one (proxy password included), and the plan
    /// says nothing about the settings the folder inherits today: no note
    /// names the provider, as the notes of item 42 do for every settings
    /// object without a secret.
    #[test]
    fn rev2_sec_a_settings_create_over_inherited_settings_with_a_secret_is_noted() {
        let base = Scratch::new("rev2-sec-settings-secret");
        let sim = bare_tenant();
        sim.seed(
            "service-settings",
            Home::folder("ngfw-shared"),
            &json!({"services": {"update_server": "updates.example.com",
                                     "secure_proxy_password": "example-secret-value"}}),
        );
        let dir = written(&base, &update_server(), &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(!plan.contains("example-secret-value"), "{plan}");
        let created = plan.contains("create Existing/service-settings");
        let noted = plan.lines().any(|l| {
            l.starts_with("? ")
                && l.contains("Existing/service-settings")
                && l.contains("ngfw-shared")
        });
        assert!(
            !created || noted,
            "the create over the inherited settings is planned without a note:\n{plan}"
        );
    }
}

// Third security review (fix pass of item 42, 2026-12-23). Goes into
// `mod inherited33` of src/panorama.rs, right after its `mod rev2_sec`.
mod rev3_sec {
    use super::*;

    /// One device group whose template sets the update server.
    fn update_server() -> Element {
        xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><reference-templates><member>T</member>\
                 </reference-templates></entry></device-group><template><entry name='T'>\
                 <config><devices><entry name='localhost.localdomain'><deviceconfig><system>\
                 <update-server>updates.example.com</update-server></system></deviceconfig>\
                 </entry></devices></config></entry></template></entry></devices></config>",
        )
        .unwrap()
    }

    /// Since the second review of item 42 a settings object over
    /// inherited settings that hold a secret is not created without
    /// `--override-inherited`, and the note shows the tenant's settings
    /// with the placeholder. With the flag the create is planned and
    /// that note is gone: the plan is the one line of the create, and
    /// nothing says that the folder inherits a settings object today,
    /// where it comes from, or that it holds a secret (a proxy
    /// password) that the converted settings object does not carry. A
    /// rule that `--override-inherited` creates over a provided rule
    /// gets such a note; a settings object that takes the place of the
    /// inherited one needs one at least when a secret goes with it. The
    /// flag is given for the whole import, so it is no consent to this
    /// one object.
    #[test]
    fn rev3_sec_an_override_of_inherited_settings_with_a_secret_says_so() {
        let base = Scratch::new("rev3-sec-settings-secret-override");
        let sim = bare_tenant();
        sim.seed(
            "service-settings",
            Home::folder("ngfw-shared"),
            &json!({"services": {"update_server": "updates.example.com",
                                     "secure_proxy_password": "example-secret-value"}}),
        );
        let dir = written(&base, &update_server(), &opts(Some("Existing")));
        let limits = Limits {
            override_inherited: true,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &limits);
        assert!(!plan.contains("example-secret-value"), "{plan}");
        // The setup: the flag plans the create.
        assert!(plan.contains("create Existing/service-settings"), "{plan}");
        let noted = plan.lines().any(|l| {
            (l.starts_with("? ") || l.starts_with("note:"))
                && l.contains("Existing/service-settings")
                && l.contains("ngfw-shared")
        });
        assert!(
            noted,
            "the create takes the place of inherited settings that hold a secret, and the \
                 plan does not say so:\n{plan}"
        );
    }
}

/// Item 47: a converted pre rule that a folder above already holds in
/// the tenant is provided, as one a snippet holds is.
mod above47 {
    use super::*;

    fn rule(name: &str, action: &str) -> Value {
        json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": ["any"], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
    }

    /// `All` holds the given pre rules, in that order.
    fn tenant(rules: &[(&str, &str)]) -> Sim {
        let sim = bare_tenant();
        for (name, action) in rules {
            sim.seed("security-rules", Home::folder("All"), &rule(name, action));
        }
        sim
    }

    fn converted(base: &Scratch, rules: &[(&str, &str)]) -> std::path::PathBuf {
        written(
            base,
            &config(&[], &rules_xml(rules)),
            &opts(Some("Existing")),
        )
    }

    fn diff_text(sim: &Sim, dir: &std::path::Path) -> String {
        diff_in(sim, dir, &["Existing".to_string()]).1
    }

    fn plan(sim: &Sim, dir: &std::path::Path) -> String {
        import_of(sim, dir, Mode::DryRun, &plain())
    }

    #[test]
    fn a_rule_a_folder_above_holds_is_provided_and_not_created() {
        let base = Scratch::new("above47-same");
        let sim = tenant(&[("S", "allow"), ("T", "allow")]);
        let dir = converted(&base, &[("S", "allow"), ("T", "deny"), ("N", "allow")]);
        let text = diff_text(&sim, &dir);
        assert!(
            text.contains(
                "= Existing/security-rules/S: already provided by folder `All` with the same \
                     content\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "~ Existing/security-rules/T: folder `All` has a rule of this name with other \
                     content, which the tenant evaluates above this folder's own rules"
            ),
            "{text}"
        );
        assert!(text.contains("-action: deny"), "{text}");
        assert!(text.contains("D Existing/security-rules/N"), "{text}");
        assert!(!text.contains("D Existing/security-rules/S"), "{text}");
        assert!(!text.contains("D Existing/security-rules/T"), "{text}");

        let dry = plan(&sim, &dir);
        assert!(dry.contains("create Existing/security-rules/N"), "{dry}");
        assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");
        assert!(!dry.contains("create Existing/security-rules/T"), "{dry}");
        assert!(
            dry.contains(
                "? Existing/security-rules: 1 object(s) (`S`) that a folder above already \
                     holds with the same content, above this folder's own rules and in the same \
                     order, so the tenant already evaluates them there; not created\n"
            ),
            "{dry}"
        );
        assert!(
            dry.contains(
                "? Existing/security-rules: the rule `T`, which folder `All` holds with other \
                     content; the tenant evaluates that rule above this folder's own rules, and \
                     the converted rule is not created, so its policy is not in the tenant \
                     (--override-inherited creates it in this folder, below that rule, which \
                     still matches first;"
            ),
            "{dry}"
        );
        assert!(dry.contains("-action: deny"), "{dry}");
        assert!(dry.contains("+action: allow"), "{dry}");
        let overriding = Limits {
            override_inherited: true,
            ..plain()
        };
        let dry = import_of(&sim, &dir, Mode::DryRun, &overriding);
        assert!(dry.contains("create Existing/security-rules/T"), "{dry}");
        assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");

        import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
        let created: Vec<String> = sim
            .written()
            .iter()
            .filter(|w| w.url.contains("/security-rules"))
            .filter_map(|w| w.body.as_ref()?["name"].as_str().map(str::to_string))
            .collect();
        assert_eq!(created, ["N"]);
    }

    /// A rule is skipped only when every rule above it in the converted
    /// folder is one the folders above hold too, with the same content:
    /// otherwise the tenant would evaluate it above a rule that Panorama
    /// evaluated first.
    #[test]
    fn a_rule_below_one_the_tenant_lacks_is_created() {
        let base = Scratch::new("above47-prefix");
        let sim = tenant(&[("S", "allow")]);
        let dir = converted(&base, &[("N", "deny"), ("S", "allow")]);
        let text = diff_text(&sim, &dir);
        assert!(!text.contains("= Existing/security-rules/S"), "{text}");
        assert!(text.contains("D Existing/security-rules/S"), "{text}");
        let dry = plan(&sim, &dir);
        assert!(dry.contains("create Existing/security-rules/N"), "{dry}");
        assert!(dry.contains("create Existing/security-rules/S"), "{dry}");
        // The same below a rule the folder above holds with other content.
        let sim = tenant(&[("N", "allow"), ("S", "allow")]);
        let dry = plan(&sim, &dir);
        assert!(!dry.contains("create Existing/security-rules/N"), "{dry}");
        assert!(dry.contains("create Existing/security-rules/S"), "{dry}");
    }

    /// The folders above hold both rules in the other order: the first
    /// converted rule is provided, and the second, which the tenant
    /// evaluates above it, is not.
    #[test]
    fn rules_the_tenant_holds_in_another_order_are_not_all_provided() {
        let base = Scratch::new("above47-order");
        let sim = tenant(&[("B", "deny"), ("A", "allow")]);
        let dir = converted(&base, &[("A", "allow"), ("B", "deny")]);
        let text = diff_text(&sim, &dir);
        assert!(text.contains("= Existing/security-rules/A"), "{text}");
        assert!(!text.contains("= Existing/security-rules/B"), "{text}");
        let dry = plan(&sim, &dir);
        assert!(!dry.contains("create Existing/security-rules/A"), "{dry}");
        assert!(dry.contains("create Existing/security-rules/B"), "{dry}");
        // In the same order both are provided.
        let sim = tenant(&[("A", "allow"), ("B", "deny")]);
        let dry = plan(&sim, &dir);
        assert!(!dry.contains("create Existing/security-rules/A"), "{dry}");
        assert!(!dry.contains("create Existing/security-rules/B"), "{dry}");
    }

    /// A post rule of a folder above is evaluated below the folder's own
    /// post rules, and how a post listing orders them was never seen, so
    /// a post rule is created as before.
    #[test]
    fn a_post_rule_a_folder_above_holds_is_still_created() {
        let base = Scratch::new("above47-post");
        let sim = bare_tenant();
        sim.seed(
            "security-rules-post",
            Home::folder("All"),
            &rule("P", "deny"),
        );
        let post = rules_xml(&[("P", "deny")]).replace("pre-rulebase", "post-rulebase");
        let dir = written(&base, &config(&[], &post), &opts(Some("Existing")));
        let text = diff_text(&sim, &dir);
        assert!(!text.contains("= Existing/security-rules-post/P"), "{text}");
        let dry = plan(&sim, &dir);
        assert!(
            dry.contains("create Existing/security-rules-post/P"),
            "{dry}"
        );
    }

    /// The marker of a snippet has the name of its snippet and is no
    /// rule: a converted rule of that name is created.
    #[test]
    fn a_snippet_marker_of_the_rules_name_is_no_rule_above() {
        let base = Scratch::new("above47-marker");
        let sim = bare_tenant();
        sim.add_snippet("S");
        sim.attach("All", "S");
        let dir = converted(&base, &[("S", "allow")]);
        let text = diff_text(&sim, &dir);
        assert!(!text.contains("= Existing/security-rules/S"), "{text}");
        assert!(!text.contains("~ Existing/security-rules/S"), "{text}");
        let dry = plan(&sim, &dir);
        assert!(dry.contains("create Existing/security-rules/S"), "{dry}");
    }

    /// A folder the tenant lacks is below the folder its parent is in
    /// the tenant: that folder's own rules are above it too.
    #[test]
    fn the_rules_of_the_folder_above_a_new_folder_are_above_it() {
        let base = Scratch::new("above47-new");
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
        sim.seed(
            "security-rules",
            Home::folder("ngfw-shared"),
            &rule("S", "allow"),
        );
        let dir = converted(&base, &[("S", "allow"), ("N", "deny")]);
        let dry = plan(&sim, &dir);
        assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");
        assert!(dry.contains("create Existing/security-rules/N"), "{dry}");
    }

    /// The tenant's own rule of the folder itself is the same rule, and
    /// no rule above: it is compared as any object the folder holds.
    #[test]
    fn the_folders_own_rule_is_no_rule_above() {
        let base = Scratch::new("above47-own");
        let sim = bare_tenant();
        sim.seed(
            "security-rules",
            Home::folder("Existing"),
            &rule("S", "allow"),
        );
        let dir = converted(&base, &[("S", "allow")]);
        let text = diff_text(&sim, &dir);
        assert!(
            !text.contains("Existing/security-rules/S: already provided"),
            "{text}"
        );
        let dry = plan(&sim, &dir);
        assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");
    }
}

/// Security review of item 47 (a converted pre rule that a folder above
/// already holds is provided). Every test here fails on the reviewed
/// tree; none was fixed.
mod rev47_sec {
    use super::*;

    fn rule_on(name: &str, action: &str, source: &str) -> Value {
        json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": [source], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
    }

    fn rule_xml(name: &str, action: &str, source: &str) -> String {
        format!(
            "<entry name='{name}'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>{source}</member></source><destination><member>\
                 any</member></destination><application><member>any</member></application>\
                 <service><member>any</member></service><action>{action}</action></entry>"
        )
    }

    fn pre(entries: &str) -> String {
        format!("<pre-rulebase><security><rules>{entries}</rules></security></pre-rulebase>")
    }

    /// The `?` lines of a plan that name both the rule and the object.
    fn says(plan: &str, rule: &str, object: &str) -> bool {
        plan.lines().any(|l| {
            l.starts_with("? ")
                && (l.contains(&format!("`{rule}`")) || l.contains(&format!("/{rule}:")))
                && l.contains(&format!("`{object}`"))
        })
    }

    /// The device group defines its own address `web` (web.example.com)
    /// and the rule `S`, deny from `web`.
    fn converted_with_its_own_web(base: &Scratch) -> std::path::PathBuf {
        let xml = pre(&(rule_xml("S", "deny", "web") + &rule_xml("N", "allow", "any")));
        written(base, &config(&["web"], &xml), &opts(Some("Existing")))
    }

    /// Finding 1 (new with item 47 for folder rules). `All` holds the
    /// rule `S` (deny from `web`) and an address `web` with OTHER content
    /// than the device group's own `web`. The two rules are equal as
    /// text, so `S` is called "the same content ... the tenant already
    /// evaluates them there" and goes to the quiet notes. But the
    /// converted `web` is not created (other content above), so the
    /// tenant's `S` denies old.example.com and nothing denies
    /// web.example.com, which Panorama denied. Before item 47 the plan
    /// held `S` back with a note of its own that named `web` (item 33,
    /// `Dependent::shadowed`); now no line connects the rule with the
    /// object, and the note about `web` says that what names it "is held
    /// back", which is no longer true for `S`.
    #[test]
    fn rev47_sec_a_rule_is_not_the_same_when_an_object_it_names_differs_in_the_tenant() {
        let base = Scratch::new("rev47-sec-refs");
        let sim = bare_tenant();
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "web", "fqdn": "old.example.com"}),
        );
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("S", "deny", "web"),
        );
        sim.know(["web".to_string()]);
        let dir = converted_with_its_own_web(&base);
        let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
        assert!(
            !text.contains("= Existing/security-rules/S: already provided"),
            "diff calls S the same content although its source `web` is another address \
                 in the tenant:\n{text}"
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            says(&plan, "S", "web"),
            "no note says that the tenant's rule S matches the tenant's `web`, which differs \
                 from the converted one:\n{plan}"
        );
        let brief = import_of(
            &sim,
            &dir,
            Mode::DryRun,
            &Limits {
                brief: true,
                folders: &[],
                exact_folders: false,
                ..plain()
            },
        );
        // Changed in the fix pass: the note that shows the rule is the
        // held-back note of item 33, which names it as a path.
        assert!(
            brief
                .lines()
                .any(|l| l.contains("`S`") || l.contains("security-rules/S:")),
            "the short plan counts S under the notes that need nothing done:\n{brief}"
        );
    }

    /// Finding 1 with `--use-inherited`: before item 47 the create of
    /// `S` got a note of its own with the diff of `web` (item 39). Now
    /// `S` is skipped quietly and that note is gone.
    #[test]
    fn rev47_sec_use_inherited_still_says_which_rule_uses_the_tenants_other_object() {
        let base = Scratch::new("rev47-sec-refs-use");
        let sim = bare_tenant();
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "web", "fqdn": "old.example.com"}),
        );
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("S", "deny", "web"),
        );
        sim.know(["web".to_string()]);
        let dir = converted_with_its_own_web(&base);
        let using = Limits {
            use_inherited: true,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &using);
        assert!(says(&plan, "S", "web"), "{plan}");
        // Added after a read-only run on a customer tenant: with
        // `--use-inherited` the rule the tenant already holds is not
        // created a second time; the note says whose object it uses.
        assert!(
            !plan.contains("create Existing/security-rules/S\n"),
            "{plan}"
        );
        assert!(
                plan.contains(
                    "? Existing/security-rules: the rule `S`, which folder `All` already holds \
                     with the same content, but it names `web` (addresses), which the tenant \
                     holds with other content than the converted one, so the tenant's rule does \
                     not mean the same; the tenant's rule uses the tenant's objects, as \
                     --use-inherited asks, and the converted rule is not created. The converted `web` \
                     (-) against the tenant's (+), from folder `All`:\n"
                ),
                "{plan}"
            );
        assert!(
            plan.contains("create Existing/security-rules/N\n"),
            "{plan}"
        );
        let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
        assert!(
            text.contains(
                "~ Existing/security-rules/S: folder `All` has a rule of this name with the \
                     same content, but it names `web` (addresses)"
            ),
            "{text}"
        );
    }

    /// Finding 1 with `--override-inherited`: the converted `web` is
    /// created in the folder, and `S` is still skipped with only the
    /// quiet note. The rule that then runs is the one `All` defines.
    /// Whether SCM resolves `web` for that rule in `All` (the old
    /// address) or per firewall folder was never seen; if in `All`, the
    /// converted deny is silently missing, where before item 47 `S` was
    /// created in the folder next to its own `web`. The plan must
    /// create `S` or say that it depends on how the tenant resolves
    /// `web`.
    #[test]
    fn rev47_sec_override_inherited_does_not_silently_leave_out_the_rule_of_an_overridden_object() {
        let base = Scratch::new("rev47-sec-refs-override");
        let sim = bare_tenant();
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "web", "fqdn": "old.example.com"}),
        );
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("S", "deny", "web"),
        );
        sim.know(["web".to_string()]);
        let dir = converted_with_its_own_web(&base);
        let overriding = Limits {
            override_inherited: true,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &overriding);
        assert!(plan.contains("create Existing/addresses/web\n"), "{plan}");
        let created = plan.contains("create Existing/security-rules/S\n");
        assert!(created || says(&plan, "S", "web"), "{plan}");
    }

    /// Finding 1 exists equally in the snippet path of item 41: a
    /// snippet holds `S` (deny from `web`) and its own `web` with other
    /// content than the device group's.
    #[test]
    fn rev47_sec_item41_a_snippet_rule_is_not_the_same_when_an_object_it_names_differs() {
        let base = Scratch::new("rev47-sec-refs-snippet");
        let sim = bare_tenant();
        sim.add_snippet("snip");
        sim.seed(
            "addresses",
            Home::snippet("snip"),
            &json!({"name": "web", "fqdn": "old.example.com"}),
        );
        sim.seed(
            "security-rules",
            Home::snippet("snip"),
            &rule_on("S", "deny", "web"),
        );
        sim.attach("ngfw-shared", "snip");
        sim.know(["web".to_string()]);
        let dir = converted_with_its_own_web(&base);
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        let created = plan.contains("create Existing/security-rules/S\n");
        assert!(created || says(&plan, "S", "web"), "{plan}");
    }

    /// Finding 2 (new with item 47). `All` holds A to E as allow rules
    /// and the device group holds A to E as deny rules. Only the first
    /// one gets the note about other content: the prefix rule turns
    /// every later rule into a plain create, with no word that `All`
    /// holds a rule of that name with other content that the tenant
    /// evaluates first (and that the API may refuse the name). A reader
    /// of the plan takes B to E for clean.
    #[test]
    fn rev47_sec_every_rule_a_folder_above_holds_with_other_content_is_named() {
        let base = Scratch::new("rev47-sec-later");
        let sim = bare_tenant();
        let names = ["A", "B", "C", "D", "E"];
        for n in names {
            sim.seed(
                "security-rules",
                Home::folder("All"),
                &rule_on(n, "allow", "any"),
            );
        }
        let entries: String = names.iter().map(|n| rule_xml(n, "deny", "any")).collect();
        let dir = written(&base, &config(&[], &pre(&entries)), &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        for n in names {
            let noted = plan.lines().any(|l| {
                l.starts_with("? Existing/security-rules")
                    && (l.contains(&format!("`{n}`")) || l.contains(&format!("/{n}:")))
            });
            assert!(
                noted,
                "`All` holds an allow rule named {n} above the converted deny, and no note \
                     names it:\n{plan}"
            );
        }
        let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
        for n in ["B", "C", "D", "E"] {
            assert!(
                !text.contains(&format!("D Existing/security-rules/{n} ")),
                "diff shows {n} as a plain delete although `All` holds a rule of that name \
                     with other content:\n{text}"
            );
        }
    }

    /// Finding 3 (the same gap as kind 11 of item 41, repeated in the
    /// new kind 21). The plan note for a rule a folder above holds with
    /// other content names neither the folder nor the difference, so
    /// the plan does not show that the rule the tenant evaluates is an
    /// allow where the converted one is a deny. Item 42 gave a settings
    /// object this for the same reason: nothing names a rule, so no
    /// per-write note ever shows the diff.
    #[test]
    fn rev47_sec_the_note_for_other_content_names_the_folder_and_shows_the_difference() {
        let base = Scratch::new("rev47-sec-note");
        let sim = bare_tenant();
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("T", "allow", "any"),
        );
        let dir = written(
            &base,
            &config(&[], &pre(&rule_xml("T", "deny", "any"))),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        let note = plan
            .lines()
            .find(|l| l.starts_with("? Existing/security-rules") && l.contains("`T`"))
            .unwrap_or_else(|| panic!("{plan}"));
        assert!(note.contains("folder `All`"), "{plan}");
        assert!(plan.contains("-action: deny"), "{plan}");
        assert!(plan.contains("+action: allow"), "{plan}");
    }

    /// Finding 4 (the same in item 41). With `--override-inherited` the
    /// converted deny `T` is created in the folder, and the plan has no
    /// note at all: not that the allow rule `T` of `All` still runs
    /// first (for a rule the flag overrides nothing), and not that the
    /// API was never seen to take a rule under a name a folder above
    /// holds. Both are said only in the plan WITHOUT the flag.
    #[test]
    fn rev47_sec_override_inherited_says_that_the_rule_above_still_runs_first() {
        let base = Scratch::new("rev47-sec-override");
        let sim = bare_tenant();
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("T", "allow", "any"),
        );
        let dir = written(
            &base,
            &config(&[], &pre(&rule_xml("T", "deny", "any"))),
            &opts(Some("Existing")),
        );
        let overriding = Limits {
            override_inherited: true,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &overriding);
        assert!(
            plan.contains("create Existing/security-rules/T\n"),
            "{plan}"
        );
        let noted = plan.lines().any(|l| {
            l.starts_with("? Existing/security-rules") && (l.contains("`T`") || l.contains("/T:"))
        });
        assert!(noted, "{plan}");
    }
}

/// Bug review of item 47: a converted pre rule that a folder above
/// holds. Each test fails on the reviewed tree.
mod rev47_bugs {
    use super::*;

    fn rule(name: &str, action: &str) -> Value {
        json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": ["any"], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
    }

    fn converted(base: &Scratch, rules: &[(&str, &str)]) -> std::path::PathBuf {
        written(
            base,
            &config(&[], &rules_xml(rules)),
            &opts(Some("Existing")),
        )
    }

    /// The tenant's listing puts the rules of `All` above everything
    /// of `Existing`, the marker of a snippet attached to `Existing`
    /// included. `All` holds `R` with the converted content, so the
    /// tenant already evaluates the converted policy first. The rule of
    /// the same name in the snippet, with other content, sits below it
    /// and must not be reported as the rule that is in effect.
    #[test]
    fn rev47_bug_a_rule_of_a_folder_above_wins_over_a_snippet_rule_below_it() {
        let base = Scratch::new("rev47-bug-above-first");
        let sim = bare_tenant();
        sim.add_snippet("snip");
        sim.attach("Existing", "snip");
        sim.seed("security-rules", Home::snippet("snip"), &rule("R", "deny"));
        sim.seed("security-rules", Home::folder("All"), &rule("R", "allow"));
        let dir = converted(&base, &[("R", "allow")]);
        let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
        assert!(
            !text.contains("so the converted rule's policy is not in the tenant"),
            "{text}"
        );
        assert!(
            text.contains(
                "= Existing/security-rules/R: already provided by folder `All` with the same \
                     content\n"
            ),
            "{text}"
        );
    }

    /// The reverse: `All` holds `R` with other content (deny) and the
    /// snippet attached to `Existing`, whose marker is below the rules
    /// of `All`, holds it with the converted content (allow). The
    /// tenant evaluates the deny first, so the rule is not one "the
    /// tenant already evaluates" with the same content, and its note
    /// must not be a quiet one.
    #[test]
    fn rev47_bug_a_snippet_rule_below_a_folder_rule_of_other_content_is_not_the_same() {
        let base = Scratch::new("rev47-bug-snippet-below");
        let sim = bare_tenant();
        sim.add_snippet("snip");
        sim.attach("Existing", "snip");
        sim.seed("security-rules", Home::snippet("snip"), &rule("R", "allow"));
        sim.seed("security-rules", Home::folder("All"), &rule("R", "deny"));
        let dir = converted(&base, &[("R", "allow")]);
        let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
        assert!(
            !text.contains("= Existing/security-rules/R: already provided"),
            "{text}"
        );
        let dry = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            !dry.contains("already holds with the same content"),
            "{dry}"
        );
    }

    /// `rule_of_a_folder_above` walks the whole converted listing above
    /// each rule and builds the written form of both rules at every
    /// step, so a folder whose rules a folder above already holds costs
    /// the square of its rule count (item 33 pins 3,000 objects under
    /// 20 s; an import compares at least twice).
    #[test]
    fn rev47_bug_many_rules_a_folder_above_holds_are_compared_in_seconds() {
        let base = Scratch::new("rev47-bug-scale");
        let names: Vec<String> = (0..2000).map(|i| format!("r{i}")).collect();
        let rules: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "allow")).collect();
        let dir = converted(&base, &rules);
        let sim = bare_tenant();
        for (name, action) in &rules {
            sim.seed("security-rules", Home::folder("All"), &rule(name, action));
        }
        let started = std::time::Instant::now();
        let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
        let took = started.elapsed();
        let provided = text.lines().filter(|l| l.starts_with("= ")).count();
        assert_eq!(provided, 2000, "the case must reach the prefix check");
        assert!(
            took < std::time::Duration::from_secs(20),
            "diff of 2,000 rules a folder above holds took {took:?}"
        );
    }
}

/// Mutation review of item 47: the tests that kill the mutants of
/// `rule_provider`, `rule_of_a_folder_above`, `above_rule`, and the
/// note kinds of `provided_notes` that `above47` let live.
mod rev47_mut {
    use super::*;

    fn rule(name: &str, action: &str) -> Value {
        json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": ["any"], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
    }

    /// `All` holds the given pre rules, in that order.
    fn tenant(rules: &[(&str, &str)]) -> Sim {
        let sim = bare_tenant();
        for (name, action) in rules {
            sim.seed("security-rules", Home::folder("All"), &rule(name, action));
        }
        sim
    }

    fn converted(base: &Scratch, rules: &[(&str, &str)]) -> std::path::PathBuf {
        written(
            base,
            &config(&[], &rules_xml(rules)),
            &opts(Some("Existing")),
        )
    }

    fn diff_text(sim: &Sim, dir: &std::path::Path) -> String {
        diff_in(sim, dir, &["Existing".to_string()]).1
    }

    fn plan(sim: &Sim, dir: &std::path::Path) -> String {
        import_of(sim, dir, Mode::DryRun, &plain())
    }

    /// The plan notes of a rule a snippet holds still speak of the
    /// snippet, and never of a folder above.
    #[test]
    fn rev47_mut_the_notes_of_a_snippet_rule_name_the_snippet() {
        let base = Scratch::new("rev47-mut-snippet-notes");
        let sim = tenant_with_snippet_rules();
        let dir = converted(&base, &[("S", "allow"), ("T", "deny")]);
        let dry = plan(&sim, &dir);
        assert!(
            dry.contains(
                "? Existing/security-rules: 1 object(s) (`S`) that a snippet attached to this \
                     folder or a folder above already holds with the same content"
            ),
            "{dry}"
        );
        // Changed in the fix pass: a rule with other content has a note
        // of its own that names its provider.
        assert!(
            dry.contains(
                "? Existing/security-rules: the rule `T`, which snippet `snip` holds with \
                     other content"
            ),
            "{dry}"
        );
        assert!(!dry.contains("that a folder above"), "{dry}");
        assert!(!dry.contains("which folder `"), "{dry}");
    }

    /// Three rules: the rules above a rule must be in the order of the
    /// folders above among themselves too, not only before the rule.
    #[test]
    fn rev47_mut_the_rules_above_a_rule_are_in_the_tenants_order_too() {
        let base = Scratch::new("rev47-mut-three");
        let dir = converted(&base, &[("A", "allow"), ("B", "deny"), ("C", "allow")]);
        // The same order: all three are provided.
        let sim = tenant(&[("A", "allow"), ("B", "deny"), ("C", "allow")]);
        let text = diff_text(&sim, &dir);
        for name in ["A", "B", "C"] {
            assert!(
                text.contains(&format!(
                    "= Existing/security-rules/{name}: already provided by folder `All`"
                )),
                "{name}: {text}"
            );
        }
        let dry = plan(&sim, &dir);
        assert!(!dry.contains("create Existing/security-rules/"), "{dry}");
        // `A` and `B` the other way round: `C` is below both on either
        // side, and still the tenant would evaluate `B` before `A`.
        let sim = tenant(&[("B", "deny"), ("A", "allow"), ("C", "allow")]);
        let text = diff_text(&sim, &dir);
        assert!(text.contains("= Existing/security-rules/A"), "{text}");
        assert!(!text.contains("= Existing/security-rules/B"), "{text}");
        assert!(!text.contains("= Existing/security-rules/C"), "{text}");
        let dry = plan(&sim, &dir);
        assert!(!dry.contains("create Existing/security-rules/A"), "{dry}");
        assert!(dry.contains("create Existing/security-rules/B"), "{dry}");
        assert!(dry.contains("create Existing/security-rules/C"), "{dry}");
    }

    /// A rule without a name above a rule (a snapshot edited by hand)
    /// cannot be looked up, so the rule below it is not provided.
    #[test]
    fn rev47_mut_a_rule_below_a_nameless_rule_is_not_provided() {
        let base = Scratch::new("rev47-mut-nameless");
        let sim = tenant(&[("S", "allow")]);
        let dir = converted(&base, &[("Top", "deny"), ("S", "allow")]);
        let file = dir.join("Existing").join("security-rules.yaml");
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text.matches("  name: Top\n").count(), 1, "{text}");
        std::fs::write(&file, text.replace("  name: Top\n", "")).unwrap();
        let text = diff_text(&sim, &dir);
        assert!(!text.contains("= Existing/security-rules/S"), "{text}");
        assert!(text.contains("D Existing/security-rules/S"), "{text}");
    }

    const OVERRIDE: &str = "<pre-rulebase><application-override><rules><entry name='S'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member></destination>\
            <protocol>tcp</protocol><port>8080</port><application>web-browsing</application>\
            </entry></rules></application-override></pre-rulebase>";

    /// In a rulebase whose rules carry no content key (application
    /// override rules) only the marker test tells a snippet's marker
    /// from a rule: a converted rule of the marker's name is created.
    #[test]
    fn rev47_mut_a_marker_is_no_rule_in_a_rulebase_without_a_content_key() {
        let base = Scratch::new("rev47-mut-marker");
        let sim = bare_tenant();
        sim.add_snippet("S");
        sim.attach("All", "S");
        let dir = written(&base, &config(&[], OVERRIDE), &opts(Some("Existing")));
        let text = diff_text(&sim, &dir);
        assert!(text.contains("D Existing/app-override-rules/S"), "{text}");
        assert!(!text.contains("= Existing/app-override-rules/S"), "{text}");
        assert!(!text.contains("~ Existing/app-override-rules/S"), "{text}");
        let dry = plan(&sim, &dir);
        assert!(
            dry.contains("create Existing/app-override-rules/S"),
            "{dry}"
        );
    }

    /// A rule of a folder above without the content every rule of its
    /// rulebase carries (a stub) provides nothing.
    #[test]
    fn rev47_mut_a_rule_without_content_above_is_no_provider() {
        let base = Scratch::new("rev47-mut-stub");
        let sim = bare_tenant();
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &json!({"name": "S", "description": "no content"}),
        );
        let dir = converted(&base, &[("S", "allow")]);
        let text = diff_text(&sim, &dir);
        assert!(text.contains("D Existing/security-rules/S"), "{text}");
        assert!(!text.contains("~ Existing/security-rules/S"), "{text}");
        assert!(!text.contains("= Existing/security-rules/S"), "{text}");
        let dry = plan(&sim, &dir);
        assert!(dry.contains("create Existing/security-rules/S"), "{dry}");
    }

    /// A marker of the rule's name that the listing holds before the
    /// rule is passed over, and the rule behind it still provides.
    #[test]
    fn rev47_mut_a_marker_before_a_rule_of_its_name_does_not_hide_the_rule() {
        let base = Scratch::new("rev47-mut-marker-first");
        let sim = bare_tenant();
        sim.add_snippet("S");
        sim.attach("All", "S");
        sim.seed(
            "security-rules",
            Home::folder("ngfw-shared"),
            &rule("S", "allow"),
        );
        let dir = converted(&base, &[("S", "allow")]);
        let text = diff_text(&sim, &dir);
        assert!(
            text.contains(
                "= Existing/security-rules/S: already provided by folder `ngfw-shared` with \
                     the same content\n"
            ),
            "{text}"
        );
        let dry = plan(&sim, &dir);
        assert!(!dry.contains("create Existing/security-rules/S"), "{dry}");
    }

    /// An item of a folder's rule listing that carries a `snippet` is
    /// no rule of a folder above. (No tenant was seen to list a
    /// snippet's rule in a folder listing; the model is made to.)
    #[test]
    fn rev47_mut_a_listed_item_with_a_snippet_is_no_rule_of_a_folder_above() {
        let base = Scratch::new("rev47-mut-snippet-copy");
        let sim = bare_tenant();
        let mut copy = rule("S", "allow");
        copy.as_object_mut()
            .unwrap()
            .insert("snippet".to_string(), Value::from("elsewhere"));
        sim.seed("security-rules", Home::folder("All"), &copy);
        let dir = converted(&base, &[("S", "allow")]);
        let text = diff_text(&sim, &dir);
        assert!(text.contains("D Existing/security-rules/S"), "{text}");
        assert!(!text.contains("= Existing/security-rules/S"), "{text}");
    }
}

/// Bug review of the second fix pass of item 47 (`names_other`: a rule
/// the tenant holds with the same text that names an object the tenant
/// holds with other content is marked and not turned back into an add
/// inside `diff`). Every test here fails on the reviewed tree; none was
/// fixed.
mod rev47b_bugs {
    use super::*;

    fn rule_on(name: &str, action: &str, source: &str) -> Value {
        json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": [source], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
    }

    fn rule_xml(name: &str, action: &str, source: &str) -> String {
        format!(
            "<entry name='{name}'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>{source}</member></source><destination><member>\
                 any</member></destination><application><member>any</member></application>\
                 <service><member>any</member></service><action>{action}</action></entry>"
        )
    }

    fn pre(entries: &str) -> String {
        format!("<pre-rulebase><security><rules>{entries}</rules></security></pre-rulebase>")
    }

    fn using() -> Limits<'static> {
        Limits {
            use_inherited: true,
            ..plain()
        }
    }

    /// Finding 1. The device group `DG` (folder `Existing`) defines the
    /// address `web`, and its child group `DG-C` holds the rule `S`
    /// (deny from `web`). `All` of the tenant holds `web` with other
    /// content and the same rule `S`. `web` is an `Item::Provided` of
    /// other content at `Existing` and again, as the copy the lower
    /// folder lists, at `DG-C`, and `named_by` of both names the rule,
    /// so `without_other_objects` pushes the object twice and the `~`
    /// line of `diff` and the note of `import --use-inherited` name
    /// `web` twice.
    #[test]
    fn rev47b_bug_an_object_a_lower_folder_lists_as_a_copy_is_named_once() {
        let base = Scratch::new("rev47b-bug-twice");
        let sim = bare_tenant();
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "web", "fqdn": "old.example.com"}),
        );
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("S", "deny", "web"),
        );
        sim.know(["web".to_string()]);
        let root = xml::parse(&format!(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><address><entry name='web'><fqdn>web.example.com</fqdn></entry>\
                 </address></entry><entry name='DG-C'>{}</entry></device-group></entry></devices>\
                 <readonly><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'/><entry name='DG-C'><parent-dg>DG</parent-dg></entry>\
                 </device-group></entry></devices></readonly></config>",
            pre(&rule_xml("S", "deny", "web"))
        ))
        .unwrap();
        let dir = written(&base, &root, &opts(Some("Existing")));
        let text = diff_of(&sim, &dir).1;
        let line = text
            .lines()
            .find(|l| l.starts_with("~ DG-C/security-rules/S:"))
            .unwrap_or_else(|| panic!("no line for the marked rule:\n{text}"));
        assert!(
            line.contains("but it names `web` (addresses), which the tenant holds"),
            "{line}"
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &using());
        let note = plan
            .lines()
            .find(|l| l.starts_with("? DG-C/security-rules: the rule `S`"))
            .unwrap_or_else(|| panic!("no note for the marked rule:\n{plan}"));
        assert!(
            note.contains("but it names `web` (addresses), which the tenant holds"),
            "{note}"
        );
    }

    /// Finding 2. With `--override-inherited` a marked rule is turned
    /// into a plain add before the loop that writes the note about a
    /// rule created under a name a folder above holds, so `S` is
    /// created in the folder with no `?` line at all: not that `All`
    /// holds a rule `S` that the tenant evaluates first (and that
    /// matches the tenant's `web`, old.example.com), and not that the
    /// API was never seen to take a rule under such a name. A rule of
    /// other content gets that note
    /// (`rev47_sec_override_inherited_says_that_the_rule_above_still_runs_first`).
    #[test]
    fn rev47b_bug_override_inherited_says_that_the_marked_rule_above_still_runs_first() {
        let base = Scratch::new("rev47b-bug-override");
        let sim = bare_tenant();
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "web", "fqdn": "old.example.com"}),
        );
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("S", "deny", "web"),
        );
        sim.know(["web".to_string()]);
        let xml = pre(&rule_xml("S", "deny", "web"));
        let dir = written(&base, &config(&["web"], &xml), &opts(Some("Existing")));
        let overriding = Limits {
            override_inherited: true,
            ..plain()
        };
        let plan = import_of(&sim, &dir, Mode::DryRun, &overriding);
        assert!(
            plan.contains("create Existing/security-rules/S\n"),
            "{plan}"
        );
        let noted = plan.lines().any(|l| {
            l.starts_with("? Existing/security-rules") && (l.contains("`S`") || l.contains("/S:"))
        });
        assert!(
            noted,
            "S is created under the name of a rule of `All` that still runs first, and no \
                 note says so:\n{plan}"
        );
    }

    /// Finding 3. The tenant holds `web` as an address GROUP in `All`
    /// (the partner collection of `addresses`) and the rule `S` that
    /// names it; the device group holds an address `web` and the same
    /// rule. `--use-inherited` does not accept a name the partner
    /// collection holds (a write that names it stays held back), but
    /// the marked rule is taken as provided with a note that says the
    /// tenant holds `web` (addresses) "with other content" and that the
    /// flag asks for the tenant's object. The tenant holds no address
    /// `web`; the lines must name the collection that holds the name.
    #[test]
    fn rev47b_bug_a_name_the_partner_collection_holds_is_not_called_other_content() {
        let base = Scratch::new("rev47b-bug-partner");
        let sim = bare_tenant();
        sim.seed(
            "address-groups",
            Home::folder("All"),
            &json!({"name": "web", "dynamic": {"filter": "'t'"}}),
        );
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("S", "deny", "web"),
        );
        sim.know(["web".to_string()]);
        let xml = pre(&rule_xml("S", "deny", "web"));
        let dir = written(&base, &config(&["web"], &xml), &opts(Some("Existing")));
        let text = diff_in(&sim, &dir, &["Existing".to_string()]).1;
        let line = text
            .lines()
            .find(|l| l.starts_with("~ Existing/security-rules/S:"))
            .unwrap_or_else(|| panic!("no line for the marked rule:\n{text}"));
        assert!(line.contains("address-groups"), "{line}");
        let plan = import_of(&sim, &dir, Mode::DryRun, &using());
        assert!(
            !plan.contains("create Existing/security-rules/S\n"),
            "{plan}"
        );
        let note = plan
            .lines()
            .find(|l| l.starts_with("? ") && l.contains("security-rules") && l.contains("S"))
            .unwrap_or_else(|| panic!("no note for the rule:\n{plan}"));
        assert!(
            !plan.contains("as --use-inherited asks"),
            "--use-inherited does not accept an address group under the name of an \
                 address:\n{note}\n{plan}"
        );
    }
}

/// Security review of the second form of item 47's fix
/// (`Item::Provided::names_other`). Every test here fails on the
/// reviewed tree; none was fixed.
mod rev47b_sec {
    use super::*;

    fn rule_on(name: &str, action: &str, source: &str) -> Value {
        json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
                   "source": [source], "destination": ["any"], "application": ["any"],
                   "service": ["any"]})
    }

    fn rule_xml(name: &str, action: &str, source: &str) -> String {
        format!(
            "<entry name='{name}'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>{source}</member></source><destination><member>\
                 any</member></destination><application><member>any</member></application>\
                 <service><member>any</member></service><action>{action}</action></entry>"
        )
    }

    fn pre(entries: &str) -> String {
        format!("<pre-rulebase><security><rules>{entries}</rules></security></pre-rulebase>")
    }

    fn using() -> Limits<'static> {
        Limits {
            use_inherited: true,
            ..plain()
        }
    }

    /// The note lines of a plan about the rule `S`.
    fn about_s(plan: &str) -> Vec<&str> {
        plan.lines()
            // Widened in the fix pass: a rule that names a name the
            // partner collection holds is held back, and that note
            // names the rule by its path.
            .filter(|l| {
                l.starts_with("? ")
                    && (l.contains("the rule `S`") || l.contains("security-rules/S:"))
            })
            .collect()
    }

    /// Finding 1. With `--use-inherited` the rule `S` is not created and
    /// its note names `web`, but nothing in the plan shows how the
    /// tenant's `web` differs from the converted one. Item 39 gave every
    /// write that uses a tenant object of other content a note with the
    /// provider and the unified diff, because the operator accepts the
    /// tenant's object only knowing what it is. Before this change `S`
    /// was such a write (and before item 47 too). Now it is no write, so
    /// that note is gone, and the grouped note about `web` has no diff
    /// either: the plan says "other content" twice and never which.
    #[test]
    fn rev47b_sec_use_inherited_shows_how_the_object_of_a_skipped_rule_differs() {
        let base = Scratch::new("rev47b-sec-diff");
        let sim = bare_tenant();
        sim.seed(
            "addresses",
            Home::folder("All"),
            &json!({"name": "web", "fqdn": "old.example.com"}),
        );
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("S", "deny", "web"),
        );
        sim.know(["web".to_string()]);
        let xml = pre(&rule_xml("S", "deny", "web"));
        let dir = written(&base, &config(&["web"], &xml), &opts(Some("Existing")));
        let plan = import_of(&sim, &dir, Mode::DryRun, &using());
        assert!(
            !plan.contains("create Existing/security-rules/S\n"),
            "{plan}"
        );
        assert_eq!(about_s(&plan).len(), 1, "{plan}");
        assert!(
            plan.contains("old.example.com"),
            "the tenant's rule S denies from the tenant's `web`, and the plan never shows \
                 what that address is (the full plan, as -v prints it):\n{plan}"
        );
    }

    /// Finding 2. The tenant holds `web` as an address GROUP in `All`,
    /// the converted config as an address. `--use-inherited` accepts a
    /// tenant object of other content in the same collection and never a
    /// name the partner collection holds (item 39: such a write stays
    /// held back, with a note that names the other collection). The note
    /// of the skipped rule says the tenant holds `web` (addresses) "with
    /// other content" and that the tenant's rule uses the tenant's
    /// objects "as --use-inherited asks", which the flag does not ask
    /// for an object of another kind. Without the flag the held-back
    /// note names `address-groups`.
    #[test]
    fn rev47b_sec_use_inherited_says_when_the_tenants_object_is_of_another_kind() {
        let base = Scratch::new("rev47b-sec-partner");
        let sim = bare_tenant();
        sim.seed(
            "address-groups",
            Home::folder("All"),
            &json!({"name": "web", "static": ["somewhere"]}),
        );
        sim.seed(
            "security-rules",
            Home::folder("All"),
            &rule_on("S", "deny", "web"),
        );
        sim.know(["web".to_string()]);
        let xml = pre(&rule_xml("S", "deny", "web"));
        let dir = written(&base, &config(&["web"], &xml), &opts(Some("Existing")));
        let held = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            held.lines().any(|l| l.starts_with("? ")
                && l.contains("security-rules/S:")
                && l.contains("address-groups")),
            "control: without the flag the note names the other collection:\n{held}"
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &using());
        assert!(
            !plan.contains("create Existing/security-rules/S\n"),
            "{plan}"
        );
        let notes = about_s(&plan);
        assert!(
            notes.iter().any(|l| l.contains("address-groups")),
            "the note of the skipped rule does not say that the tenant's `web` is an \
                 address group:\n{plan}"
        );
        assert!(
            !notes
                .iter()
                .any(|l| l.contains("as --use-inherited asks") && !l.contains("address-groups")),
            "{plan}"
        );
    }
}

/// Security review of `--use-inherited` (rev40).
mod rev40_sec {
    use super::*;

    fn use_limits() -> Limits<'static> {
        Limits {
            use_inherited: true,
            brief: false,
            folders: &[],
            exact_folders: false,
            ..plain()
        }
    }

    /// A provider from a predefined snippet with other content: a write
    /// that names it is planned under `--use-inherited`, so the note
    /// must say that its content can change with content updates, as
    /// the docs promise for a predefined provider.
    #[test]
    fn rev40_sec_a_predefined_provider_of_other_content_says_it_can_change() {
        let base = Scratch::new("rev40-sec-predefined");
        let sim = bare_tenant();
        sim.add_predefined_snippet("pre");
        sim.attach("ngfw-shared", "pre");
        sim.seed(
            "addresses",
            Home::snippet("pre"),
            &json!({"name": "S", "fqdn": "other.example.com"}),
        );
        sim.know(["S", "G1"].map(str::to_string));
        let dir = written(
            &base,
            &config(&["S"], &groups(&[("G1", &["S"])])),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
        assert!(
            plan.contains("create Existing/address-groups/G1\n"),
            "{plan}"
        );
        assert!(plan.contains("content updates"), "{plan}");
    }

    /// The write that is planned to use the tenant's object gets no line
    /// of its own: the plan names only the provided objects, so a rule
    /// or group that now resolves to the tenant's content is not told
    /// apart from one that resolves to its own.
    #[test]
    fn rev40_sec_each_write_that_uses_the_tenants_object_is_named() {
        let base = Scratch::new("rev40-sec-per-write");
        let sim = tenant(true);
        let dir = written(
            &base,
            &config(&["Y"], &groups(&[("G1", &["Y"])])),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
        assert!(
            plan.contains("create Existing/address-groups/G1\n"),
            "{plan}"
        );
        assert!(
            plan.lines()
                .any(|l| l.starts_with('?') && l.contains("G1") && l.contains("`Y`")),
            "{plan}"
        );
    }

    /// Past three provided objects the note says `and N more`, so an
    /// object a write now resolves to the tenant's content is named
    /// nowhere in the plan.
    #[test]
    fn rev40_sec_a_provided_object_past_the_first_three_is_still_named() {
        let base = Scratch::new("rev40-sec-fourth");
        let sim = bare_tenant();
        for n in ["A1", "A2", "A3", "A4"] {
            sim.seed(
                "addresses",
                Home::folder("All"),
                &json!({"name": n, "fqdn": "wide.example.com"}),
            );
        }
        sim.know(["A1", "A2", "A3", "A4", "G1"].map(str::to_string));
        let dir = written(
            &base,
            &config(&["A1", "A2", "A3", "A4"], &groups(&[("G1", &["A4"])])),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
        assert!(
            plan.contains("create Existing/address-groups/G1\n"),
            "{plan}"
        );
        assert!(
            plan.lines().any(|l| l.starts_with('?') && l.contains("A4")),
            "{plan}"
        );
    }

    /// The plan does not show what the tenant's object holds, so the
    /// user cannot see from the plan that the write will match another
    /// address (or more group members, fewer profiles) than in Panorama.
    /// `diff` shows it; the plan of `--use-inherited` should too.
    #[test]
    fn rev40_sec_the_plan_shows_the_content_the_write_will_use() {
        let base = Scratch::new("rev40-sec-content");
        let sim = tenant(true);
        let dir = written(
            &base,
            &config(&["Y"], &groups(&[("G1", &["Y"])])),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
        assert!(plan.contains("other.example.com"), "{plan}");
    }

    /// Control: the partner clash stays held back under
    /// `--use-inherited`, and so does what names that write.
    #[test]
    fn rev40_sec_ok_a_partner_clash_stays_held_back() {
        let base = Scratch::new("rev40-sec-partner");
        let sim = tenant(true);
        sim.know(["G3", "G5"].map(str::to_string));
        let dir = written(
            &base,
            &config(&["P"], &groups(&[("G3", &["P"]), ("G5", &["G3"])])),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &use_limits());
        assert!(!plan.contains("create Existing/addresses/P\n"), "{plan}");
        assert!(
            !plan.contains("create Existing/address-groups/G3\n"),
            "{plan}"
        );
        assert!(
            !plan.contains("create Existing/address-groups/G5\n"),
            "{plan}"
        );
    }
}

/// Bug review of the `--use-inherited` change (2026-12-18).
mod rev40_bugs {
    use super::*;

    fn using() -> Limits<'static> {
        Limits {
            use_inherited: true,
            brief: false,
            folders: &[],
            exact_folders: false,
            ..plain()
        }
    }

    /// A folder the tenant lacks: the provider is the tenant's object
    /// of the nearest folder above, and the group that names `Y` is
    /// created, applied, and a second run creates nothing more.
    #[test]
    fn rev40_use_inherited_in_a_new_folder_creates_the_referrer_once() {
        let base = Scratch::new("rev40-new-folder");
        let sim = tenant(false);
        let dir = written(
            &base,
            &config(&["Y"], &groups(&[("G1", &["Y"])])),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &using());
        assert!(
            plan.contains("create Existing/address-groups/G1\n"),
            "{plan}"
        );
        assert!(!plan.contains("create Existing/addresses/Y\n"), "{plan}");
        let applied = import_of(&sim, &dir, Mode::Apply(Consent::Yes), &using());
        assert!(!applied.contains("FAILED"), "{applied}");
        let again = import_of(&sim, &dir, Mode::DryRun, &using());
        assert!(!again.contains("\ncreate "), "{again}");
    }

    /// A write in a lower converted folder that names an object its
    /// parent group defines, which a tenant folder above provides with
    /// other content, is planned and names the tenant's object.
    #[test]
    fn rev40_use_inherited_a_child_folder_write_names_the_tenants_object() {
        let base = Scratch::new("rev40-child");
        let sim = tenant(true);
        let root = xml::parse(
            "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
                 <entry name='DG'><address><entry name='Y'><fqdn>y.example.com</fqdn></entry>\
                 </address></entry><entry name='DGC'><address-group><entry name='C1'><static>\
                 <member>Y</member></static></entry></address-group></entry></device-group>\
                 </entry></devices><readonly><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DGC'><parent-dg>DG</parent-dg></entry>\
                 </device-group></entry></devices></readonly></config>",
        )
        .unwrap();
        let dir = written(&base, &root, &opts(Some("Existing")));
        let held = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(!held.contains("create DGC/address-groups/C1\n"), "{held}");
        let plan = import_of(&sim, &dir, Mode::DryRun, &using());
        assert!(plan.contains("create DGC/address-groups/C1\n"), "{plan}");
        let applied = import_of(&sim, &dir, Mode::Apply(Consent::Yes), &using());
        assert!(!applied.contains("FAILED"), "{applied}");
    }

    /// With `--use-inherited` a converted write is bound to an object of
    /// a predefined snippet, whose content can change with content
    /// updates; the note of other content says nothing of it, while
    /// the docs say the line does.
    #[test]
    fn rev40_use_inherited_on_a_predefined_provider_says_it_can_change() {
        let base = Scratch::new("rev40-predefined");
        let sim = bare_tenant();
        sim.add_predefined_snippet("pre");
        sim.attach("ngfw-shared", "pre");
        sim.seed(
            "addresses",
            Home::snippet("pre"),
            &json!({"name": "S", "fqdn": "other.example.com"}),
        );
        let dir = written(
            &base,
            &config(&["S"], &groups(&[("G1", &["S"])])),
            &opts(Some("Existing")),
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &using());
        assert!(
            plan.contains("create Existing/address-groups/G1\n"),
            "{plan}"
        );
        assert!(
            plan.contains("? Existing/addresses: 1 object(s) (`S`)")
                && plan.contains("can change with content updates"),
            "{plan}"
        );
    }

    /// `diff` has no flag, and its line under a `~` of other content in
    /// the same collection says an import holds the referrers back,
    /// which `import --use-inherited` does not do.
    #[test]
    fn rev40_the_diff_line_of_other_content_does_not_claim_every_import_holds_back() {
        let base = Scratch::new("rev40-diff-text");
        let sim = tenant(true);
        let dir = written(
            &base,
            &config(&["Y"], &groups(&[("G1", &["Y"])])),
            &opts(Some("Existing")),
        );
        let (_, text) = diff_of(&sim, &dir);
        let line = text
            .lines()
            .find(|l| l.contains("named by") && l.contains("G1"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(
            !line.ends_with("which an import holds back too") || line.contains("--use-inherited"),
            "{text}"
        );
    }
}

/// `--use-inherited` (2026-12-18): what names an object a folder above
/// holds with other content is created and names the tenant's object,
/// which is not created; a name the partner collection holds is still
/// held back, and so is what names that write. Applied against the model
/// tenant, nothing is refused.
#[test]
fn with_use_inherited_what_names_an_object_of_other_content_uses_the_tenants() {
    let base = Scratch::new("inherited38-use");
    let sim = tenant(true);
    let more = groups(&[
        ("G1", &["Y"]),
        ("G2", &["G1"]),
        ("G3", &["P"]),
        ("G4", &["Z"]),
    ]);
    let dir = written(
        &base,
        &config(&["Y", "P", "Z"], &more),
        &opts(Some("Existing")),
    );
    let limits = Limits {
        use_inherited: true,
        brief: false,
        folders: &[],
        exact_folders: false,
        ..plain()
    };
    let plan = import_of(&sim, &dir, Mode::DryRun, &limits);
    for name in ["G1", "G2", "G4"] {
        assert!(
            plan.contains(&format!("create Existing/address-groups/{name}\n")),
            "{plan}"
        );
    }
    assert!(!plan.contains("create Existing/addresses/Y\n"), "{plan}");
    assert!(
        !plan.contains("create Existing/address-groups/G3\n"),
        "{plan}"
    );
    assert!(
        plan.contains("uses the tenant's object (--use-inherited)"),
        "{plan}"
    );
    let applied = import_of(&sim, &dir, Mode::Apply(Consent::Yes), &limits);
    assert!(!applied.contains("FAILED"), "{applied}");
    let both = Limits {
        override_inherited: true,
        use_inherited: true,
        brief: false,
        folders: &[],
        exact_folders: false,
        ..plain()
    };
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let e = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &both,
        Mode::DryRun,
        &mut connect,
        &mut out,
        &mut notices,
    )
    .unwrap_err();
    assert!(
        format!("{e:#}").contains("cannot be given together"),
        "{e:#}"
    );
}

/// Fix pass (decision 7): an object of a predefined snippet still makes
/// a converted one of the same content no create, and the line says
/// that it can change with content updates.
#[test]
fn an_object_a_predefined_snippet_provides_says_it_can_change() {
    let base = Scratch::new("inherited33-predefined");
    let sim = bare_tenant();
    sim.add_predefined_snippet("pre");
    sim.attach("ngfw-shared", "pre");
    sim.seed(
        "addresses",
        Home::snippet("pre"),
        &json!({"name": "S", "fqdn": "s.example.com"}),
    );
    let dir = written(&base, &config(&["S"], ""), &opts(Some("Existing")));
    let (_, text) = diff_of(&sim, &dir);
    assert!(
        text.contains(
            "= Existing/addresses/S: already provided by snippet `pre` (predefined; it can \
                 change with content updates) with the same content\n"
        ),
        "{text}"
    );
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    assert!(!plan.contains("create Existing/addresses/S\n"), "{plan}");
    assert!(
        plan.contains(
            "? Existing/addresses: 1 object(s) (`S`) that the tenant already has in this \
                 folder from a predefined or read-only snippet with the same content; not \
                 created, and that content can change with content updates\n"
        ),
        "{plan}"
    );
}

/// A rule `S` whose content is `action`, and the security rule XML of
/// each given name with that action.
fn rules_xml(rules: &[(&str, &str)]) -> String {
    let entries: String = rules
        .iter()
        .map(|(name, action)| {
            format!(
                "<entry name='{name}'><from><member>any</member></from><to><member>any\
                     </member></to><source><member>any</member></source><destination><member>\
                     any</member></destination><application><member>any</member></application>\
                     <service><member>any</member></service><action>{action}</action></entry>"
            )
        })
        .collect();
    format!("<pre-rulebase><security><rules>{entries}</rules></security></pre-rulebase>")
}

fn snippet_rule(name: &str, action: &str) -> crate::json::Value {
    json!({"name": name, "action": action, "from": ["any"], "to": ["any"],
               "source": ["any"], "destination": ["any"], "application": ["any"],
               "service": ["any"]})
}

/// A tenant whose snippet `snip`, attached to `ngfw-shared`, holds the
/// rules `S` (allow) and `T` (allow), stored with the server's defaults.
fn tenant_with_snippet_rules() -> Sim {
    let sim = bare_tenant();
    sim.add_snippet("snip");
    for name in ["S", "T"] {
        sim.seed(
            "security-rules",
            Home::snippet("snip"),
            &snippet_rule(name, "allow"),
        );
    }
    sim.attach("ngfw-shared", "snip");
    sim
}

/// Item 41: a converted rule that a snippet attached to the folder or
/// above already holds with the same content is no difference and is
/// not created; one with other content is a `~` line and is created
/// only with `--override-inherited`; a rule of its own is created.
#[test]
fn a_rule_a_snippet_above_holds_is_provided_and_not_created() {
    let base = Scratch::new("item41-snippet-rules");
    let sim = tenant_with_snippet_rules();
    let root = config(
        &[],
        &rules_xml(&[("S", "allow"), ("T", "deny"), ("N", "allow")]),
    );
    let dir = written(&base, &root, &opts(Some("Existing")));
    let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
    assert!(
        text.contains(
            "= Existing/security-rules/S: already provided by snippet `snip` with the same \
                 content\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "~ Existing/security-rules/T: snippet `snip` has a rule of this name with other \
                 content, which the tenant evaluates above this folder's own rules"
        ),
        "{text}"
    );
    assert!(text.contains("-action: deny"), "{text}");
    assert!(text.contains("D Existing/security-rules/N"), "{text}");
    assert!(!text.contains("D Existing/security-rules/S"), "{text}");
    assert!(!text.contains("D Existing/security-rules/T"), "{text}");

    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    assert!(plan.contains("create Existing/security-rules/N"), "{plan}");
    assert!(!plan.contains("create Existing/security-rules/S"), "{plan}");
    assert!(!plan.contains("create Existing/security-rules/T"), "{plan}");

    let overriding = Limits {
        override_inherited: true,
        ..plain()
    };
    let plan = import_of(&sim, &dir, Mode::DryRun, &overriding);
    assert!(plan.contains("create Existing/security-rules/T"), "{plan}");
    assert!(!plan.contains("create Existing/security-rules/S"), "{plan}");
}

/// Item 41: the apply skips the rule a snippet provides at the top of
/// the folder's rules, creates the rules below it in order, and a
/// second run has nothing to do.
#[test]
fn an_apply_skips_a_provided_rule_and_places_the_others() {
    let base = Scratch::new("item41-apply");
    let sim = tenant_with_snippet_rules();
    let root = config(
        &[],
        &rules_xml(&[("S", "allow"), ("A", "allow"), ("B", "deny")]),
    );
    let dir = written(&base, &root, &opts(Some("Existing")));
    import_of(&sim, &dir, Mode::Apply(Consent::Yes), &plain());
    let order: Vec<String> = sim
        .order("security-rules", &Home::folder("Existing"))
        .into_iter()
        .filter(|n| n == "A" || n == "B" || n == "S")
        .collect();
    assert_eq!(order, ["A", "B"], "S stays in the snippet");
    let again = import_of(&sim, &dir, Mode::DryRun, &plain());
    assert!(!again.contains("\ncreate "), "{again}");
    assert!(!again.contains("\nmove "), "{again}");
}

/// The lines of `plan` that name the rule `S` of `collection`.
fn rev41_sec_lines<'a>(plan: &'a str, collection: &str) -> Vec<&'a str> {
    plan.lines()
        .filter(|l| l.contains(collection) && l.contains('S'))
        .collect()
}

/// Security review of item 41: a converted `deny` rule `N` above an
/// `allow any` rule `S`. The snippet attached to `ngfw-shared` holds `S`
/// with the same content, and its marker sits above the folder's own
/// rules, so skipping `S` puts an `allow any` in front of the deny: the
/// tenant then allows what the converted policy denies. Same content is
/// not the same policy when the place in the rulebase differs, so `S`
/// must be created or the plan must say that the evaluation order
/// changes.
#[test]
fn rev41_sec_a_provided_rule_evaluated_before_a_converted_deny_is_not_skipped_silently() {
    let base = Scratch::new("rev41-sec-order");
    let sim = tenant_with_snippet_rules();
    let root = config(&[], &rules_xml(&[("N", "deny"), ("S", "allow")]));
    let dir = written(&base, &root, &opts(Some("Existing")));
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    let created = plan.contains("create Existing/security-rules/S\n");
    let warned = plan.lines().any(|l| {
        l.starts_with("? ")
            && l.contains("`S`")
            && (l.contains("order") || l.contains("evaluat") || l.contains("before"))
    });
    assert!(created || warned, "{plan}");
}

/// Security review of item 41: a converted rule of the post rulebase is
/// judged provided by a snippet rule, which the tenant evaluates at the
/// snippet's marker in the pre rulebase. A post rule (often the final
/// deny or catch-all) moved into the pre rulebase changes what matches
/// first, so it must not count as provided.
#[test]
fn rev41_sec_a_post_rule_is_not_provided_by_a_snippet_rule_in_the_pre_rulebase() {
    let base = Scratch::new("rev41-sec-post");
    let sim = tenant_with_snippet_rules();
    let pre = rules_xml(&[("N", "allow")]);
    let post = pre
        .replace("pre-rulebase", "post-rulebase")
        .replace("'N'", "'S'");
    let root = config(&[], &format!("{pre}{post}"));
    let dir = written(&base, &root, &opts(Some("Existing")));
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    assert!(
        plan.contains("create Existing/security-rules-post/S"),
        "{}\n{plan}",
        rev41_sec_lines(&plan, "security-rules-post").join("\n")
    );
}

/// Security review of item 41: a converted rule with other content than
/// the snippet's rule of its name (a `deny` where the snippet allows) is
/// not created by default, and the plan note tells the user that
/// creating it "would override those" and that "what names them is
/// held back". A rule overrides nothing (both would be evaluated) and
/// nothing names a rule, so the note hides that the tenant's policy now
/// allows what the converted rule denies.
#[test]
fn rev41_sec_the_note_for_a_rule_of_other_content_does_not_speak_of_overriding() {
    let base = Scratch::new("rev41-sec-note");
    let sim = tenant_with_snippet_rules();
    let root = config(&[], &rules_xml(&[("T", "deny")]));
    let dir = written(&base, &root, &opts(Some("Existing")));
    let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
    let note = plan
        .lines()
        .find(|l| l.starts_with("? Existing/security-rules") && l.contains("`T`"))
        .unwrap_or_else(|| panic!("no note for T\n{plan}"));
    assert!(!note.contains("override those"), "{note}");
    assert!(!note.contains("what names them is held back"), "{note}");
}

mod rev41_bugs {
    use super::*;

    fn entry(name: &str, action: &str) -> String {
        format!(
            "<entry name='{name}'><from><member>any</member></from><to><member>any\
                 </member></to><source><member>any</member></source><destination><member>\
                 any</member></destination><application><member>any</member></application>\
                 <service><member>any</member></service><action>{action}</action></entry>"
        )
    }

    /// A post rule is evaluated after every pre rule, and a snippet's
    /// rules sit at its marker in the pre rulebase (seen live), so a
    /// snippet rule of the same name does not provide a post rule.
    #[test]
    fn rev41_bug_a_post_rule_is_not_provided_by_a_snippet_rule() {
        let base = Scratch::new("rev41-post");
        let sim = tenant_with_snippet_rules();
        let more = format!(
            "<post-rulebase><security><rules>{}</rules></security></post-rulebase>",
            entry("S", "allow")
        );
        let root = config(&[], &more);
        let dir = written(&base, &root, &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(
            !text.contains("= Existing/security-rules-post/S"),
            "a post rule matched a pre-rulebase snippet rule:\n{text}"
        );
        let plan = import_of(&sim, &dir, Mode::DryRun, &plain());
        assert!(
            plan.contains("create Existing/security-rules-post/S"),
            "{plan}"
        );
    }

    /// The converted folder puts the deny rule `A` above the allow
    /// rule `S`. The snippet's `S` sits at its marker in `ngfw-shared`,
    /// above every rule of `Existing`, so skipping `S` lets it match
    /// before `A`: not the same policy, whatever the content.
    #[test]
    fn rev41_bug_a_provided_rule_below_a_created_rule_changes_the_order() {
        let base = Scratch::new("rev41-order");
        let sim = tenant_with_snippet_rules();
        let root = config(&[], &rules_xml(&[("A", "deny"), ("S", "allow")]));
        let dir = written(&base, &root, &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(
            !text.contains("= Existing/security-rules/S: already provided"),
            "S is called provided although it would now match before A:\n{text}"
        );
    }

    /// A rule of the converted shared folder (`All`) is listed as a
    /// copy in the device group's folder. The snippet attached to
    /// `ngfw-shared`, below `All`, does not provide the rule of `All`,
    /// so its copy in `Existing` must not be called provided either.
    #[test]
    fn rev41_bug_the_copy_of_a_rule_from_above_is_not_provided_by_a_snippet_below_it() {
        let base = Scratch::new("rev41-copy");
        let sim = tenant_with_snippet_rules();
        let root = xml::parse(&format!(
            "<config><shared><pre-rulebase><security><rules>{}</rules></security>\
                 </pre-rulebase></shared><devices><entry name='localhost.localdomain'>\
                 <device-group><entry name='DG'/></device-group></entry></devices></config>",
            entry("S", "allow")
        ))
        .unwrap();
        let dir = written(&base, &root, &opts(Some("Existing")));
        let (_, text) = diff_of(&sim, &dir);
        assert!(
            !text.contains("= Existing/security-rules/S (folder All)"),
            "the copy is provided while its own rule in All is not:\n{text}"
        );
    }

    /// The `~` body of a rule leaves out the keys the server gave the
    /// snippet's rule, as the `same` check does, or every rule with
    /// other content shows `policy_type`, `log_end`, and `log_setting`
    /// as differences that are none.
    #[test]
    fn rev41_bug_the_other_content_body_shows_the_server_defaults() {
        let base = Scratch::new("rev41-defaults");
        let sim = bare_tenant();
        sim.add_snippet("snip");
        let mut rule = snippet_rule("T", "allow");
        if let crate::json::Value::Object(m) = &mut rule {
            m.insert("policy_type".into(), json!("Security"));
            m.insert("log_end".into(), json!(true));
            m.insert("log_setting".into(), json!("Cortex Data Lake"));
        }
        sim.seed("security-rules", Home::snippet("snip"), &rule);
        sim.attach("ngfw-shared", "snip");
        let root = config(&[], &rules_xml(&[("T", "deny")]));
        let dir = written(&base, &root, &opts(Some("Existing")));
        let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
        assert!(text.contains("~ Existing/security-rules/T"), "{text}");
        assert!(!text.contains("+log_end"), "{text}");
        assert!(!text.contains("+policy_type"), "{text}");
    }

    /// Control: a snippet attached to a sibling folder provides nothing.
    #[test]
    fn rev41_ok_a_snippet_of_a_sibling_provides_nothing() {
        let base = Scratch::new("rev41-sibling");
        let sim = bare_tenant();
        sim.add_folder("Other", "ngfw-shared");
        sim.add_snippet("snip");
        sim.seed(
            "security-rules",
            Home::snippet("snip"),
            &snippet_rule("S", "allow"),
        );
        sim.attach("Other", "snip");
        let root = config(&[], &rules_xml(&[("S", "allow")]));
        let dir = written(&base, &root, &opts(Some("Existing")));
        let (_, text) = diff_of(&sim, &dir);
        assert!(!text.contains("= Existing/security-rules/S"), "{text}");
        assert!(text.contains("D Existing/security-rules/S"), "{text}");
    }
}

/// A security rule entry `name` with `action` and the extra elements
/// `more`.
fn rule_entry(name: &str, action: &str, more: &str) -> String {
    format!(
        "<entry name='{name}'><from><member>any</member></from><to><member>any</member>\
             </to><source><member>any</member></source><destination><member>any</member>\
             </destination><application><member>any</member></application><service><member>\
             any</member></service><action>{action}</action>{more}</entry>"
    )
}

/// The text `diff` prints for `a` against `b`, limited to the folder
/// `Existing` and to `collections`; `b` may be `tenant:lab` on `sim`.
fn diff_limited(sim: &Sim, a: &std::path::Path, b: &str, collections: &[String]) -> String {
    let mut out = Vec::new();
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    diff::run_in(
        a.to_str().unwrap(),
        b,
        &["Existing".to_string()],
        collections,
        &[],
        &mut connect,
        &mut out,
    )
    .unwrap();
    String::from_utf8(out).unwrap()
}

/// Mutation review of item 41: the line of folders goes on past the
/// first parent, so a snippet attached to `All` provides a rule of a
/// folder two levels below.
#[test]
fn rev41_mut_a_snippet_two_folders_up_provides_a_rule() {
    let base = Scratch::new("rev41-mut-two-up");
    let sim = bare_tenant();
    sim.add_snippet("snip");
    sim.seed(
        "security-rules",
        Home::snippet("snip"),
        &snippet_rule("S", "allow"),
    );
    sim.attach("All", "snip");
    let dir = written(
        &base,
        &config(&[], &rules_xml(&[("S", "allow")])),
        &opts(Some("Existing")),
    );
    let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
    let wanted = "= Existing/security-rules/S: already provided by snippet `snip` with the \
                      same content\n";
    assert!(text.contains(wanted), "{text}");
    // Limited to one collection, the tenant side reads no folder
    // definitions, and its tree alone says that `All` is above.
    let text = diff_limited(&sim, &dir, "tenant:lab", &["security-rules".to_string()]);
    assert!(text.contains(wanted), "{text}");
}

/// Mutation review of item 41: a key of the server's defaults that the
/// converted rule sets itself is compared, and one the provider holds
/// with another value than the default, or a default of another
/// rulebase, is other content.
#[test]
fn rev41_mut_only_the_server_defaults_of_the_rulebase_are_left_out() {
    let base = Scratch::new("rev41-mut-defaults");
    let sim = bare_tenant();
    sim.add_snippet("snip");
    let custom = json!({"name": "L", "action": "allow", "from": ["any"], "to": ["any"],
               "source": ["any"], "destination": ["any"], "application": ["any"],
               "service": ["any"], "log_setting": "lf-custom"});
    let user = json!({"name": "U", "action": "allow", "from": ["any"], "to": ["any"],
               "source": ["any"], "destination": ["any"], "application": ["any"],
               "service": ["any"], "source_user": ["any"]});
    for rule in [snippet_rule("E", "allow"), custom, user] {
        sim.seed("security-rules", Home::snippet("snip"), &rule);
    }
    sim.attach("ngfw-shared", "snip");
    let rules = format!(
        "<pre-rulebase><security><rules>{}{}{}</rules></security></pre-rulebase>",
        rule_entry("E", "allow", "<log-end>yes</log-end>"),
        rule_entry("L", "allow", ""),
        rule_entry("U", "allow", "")
    );
    let dir = written(&base, &config(&[], &rules), &opts(Some("Existing")));
    let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
    assert!(
        text.contains("= Existing/security-rules/E: already provided by snippet `snip`"),
        "{text}"
    );
    assert!(
        text.contains(
            "~ Existing/security-rules/L: snippet `snip` has a rule of this name with other \
                 content"
        ),
        "{text}"
    );
    // `L` has other content, so a rule below it is not provided (it
    // would move above `L`); `U` is compared alone.
    let alone = Scratch::new("rev41-mut-defaults-u");
    let rules = format!(
        "<pre-rulebase><security><rules>{}</rules></security></pre-rulebase>",
        rule_entry("U", "allow", "")
    );
    let dir = written(&alone, &config(&[], &rules), &opts(Some("Existing")));
    let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
    assert!(
        text.contains(
            "~ Existing/security-rules/U: snippet `snip` has a rule of this name with other \
                 content"
        ),
        "{text}"
    );
}

/// Mutation review of item 41: a tenant folder of the converted name
/// below another parent than the conversion gives it has no provider
/// of a rule.
#[test]
fn rev41_mut_a_folder_below_another_parent_has_no_rule_provider() {
    let base = Scratch::new("rev41-mut-other-parent");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Existing", "All")]);
    sim.add_snippet("snip");
    sim.seed(
        "security-rules",
        Home::snippet("snip"),
        &snippet_rule("S", "allow"),
    );
    sim.attach("All", "snip");
    let dir = written(
        &base,
        &config(&[], &rules_xml(&[("S", "allow")])),
        &opts(Some("Existing")),
    );
    let (_, text) = diff_in(&sim, &dir, &["Existing".to_string()]);
    assert!(text.contains("D Existing/security-rules/S"), "{text}");
    assert!(!text.contains("already provided"), "{text}");
}

/// Mutation review of item 41: against a snapshot without folder
/// definitions (exported with `--folder`), the line of folders follows
/// the parents the converted side defines.
#[test]
fn rev41_mut_a_snapshot_without_definitions_walks_the_converted_parents() {
    let base = Scratch::new("rev41-mut-no-definitions");
    let sim = tenant_with_snippet_rules();
    let exported = base.join("exported");
    crate::export::export(
        &mut sim.client(),
        "tsg-lab",
        &exported,
        &["Existing".to_string()],
    )
    .unwrap();
    let dir = written(
        &base,
        &config(&[], &rules_xml(&[("S", "allow")])),
        &opts(Some("Existing")),
    );
    let text = diff_limited(&sim, &dir, exported.to_str().unwrap(), &[]);
    assert!(
        text.contains(
            "= Existing/security-rules/S: already provided by snippet `snip` with the same \
                 content\n"
        ),
        "{text}"
    );
}

/// Mutation review of item 41: against a snapshot without snippet data
/// (written before snippets were exported) no rule is provided.
#[test]
fn rev41_mut_a_snapshot_without_snippet_data_provides_no_rule() {
    let base = Scratch::new("rev41-mut-no-snippets");
    let sim = tenant_with_snippet_rules();
    let exported = base.join("exported");
    crate::export::export(
        &mut sim.client(),
        "tsg-lab",
        &exported,
        &["Existing".to_string()],
    )
    .unwrap();
    let path = exported.join("manifest.yaml");
    let mut manifest = crate::yaml::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let map = manifest.as_object_mut().unwrap();
    for key in [
        "attached_snippets",
        "snippets",
        "skipped_snippets",
        "snippet_collections",
    ] {
        map.remove(key);
    }
    if let Some(Value::Array(files)) = map.get_mut("files") {
        files.retain(|f| !f.as_str().unwrap_or_default().starts_with("snippets/"));
    }
    std::fs::write(&path, crate::yaml::emit(&manifest)).unwrap();
    let _ = std::fs::remove_dir_all(exported.join("snippets"));
    let dir = written(
        &base,
        &config(&[], &rules_xml(&[("S", "allow")])),
        &opts(Some("Existing")),
    );
    let text = diff_limited(&sim, &dir, exported.to_str().unwrap(), &[]);
    assert!(!text.contains("security-rules/S: "), "{text}");
    assert!(text.contains("D Existing/security-rules/S"), "{text}");
}

/// Mutation review of item 41: a snippet the other side did not read
/// (a predefined one, read without predefined content) is passed over,
/// and the next snippet of the folder still provides the rule.
#[test]
fn rev41_mut_an_unread_snippet_does_not_hide_the_next_one() {
    let base = Scratch::new("rev41-mut-unread");
    let sim = tenant_with_snippet_rules();
    sim.add_predefined_snippet("aaa");
    sim.attach("ngfw-shared", "aaa");
    let exported = base.join("exported");
    crate::export::export_default(&mut sim.client(), "tsg-lab", &exported, &[], &[], &[]).unwrap();
    let dir = written(
        &base,
        &config(&[], &rules_xml(&[("S", "allow")])),
        &opts(Some("Existing")),
    );
    let text = diff_limited(&sim, &dir, exported.to_str().unwrap(), &[]);
    assert!(
        text.contains(
            "= Existing/security-rules/S: already provided by snippet `snip` with the same \
                 content\n"
        ),
        "{text}"
    );
}
