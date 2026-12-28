use super::*;
use crate::import::{self, Limits, Mode};
use crate::json::json;
use crate::scratch::Scratch;
use crate::sim::{Home, Sim};

fn defaults() -> Options {
    Options {
        shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
        ..Options::default()
    }
}

fn doc(groups: &str, templates: &str, parents: &str) -> Element {
    xml::parse(&format!(
        "<config><shared/><devices><entry name='localhost.localdomain'>\
             <device-group>{groups}</device-group><template>{templates}</template>\
             </entry></devices><readonly><devices><entry name='localhost.localdomain'>\
             <device-group>{parents}</device-group></entry></devices></readonly></config>"
    ))
    .unwrap()
}

fn tmpl(name: &str, devices: &str) -> String {
    format!(
        "<entry name='{name}'><config><devices><entry name='localhost.localdomain'>\
             {devices}</entry></devices></config></entry>"
    )
}

fn dry_run(sim: &Sim, dir: &std::path::Path) -> std::result::Result<String, String> {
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
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        Mode::DryRun,
        &mut connect,
        &mut out,
        &mut notices,
    );
    let out = String::from_utf8(out).unwrap();
    match result {
        Ok(()) => Ok(out),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// With the default tree a top device group is defined below
/// `ngfw-shared`, which the conversion does not hold, so the planner's
/// check for a tenant folder below another parent does not apply. A
/// device group named like a folder the tenant has elsewhere (the model
/// tenant's `Mobile Users` below `All`) is
/// then imported into that folder, and its rule is created there.
#[test]
fn sec_review_a_device_group_named_like_a_tenant_folder_elsewhere_is_not_imported_into_it() {
    let rule = "<pre-rulebase><security><rules><entry name='allow-all'>\
            <from><member>any</member></from><to><member>any</member></to>\
            <source><member>any</member></source><destination><member>any</member></destination>\
            <source-user><member>any</member></source-user><category><member>any</member>\
            </category><application><member>any</member></application>\
            <service><member>any</member></service><action>allow</action></entry></rules>\
            </security></pre-rulebase>";
    let root = doc(
        &format!("<entry name='Mobile Users'>{rule}</entry>"),
        "",
        "",
    );
    let converted = match convert(&root, &defaults()) {
        // A refusal by `convert` is one way to close this.
        Err(_) => return,
        Ok(c) => c,
    };
    let base = Scratch::new("sec-review-dg-name");
    let dir = base.join("converted");
    crate::export::write_built(&dir, &converted.manifest, &converted.files).unwrap();
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Mobile Users", "All")]);
    sim.seed(
        "security-rules",
        Home::folder("Mobile Users"),
        &json!({"name": "deny-all", "action": "deny", "from": ["any"], "to": ["any"],
                "source": ["any"], "destination": ["any"], "application": ["any"],
                "category": ["any"], "service": ["any"], "source_user": ["any"]}),
    );
    // A plan that fails is the other way to close it.
    let Ok(plan) = dry_run(&sim, &dir) else {
        return;
    };
    assert!(
        !plan.contains("create Mobile Users/security-rules/allow-all"),
        "the converted snapshot puts `Mobile Users` below ngfw-shared, the tenant has it \
             below All, and the plan writes into it all the same:\n{plan}"
    );
}

/// `containers` refuses a device group whose folder is the device-group
/// parent, but the folder that is added for a group's own firewalls is
/// not checked, so the definitions can form a loop.
#[test]
fn sec_review_a_firewalls_folder_never_is_the_device_group_parent() {
    let net = |v: &str| {
        format!(
            "<network><interface><loopback><units><entry name='loopback.1'/></units>\
                 </loopback></interface><virtual-router><entry name='{v}'><interface>\
                 <member>ethernet1/1</member></interface></entry></virtual-router></network>"
        )
    };
    let root = doc(
        "<entry name='DG-A'><reference-templates><member>T-A</member>\
             </reference-templates></entry><entry name='DG-B'><reference-templates>\
             <member>T-B</member></reference-templates></entry>",
        &format!("{}{}", tmpl("T-A", &net("vr-a")), tmpl("T-B", &net("vr-b"))),
        "<entry name='DG-A'/><entry name='DG-B'><parent-dg>DG-A</parent-dg></entry>",
    );
    let opts = Options {
        device_group_parent: Some("DG-A-firewalls".to_string()),
        ..defaults()
    };
    let Ok(c) = convert(&root, &opts) else { return };
    let defs = &c
        .files
        .iter()
        .find(|(d, n, _)| d == "tenant/setup" && *n == "folders")
        .unwrap()
        .2;
    let parent_of = |name: &str| {
        defs.iter()
            .find(|d| d["name"].as_str() == Some(name))
            .and_then(|d| d["parent"].as_str())
    };
    assert!(
        !(parent_of("DG-A") == Some("DG-A-firewalls")
            && parent_of("DG-A-firewalls") == Some("DG-A")),
        "the folder definitions form a loop: {defs:?}"
    );
}

/// An interface whose PAN-OS name starts with `$` keeps its name
/// unchecked and is not counted among the names that are taken, so
/// another interface gets the same `$` name.
#[test]
fn sec_review_an_interface_named_with_a_dollar_does_not_share_its_name() {
    let ethernet = "<network><interface><ethernet>\
            <entry name='$ethernet1_1'><comment>a</comment></entry>\
            <entry name='ethernet1/1'><comment>b</comment></entry>\
            </ethernet></interface></network>";
    let root = doc(
        "<entry name='DG'><reference-templates><member>T</member></reference-templates>\
             </entry>",
        &tmpl("T", ethernet),
        "",
    );
    let c = convert(&root, &defaults()).unwrap();
    let names: Vec<&str> = c
        .files
        .iter()
        .filter(|(d, n, _)| d == "DG" && *n == "ethernet-interfaces")
        .flat_map(|(_, _, items)| items.iter())
        .filter_map(|i| i["name"].as_str())
        .collect();
    let distinct: BTreeSet<&str> = names.iter().copied().collect();
    assert_eq!(names.len(), distinct.len(), "{names:?}");
}

/// Interfaces whose PAN-OS names give one `$` name are numbered by
/// counting up from 2 for each of them, which is quadratic.
#[test]
fn sec_review_many_interfaces_of_one_variable_name_convert_in_seconds() {
    let n = 20_000;
    let marks = ['/', ':', '!', '+', '=', ',', ';', '@'];
    // `a<mark><digits>` with the mark at another place gives the same
    // `$` name for many different PAN-OS names.
    let mut entries = String::new();
    for i in 0..n {
        let mut name: Vec<char> = "x".repeat(16).chars().collect();
        let mut bits = i;
        for slot in name.iter_mut() {
            *slot = marks[bits % marks.len()];
            bits /= marks.len();
        }
        let name: String = name.into_iter().collect();
        entries.push_str(&format!("<entry name='{name}'/>"));
    }
    let root = doc(
        "<entry name='DG'><reference-templates><member>T</member></reference-templates>\
             </entry>",
        &tmpl(
            "T",
            &format!("<network><interface><ethernet>{entries}</ethernet></interface></network>"),
        ),
        "",
    );
    // The same number of interfaces with names that give different
    // `$` names, for comparison.
    let plain: String = (0..n).map(|i| format!("<entry name='e{i}'/>")).collect();
    let control = doc(
        "<entry name='DG'><reference-templates><member>T</member></reference-templates>\
             </entry>",
        &tmpl(
            "T",
            &format!("<network><interface><ethernet>{plain}</ethernet></interface></network>"),
        ),
        "",
    );
    let started = std::time::Instant::now();
    convert(&control, &defaults()).unwrap();
    let control_took = started.elapsed();
    let started = std::time::Instant::now();
    let c = convert(&root, &defaults()).unwrap();
    let took = started.elapsed();
    assert_eq!(
        c.report.counts[&("DG".to_string(), "ethernet-interfaces")],
        n
    );
    assert!(
        took.as_secs() < 20,
        "{n} interfaces of one `$` name took {took:?}; {n} of different names took \
             {control_took:?}"
    );
}

/// Every name of the two fixtures with a bidi override behind it: the
/// whole report, with `--verbose`, must come out escaped.
#[test]
fn sec_review_no_name_of_a_hostile_config_reaches_the_report_unescaped() {
    for file in ["panorama.xml", "subinterfaces.xml"] {
        let path = format!(
            "{}/tests/fixtures/panorama/{file}",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(path).unwrap();
        let root = xml::parse(&text).unwrap();
        let mut keep: BTreeSet<String> =
            ["localhost.localdomain".to_string()].into_iter().collect();
        for area in ["device-group", "template", "template-stack"] {
            for from in [
                vec!["devices", "entry", area],
                vec!["readonly", "devices", "entry", area],
            ] {
                if let Some(e) = root.at(&from) {
                    for entry in e.entries(&[]) {
                        keep.extend(entry.attr("name").map(str::to_string));
                    }
                }
            }
        }
        let mut hostile = String::new();
        let mut rest = text.as_str();
        let mut changed = 0;
        loop {
            let next = ["entry name=\"", "<member>"]
                .iter()
                .filter_map(|m| rest.find(m).map(|at| (at, m.len())))
                .min();
            let Some((at, len)) = next else { break };
            let (head, tail) = rest.split_at(at + len);
            hostile.push_str(head);
            let end = tail.find(['"', '<']).unwrap();
            let name = &tail[..end];
            hostile.push_str(name);
            if !keep.contains(name) && !name.starts_with("vsys") && !name.is_empty() {
                hostile.push_str("&#x202E;");
                changed += 1;
            }
            rest = &tail[end..];
        }
        hostile.push_str(rest);
        assert!(changed > 20, "{file}: {changed}");
        let root = xml::parse(&hostile).unwrap();
        let c = match convert(&root, &defaults()) {
            Ok(c) => c,
            Err(e) => panic!("{file}: {}", printable(&format!("{e:#}"))),
        };
        let report = c.report.render(true);
        assert!(
            report.contains("\\u{202e}"),
            "{file}: no escaped name in the report"
        );
        let lines: Vec<&str> = report.lines().filter(|l| l.contains('\u{202e}')).collect();
        assert!(
            lines.is_empty(),
            "{file}: {} raw lines, first: {:?}",
            lines.len(),
            lines.first()
        );
        for folder in &c.manifest.folders {
            assert!(!folder.name.contains('\u{202e}') && !folder.dir.contains('\u{202e}'));
        }
    }
}
