use super::*;
use crate::import::{self, Consent, Limits, Mode};
use crate::json::json;
use crate::scratch::Scratch;
use crate::sim::{Home, Sim};

/// `shared` with the address `S`, DG-TOP with `X` and `T`, and DG-CHILD
/// below DG-TOP.
fn tree() -> Element {
    xml::parse(
        "<config><shared><address><entry name='S'><fqdn>s.example.com</fqdn></entry>\
             </address></shared><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-TOP'><address><entry name='X'><fqdn>x.example.com</fqdn></entry>\
             <entry name='T'><fqdn>t.example.com</fqdn></entry></address><address-group>\
             <entry name='G'><static><member>X</member></static></entry></address-group></entry>\
             <entry name='DG-CHILD'><address><entry name='C'><fqdn>c.example.com</fqdn>\
             </entry></address></entry></device-group></entry></devices><readonly><devices>\
             <entry name='localhost.localdomain'><device-group><entry name='DG-TOP'/>\
             <entry name='DG-CHILD'><parent-dg>DG-TOP</parent-dg></entry></device-group>\
             </entry></devices></readonly></config>",
    )
    .unwrap()
}

fn mapped(maps: &[(&str, &str)], create: bool) -> Options {
    Options {
        shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
        device_groups: maps
            .iter()
            .map(|(f, t)| (f.to_string(), t.to_string()))
            .collect(),
        create_parents: create,
        ..Options::default()
    }
}

fn definitions(c: &Converted) -> Vec<(String, String)> {
    let setup = c
        .files
        .iter()
        .find(|(d, _, _)| d == "tenant/setup")
        .unwrap();
    let mut out: Vec<(String, String)> = setup
        .2
        .iter()
        .map(|v| {
            (
                v["name"].as_str().unwrap().to_string(),
                v["parent"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = list
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    out.sort();
    out
}

fn failure(opts: &Options) -> String {
    match convert(&tree(), opts) {
        Ok(_) => panic!("converted"),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn a_path_puts_the_folder_below_its_next_to_last_element() {
    let c = convert(&tree(), &mapped(&[("DG-TOP", "Cloud-x/aws")], false)).unwrap();
    assert_eq!(
        definitions(&c),
        pairs(&[("aws", "Cloud-x"), ("DG-CHILD", "aws")])
    );
    assert_eq!(c.manifest.filter, ["All", "aws", "DG-CHILD"]);
    // The folder still sees what `shared` defines.
    let file = c
        .files
        .iter()
        .find(|(d, n, _)| d == "aws" && *n == "addresses");
    let names: Vec<(&str, &str)> = file
        .unwrap()
        .2
        .iter()
        .map(|v| (v["name"].as_str().unwrap(), v["folder"].as_str().unwrap()))
        .collect();
    assert!(names.contains(&("S", "All")), "{names:?}");
}

#[test]
fn create_parents_defines_every_element_but_the_first_that_exists() {
    let c = convert(&tree(), &mapped(&[("DG-TOP", "Cloud-x/mid/aws")], true)).unwrap();
    assert_eq!(
        definitions(&c),
        pairs(&[
            ("Cloud-x", "ngfw-shared"),
            ("mid", "Cloud-x"),
            ("aws", "mid"),
            ("DG-CHILD", "aws")
        ])
    );
    for first in ["ngfw-shared", "All"] {
        let path = format!("{first}/mid/aws");
        let c = convert(&tree(), &mapped(&[("DG-TOP", path.as_str())], true)).unwrap();
        assert_eq!(
            definitions(&c),
            pairs(&[("mid", first), ("aws", "mid"), ("DG-CHILD", "aws")]),
            "{first}"
        );
    }
}

#[test]
fn a_child_group_takes_a_path_only_below_the_folder_of_its_parent() {
    let maps = [("DG-TOP", "Cloud-x/aws"), ("DG-CHILD", "aws/kid")];
    let c = convert(&tree(), &mapped(&maps, false)).unwrap();
    assert_eq!(
        definitions(&c),
        pairs(&[("aws", "Cloud-x"), ("kid", "aws")])
    );
    let maps = [("DG-CHILD", "Other/kid")];
    let e = failure(&mapped(&maps, false));
    assert!(
        e.contains("device group `DG-CHILD` is below device group `DG-TOP`"),
        "{e}"
    );
}

#[test]
fn a_bad_path_fails_before_anything_is_written() {
    for (path, says) in [
        ("Cloud-x//aws", "an empty element"),
        ("/aws", "an empty element"),
        ("Cloud-x/", "an empty element"),
        ("a/b/a", "names `a` twice"),
        ("a/b/c/d/e", "has 5 elements"),
        ("Cl@ud/aws", "does not match the SCM pattern"),
        (
            "Mobile Users/aws",
            "`Mobile Users` is a folder every tenant has",
        ),
        ("x/ngfw-shared/aws", "only the first element"),
    ] {
        let e = failure(&mapped(&[("DG-TOP", path)], true));
        assert!(e.contains(says), "{path}: {e}");
    }
    let e = failure(&mapped(&[("DG-TOP", "aws")], true));
    assert!(e.contains("--create-parents"), "{e}");
}

#[test]
fn the_depth_warning_and_the_parent_note_count_the_path() {
    let c = convert(&tree(), &mapped(&[("DG-TOP", "a/b/c/aws")], false)).unwrap();
    let text = c.report.render(false);
    assert!(
        text.contains("warning: folder `DG-CHILD` is at level 5 below `ngfw-shared`"),
        "{text}"
    );
    // One element less puts the child at level 4, which SCM takes.
    let c = convert(&tree(), &mapped(&[("DG-TOP", "a/b/aws")], false)).unwrap();
    let text = c.report.render(false);
    assert!(!text.contains("warning: folder"), "{text}");
    assert!(!text.contains("goes to `a/b/aws`"), "{text}");
    let opts = Options {
        shared_folder: "Cloud-x".to_string(),
        ..mapped(&[("DG-TOP", "Other/aws")], false)
    };
    let text = convert(&tree(), &opts).unwrap().report.render(false);
    assert!(
        text.contains(
            "note: device group `DG-TOP` goes to `Other/aws`, so in the tenant `Other` must \
                 be `Cloud-x` or a folder below it"
        ),
        "{text}"
    );
}

#[test]
fn an_import_creates_the_parents_first_and_leaves_out_what_all_provides() {
    let base = Scratch::new("paths33-import");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    sim.seed(
        "addresses",
        Home::folder("All"),
        &json!({"name": "X", "fqdn": "x.example.com"}),
    );
    let only = Options {
        only_groups: vec!["DG-TOP".to_string()],
        ..mapped(&[("DG-TOP", "Cloud-x/aws")], true)
    };
    let dir = base.join("converted");
    let c = convert(&tree(), &only).unwrap();
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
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
    let run = |mode: Mode| {
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        let r = import::run_for(
            "lab",
            dir.to_str().unwrap(),
            &limits,
            mode,
            &mut connect,
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        r.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
        out
    };
    let plan = run(Mode::DryRun);
    let parent = plan.find("create tenant setup/folders/Cloud-x\n");
    let child = plan.find("create tenant setup/folders/aws\n");
    assert!(parent.is_some() && parent < child, "{plan}");
    assert!(plan.contains("create aws/addresses/T\n"), "{plan}");
    assert!(!plan.contains("create aws/addresses/X\n"), "{plan}");
    // `G` names `X`, which the new folders list from `All`.
    assert!(plan.contains("create aws/address-groups/G\n"), "{plan}");
    assert!(!plan.contains("names `X`"), "{plan}");
    sim.know(["X", "T", "G", "C"].map(str::to_string));
    run(Mode::Apply(Consent::Yes));
    assert!(sim.written().iter().all(|w| w.status < 300));
    let below = sim.folders_seeing(&Home::folder("Cloud-x"));
    assert!(below.contains(&"aws".to_string()), "{below:?}");
}

/// A port the tenant's `ngfw-shared` holds is seen two folders down from
/// a parent that `--create-parents` defines, so the folder below it
/// starts from what the tenant lists above.
#[test]
fn a_port_taken_above_a_created_parent_holds_back_the_interface() {
    let base = Scratch::new("paths33-port");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    sim.seed(
        "ethernet-interfaces",
        Home::folder("ngfw-shared"),
        &json!({"name": "$eth-internet", "default_value": "ethernet1/1", "layer3": {}}),
    );
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/panorama/panorama.xml"
    );
    let root = xml::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
    let opts = Options {
        only_groups: vec!["DG-BRANCH".to_string()],
        ..mapped(&[("DG-BRANCH", "Cloud-x/BR")], true)
    };
    let dir = base.join("converted");
    let c = convert(&root, &opts).unwrap();
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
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
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let r = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        Mode::DryRun,
        &mut connect,
        &mut out,
        &mut notices,
    );
    let out = String::from_utf8(out).unwrap();
    r.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
    assert!(
        !out.contains("create BR/ethernet-interfaces/$ethernet1_1\n"),
        "{out}"
    );
    assert!(
        out.contains("? BR/ethernet-interfaces/$ethernet1_1: the tenant's"),
        "{out}"
    );
}

/// Mutation review: an element of a path that is also a folder the
/// conversion makes is refused when it would be defined.
#[test]
fn mut33_a_path_element_that_is_a_converted_folder_is_refused() {
    let e = failure(&mapped(&[("DG-TOP", "DG-CHILD/aws")], true));
    assert!(
        e.contains("`DG-CHILD` of the folder path `DG-CHILD/aws` is also a folder"),
        "{e}"
    );
}

/// Mutation review: two paths that put one folder below two parents are
/// refused.
#[test]
fn mut33_two_paths_that_disagree_about_a_parent_are_refused() {
    let root = xml::parse(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-A'/><entry name='DG-B'/></device-group></entry></devices>\
             </config>",
    )
    .unwrap();
    let opts = mapped(&[("DG-A", "a/x/aws"), ("DG-B", "b/x/gcp")], true);
    let e = match convert(&root, &opts) {
        Ok(_) => panic!("converted"),
        Err(e) => format!("{e:#}"),
    };
    assert!(e.contains("put `x` below both"), "{e}");
}

/// Mutation review: `--create-parents` defines the parents of a top
/// device group's path only; a child group's path starts at its
/// parent's folder, which the conversion defines already.
#[test]
fn mut33_create_parents_leaves_the_path_of_a_child_group_alone() {
    let maps = [("DG-TOP", "Cloud-x/aws"), ("DG-CHILD", "aws/kid")];
    let c = convert(&tree(), &mapped(&maps, true)).unwrap();
    assert_eq!(
        definitions(&c),
        pairs(&[
            ("Cloud-x", "ngfw-shared"),
            ("aws", "Cloud-x"),
            ("kid", "aws")
        ])
    );
}

/// Mutation review: a path that starts at `ngfw-shared` or at `All`
/// counts from there, so four levels give no depth warning, also when
/// the device groups go below another parent, which counts as level 1.
#[test]
fn mut33_a_path_from_the_device_group_parent_counts_from_it() {
    for (parent, path) in [(None, "ngfw-shared/b/c/aws"), (Some("Mid"), "All/b/c/aws")] {
        let opts = Options {
            device_group_parent: parent.map(str::to_string),
            ..mapped(&[("DG-TOP", path)], false)
        };
        let text = convert(&tree(), &opts).unwrap().report.render(false);
        assert!(!text.contains("warning: folder"), "{parent:?}: {text}");
    }
}

/// Mutation review: with the shared folder `All` every folder sees it,
/// so a path gets no note about the shared objects.
#[test]
fn mut33_a_path_below_all_gets_no_shared_note() {
    let c = convert(&tree(), &mapped(&[("DG-TOP", "Other/aws")], false)).unwrap();
    let text = c.report.render(false);
    assert!(!text.contains("goes to `Other/aws`"), "{text}");
}

/// Mutation review: a child group's path is counted below its parent's
/// folder, not from the first element of the path.
#[test]
fn mut33_a_child_path_is_counted_below_its_parent() {
    let maps = [("DG-TOP", "a/b/c/aws"), ("DG-CHILD", "aws/kid")];
    let c = convert(&tree(), &mapped(&maps, false)).unwrap();
    let text = c.report.render(false);
    assert!(
        text.contains("warning: folder `kid` is at level 5 below `ngfw-shared`"),
        "{text}"
    );
}
