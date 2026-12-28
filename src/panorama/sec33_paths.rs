use super::*;

/// Two top device groups, DG-A and DG-B.
fn two() -> Element {
    xml::parse(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG-A'><address><entry name='a'><fqdn>a.example.com</fqdn></entry>\
             </address></entry><entry name='DG-B'><address><entry name='b'><fqdn>\
             b.example.com</fqdn></entry></address><pre-rulebase><security><rules>\
             <entry name='b-allow'><from><member>any</member></from><to><member>any</member>\
             </to><source><member>any</member></source><destination><member>any</member>\
             </destination><application><member>any</member></application><service>\
             <member>any</member></service><action>allow</action></entry></rules>\
             </security></pre-rulebase></entry></device-group></entry></devices></config>",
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

/// sec33: `--create-parents` refuses a path element that is a folder
/// the conversion makes, but a path without the flag takes it: DG-A's
/// folder is defined below DG-B's folder, so an import creates it there
/// and DG-A's firewalls get DG-B's rules (`b-allow`) and objects.
#[test]
fn sec33_a_path_through_another_converted_folder_is_refused_without_create_parents() {
    let opts = mapped(&[("DG-A", "DG-B/aws")], false);
    match convert(&two(), &opts) {
        Err(_) => {}
        Ok(c) => {
            let setup = c.files.iter().find(|(d, _, _)| d == "tenant/setup");
            let defs: Vec<String> = setup
                .map(|(_, _, i)| i.iter().map(json::to_string).collect())
                .unwrap_or_default();
            panic!(
                "DG-A's folder is placed below the folder of the sibling device group \
                     DG-B: {defs:?}"
            );
        }
    }
}

/// sec33: the same path, imported: the plan creates DG-B and then
/// DG-A's folder `aws` below it, so `aws` inherits DG-B's rule.
#[test]
fn sec33_an_import_never_creates_a_device_group_folder_below_a_sibling_group() {
    use crate::import::{self, Limits, Mode};
    use crate::scratch::Scratch;
    use crate::sim::Sim;
    let base = Scratch::new("sec33-sibling");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    // Fix pass: the conversion itself refuses this path now, which is
    // the safe outcome, so a refused conversion passes too.
    let Ok(c) = convert(&two(), &mapped(&[("DG-A", "DG-B/aws")], false)) else {
        return;
    };
    let dir = base.join("converted");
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
    if r.is_err() {
        return;
    }
    let creates_below_sibling =
        out.contains("create tenant setup/folders/aws") && out.contains("+parent: DG-B");
    assert!(!creates_below_sibling, "{out}");
}

/// sec33: the collision check of `--create-parents` compares folder
/// names exactly, while snapshot directories may not differ only in
/// letter case. `dg-b` is defined as a new empty parent next to the
/// converted folder `DG-B`.
#[test]
fn sec33_a_path_element_that_differs_from_a_converted_folder_only_in_case_is_refused() {
    let opts = mapped(&[("DG-A", "dg-b/aws")], true);
    assert!(
        convert(&two(), &opts).is_err(),
        "the parent `dg-b` was defined next to the converted folder `DG-B`"
    );
}
