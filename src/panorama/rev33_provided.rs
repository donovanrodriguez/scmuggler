use super::*;
use crate::diff;
use crate::scratch::Scratch;
use crate::sim::{Home, Sim};

fn dg(inner: &str) -> Element {
    xml::parse(&format!(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'>{inner}</entry></device-group></entry></devices></config>"
    ))
    .unwrap()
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

fn sim(existing: bool) -> Sim {
    let mut folders = vec![("All", ""), ("ngfw-shared", "All")];
    if existing {
        folders.push(("Existing", "ngfw-shared"));
    }
    Sim::new(&folders)
}

fn written(base: &Scratch, root: &Element, opts: &Options) -> std::path::PathBuf {
    let dir = base.join("converted");
    let c = convert(root, opts).unwrap();
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
    dir
}

fn diff_of(sim: &Sim, dir: &std::path::Path) -> String {
    let mut out = Vec::new();
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    diff::run_in(
        dir.to_str().unwrap(),
        "tenant:lab",
        &[],
        &[],
        &[],
        &mut connect,
        &mut out,
    )
    .unwrap();
    String::from_utf8(out).unwrap()
}

/// Both sides hold the placeholder at a secret path, so `written_form`
/// cannot tell two lists with different passwords apart, and the line
/// says `same content`. Before item 33 the import said that the object
/// holds a secret and is to be created by hand.
#[test]
fn rev33_an_object_with_a_secret_is_never_provided_with_the_same_content() {
    let base = Scratch::new("rev33-secret");
    let sim = sim(true);
    let root = dg("<external-list><entry name='E'><type><ip><url>\
                       https://lists.example.com/e.txt</url><recurring><five-minute/>\
                       </recurring><auth><username>u</username><password>-AQ==panorama\
                       </password></auth></ip></type></entry></external-list>");
    let c = convert(&root, &opts(Some("Existing"))).unwrap();
    let mut edl = c
        .files
        .iter()
        .find(|(d, n, _)| d == "Existing" && *n == "external-dynamic-lists")
        .map(|(_, _, i)| i[0].clone())
        .expect("precondition: the list is converted");
    let fields = edl.as_object_mut().unwrap();
    fields.remove("folder");
    fields
        .get_mut("type")
        .and_then(|t| t.get_mut("ip"))
        .and_then(|t| t.get_mut("auth"))
        .and_then(Value::as_object_mut)
        .unwrap()
        .insert("password".into(), "tenant-password".into());
    sim.seed("external-dynamic-lists", Home::folder("All"), &edl);
    let dir = written(&base, &root, &opts(Some("Existing")));
    let text = diff_of(&sim, &dir);
    assert!(
        text.contains("Existing/external-dynamic-lists/E"),
        "precondition: the list is compared\n{text}"
    );
    assert!(
        !text.contains("= Existing/external-dynamic-lists/E"),
        "a secret that may differ is reported as the same content\n{text}"
    );
}

/// The tenant side of a diff now reads the first folder above a folder
/// the tenant lacks. That folder is in no converted manifest, so it
/// gets a `?` line of its own, which a diff without any new flag did
/// not print before item 33.
#[test]
fn rev33_the_folder_read_above_a_new_folder_adds_no_question_line() {
    let base = Scratch::new("rev33-question");
    let sim = sim(false);
    let root = dg("<address><entry name='Z'><fqdn>z.example.com</fqdn></entry></address>");
    let dir = written(&base, &root, &opts(None));
    let text = diff_of(&sim, &dir);
    assert!(
        !text
            .lines()
            .any(|l| l.starts_with("? ") && l.contains("ngfw-shared")),
        "{text}"
    );
}

/// `provider` reads the converted folder's file again for every object
/// that only the converted side holds, and the tenant listing once
/// more, so a large device group is compared in quadratic time.
#[test]
fn rev33_a_large_device_group_is_compared_in_a_few_seconds() {
    let base = Scratch::new("rev33-scale");
    let sim = sim(true);
    let entries: String = (0..2000)
        .map(|n| format!("<entry name='a{n}'><fqdn>a{n}.example.com</fqdn></entry>"))
        .collect();
    let dir = written(
        &base,
        &dg(&format!("<address>{entries}</address>")),
        &opts(Some("Existing")),
    );
    let started = std::time::Instant::now();
    let text = diff_of(&sim, &dir);
    let took = started.elapsed();
    assert!(text.contains("D Existing/addresses/a1999"), "{text}");
    assert!(took.as_secs() < 20, "the diff took {took:?}");
}
