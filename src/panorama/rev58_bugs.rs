use super::*;
use crate::import::{self, Consent, Limits, Mode};
use crate::json::json;
use crate::scratch::Scratch;
use crate::sim::{Home, Sim};

const SECRET: &str =
    "-AQ==ouuHloRfG4qSwRgpIR7LEaqmdhA=m9Wssm4d6JIhXTVDvcYt2fnUuFmStv6EuT4Ks92uSX0=";

fn doc() -> String {
    format!(
        r#"<config version="11.2.0"><shared>
  <server-profile><radius>
    <entry name="READ"><server><entry name="r1"><ip-address>192.0.2.30</ip-address>
      <secret>{SECRET}</secret></entry></server></entry>
  </radius></server-profile>
</shared><devices><entry name="localhost.localdomain"/></devices></config>"#
    )
}

fn options() -> Options {
    Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    }
}

fn run(sim: &Sim, dir: &std::path::Path, mode: Mode) -> String {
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
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        mode,
        &mut connect,
        &mut out,
        &mut notices,
    );
    let text = format!(
        "{}{}",
        String::from_utf8(out).unwrap(),
        String::from_utf8(notices).unwrap()
    );
    result.unwrap_or_else(|e| panic!("{e:?}\n{text}"));
    text
}

fn written(base: &Scratch, xml_text: &str) -> std::path::PathBuf {
    let c = convert(&xml::parse(xml_text).unwrap(), &options()).unwrap();
    let dir = base.join("converted");
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
    dir
}

/// After an import created the profile with its secret, a second run
/// must not say that the tenant holds it with other content: the
/// tenant side holds the placeholder and the converted side the plain
/// form, which says nothing about the content.
#[test]
fn rev58_bug_a_second_import_does_not_call_the_created_secret_other_content() {
    let base = Scratch::new("rev58-bug-second");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    let dir = written(&base, &doc());
    let first = run(&sim, &dir, Mode::Apply(Consent::Yes));
    assert!(
        first.contains("create ngfw-shared/radius-server-profiles/READ"),
        "{first}"
    );
    let second = run(&sim, &dir, Mode::DryRun);
    assert!(!second.contains("other content"), "{second}");
}

/// A profile of the same name that a folder above holds (its secret
/// cannot be compared) was never created over it before item 58. It
/// must not be created without `--override-inherited` now either.
#[test]
fn rev58_bug_a_profile_with_a_secret_is_not_created_over_an_inherited_one() {
    let base = Scratch::new("rev58-bug-above");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    sim.seed(
        "radius-server-profiles",
        Home::folder("All"),
        &json!({"name": "READ", "server": [{"name": "other", "ip_address": "198.51.100.9",
                "secret": "the-tenants-own-secret"}]}),
    );
    let dir = written(&base, &doc());
    let plan = run(&sim, &dir, Mode::DryRun);
    assert!(
        !plan.contains("create ngfw-shared/radius-server-profiles/READ"),
        "{plan}"
    );
}
/// The report says how many secrets "are in the snapshot". One that
/// `--exclude` took out with its object is in no file and is not
/// counted.
#[test]
fn rev58_bug_a_secret_of_an_excluded_object_is_not_counted_as_in_the_snapshot() {
    let opts = Options {
        exclude: vec!["radius-server-profiles/READ".to_string()],
        ..options()
    };
    let c = convert(&xml::parse(&doc()).unwrap(), &opts).unwrap();
    assert!(
        !format!("{:?}", c.files).contains("scmx1-"),
        "the secret is in a file"
    );
    let text = c.report.render(true);
    assert!(
        !text.contains("are in the snapshot as plain text"),
        "{text}"
    );
}

/// A value under the default master key whose text is empty is read;
/// the report must not say it is under another master key.
#[test]
fn rev58_bug_a_value_that_decrypts_to_no_text_is_not_called_another_master_key() {
    // The empty text under the default master key (openssl).
    let empty = "-AQ==2jmj7l5rSw0yVb/vlWAYkK/YBwk=RzW0dPCe3ljbVhepiVI+4A==";
    assert_eq!(crate::mkey::decrypt(empty), Some(Vec::new()));
    let text = doc().replace(SECRET, empty);
    let c = convert(&xml::parse(&text).unwrap(), &options()).unwrap();
    let text = c.report.render(true);
    assert!(
        !text.contains("are not under Panorama's default master key"),
        "{text}"
    );
}

/// A long value (a private key) whose base64 is wrapped over lines
/// still is a value under the default master key.
#[test]
fn rev58_bug_a_value_wrapped_over_lines_is_still_read() {
    let (head, tail) = SECRET.split_at(SECRET.len() - 20);
    let wrapped = format!("{head}\n{tail}");
    assert_eq!(
        crate::mkey::decrypt(&wrapped).as_deref(),
        Some(&b"example-secret-value"[..])
    );
}
