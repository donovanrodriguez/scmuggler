use super::*;
use crate::import::{self, Limits, Mode};
use crate::json::json;
use crate::scratch::Scratch;
use crate::sim::{Home, Sim};
use crate::xml;

const KEY_TEXT: &str = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----";
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const SECRET: &str =
    "-AQ==ouuHloRfG4qSwRgpIR7LEaqmdhA=m9Wssm4d6JIhXTVDvcYt2fnUuFmStv6EuT4Ks92uSX0=";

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

fn device_group(content: &str) -> Element {
    xml::parse(&format!(
        "<config><shared/><devices><entry name='localhost.localdomain'><device-group>\
             <entry name='DG'>{content}</entry></device-group></entry></devices></config>"
    ))
    .unwrap()
}

fn opts() -> Options {
    Options {
        shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
        device_groups: vec![("DG".to_string(), "Existing".to_string())],
        ..Options::default()
    }
}

fn tenant() -> Sim {
    Sim::new(&[
        ("All", ""),
        ("ngfw-shared", "All"),
        ("Existing", "ngfw-shared"),
    ])
}

fn dry_run(sim: &Sim, dir: &std::path::Path) -> String {
    let (mut out, mut notices) = (Vec::new(), Vec::new());
    let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
    let result = import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &plain(),
        Mode::DryRun,
        &mut connect,
        &mut out,
        &mut notices,
    );
    let out = String::from_utf8(out).unwrap();
    result.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
    out
}

/// Items 56 and 33 together. A converted local user holds the
/// placeholder as its password, so `diff::provider` answers nothing for
/// it ("the secret note of the write applies"). Since item 56 there is
/// no such note: the create gets a new password. So a local user that a
/// folder above already provides is created in the converted folder,
/// where it overrides the inherited user with a new random password,
/// without `--override-inherited` and without a note that names the
/// user above.
#[test]
fn final_bug_a_converted_local_user_is_not_created_over_one_a_folder_above_provides() {
    let base = Scratch::new("final-bug-user-above");
    let root = device_group(
        "<local-user-database><user><entry name='alice'>\
             <phash>$5$abcdefgh$0123456789abcdefghijABCDEFGHIJ0123456789abc</phash>\
             </entry></user></local-user-database>",
    );
    let sim = tenant();
    sim.seed(
        "local-users",
        Home::folder("ngfw-shared"),
        &json!({"name": "alice", "password": "********"}),
    );
    let dir = base.join("converted");
    let c = convert(&root, &opts()).unwrap();
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
    let plan = dry_run(&sim, &dir);
    assert!(
        !plan.contains("create Existing/local-users/alice"),
        "the user a folder above provides is created over it with a new password:\n{plan}"
    );
    assert!(
        plan.lines()
            .any(|l| l.starts_with("? Existing/local-users") && l.contains("alice")),
        "{plan}"
    );
}

/// Items 58 and 33 together. `diff::differ` leaves the private key and
/// the passphrase of a certificate out of a comparison, because no
/// listing holds them. `diff::provider` compares the written forms, so
/// the key `convert` carries since item 58 makes a certificate that a
/// folder above provides with the same public key "other content": the
/// note offers `--override-inherited` for it, and what names the
/// certificate is held back. Without the key the same certificate is
/// "the same content".
#[test]
fn final_bug_a_carried_key_does_not_make_a_provided_certificate_other_content() {
    for with_key in [false, true] {
        let base = Scratch::new("final-bug-cert-above");
        let key = match with_key {
            true => format!("<private-key>{KEY_TEXT}</private-key>"),
            false => String::new(),
        };
        let root = device_group(&format!(
            "<certificate><entry name='server'><public-key>{PEM}</public-key>{key}</entry>\
                 </certificate>"
        ));
        let c = convert(&root, &opts()).unwrap();
        let dir = base.join("converted");
        crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
        // The tenant lists the same certificate in the folder above.
        let mut listed = c
            .files
            .iter()
            .find(|(_, n, items)| *n == "certificates" && !items.is_empty())
            .unwrap()
            .2[0]
            .clone();
        assert_eq!(listed.get("private_key").is_some(), with_key);
        let fields = listed.as_object_mut().unwrap();
        for key in ["private_key", "passphrase", "folder"] {
            fields.remove(key);
        }
        let sim = tenant();
        sim.seed("certificates", Home::folder("ngfw-shared"), &listed);
        let plan = dry_run(&sim, &dir);
        let note = plan
            .lines()
            .find(|l| l.starts_with("? Existing/certificates"))
            .unwrap_or_else(|| panic!("{plan}"));
        assert!(
            note.contains("with the same content") && !note.contains("other content"),
            "with a key: {with_key}\n{plan}"
        );
    }
}

/// Review of item 69. Every import pull now reads the key state, so a
/// tenant certificate with a key holds the placeholder under
/// `private_key` and `passphrase` on the tenant side of a converted
/// import, which never keeps secrets. `diff::provider` takes that for
/// a secret the object above holds, so a certificate that a folder
/// above provides with the same public key is "other content", and
/// what names it is held back.
#[test]
fn rev69_a_provided_certificate_with_a_key_in_the_tenant_is_the_same_content() {
    let base = Scratch::new("rev69-cert-above-keyed");
    let root = device_group(&format!(
        "<certificate><entry name='server'><public-key>{PEM}</public-key></entry>\
             </certificate>"
    ));
    let c = convert(&root, &opts()).unwrap();
    let dir = base.join("converted");
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
    let mut listed = c
        .files
        .iter()
        .find(|(_, n, items)| *n == "certificates" && !items.is_empty())
        .unwrap()
        .2[0]
        .clone();
    listed.as_object_mut().unwrap().remove("folder");
    let sim = tenant();
    sim.seed("certificates", Home::folder("ngfw-shared"), &listed);
    sim.give_key("server");
    let plan = dry_run(&sim, &dir);
    let note = plan
        .lines()
        .find(|l| l.starts_with("? Existing/certificates"))
        .unwrap_or_else(|| panic!("{plan}"));
    assert!(
        note.contains("with the same content") && !note.contains("other content"),
        "{plan}"
    );
}

/// The count of secrets that were read is taken on what the snapshot
/// holds (review of item 58). The count of the ones that could not be
/// read is still taken while the config is walked, so an object that
/// `--exclude` (or `--shared-needed`) left out is counted, and the
/// report says that "the objects that hold them are not created by an
/// import" of a snapshot that holds no such object.
#[test]
fn final_bug_an_excluded_object_takes_its_unread_secret_out_of_the_count() {
    let radius = |name: &str, secret: &str| {
        format!(
            "<entry name='{name}'><server><entry name='r1'><ip-address>192.0.2.30\
                 </ip-address><secret>{secret}</secret></entry></server></entry>"
        )
    };
    let doc = format!(
        "<config><shared><server-profile><radius>{}{}</radius></server-profile></shared>\
             <devices><entry name='localhost.localdomain'/></devices></config>",
        radius("READ", SECRET),
        radius("OTHER", "-AQ==inventedencryptedvalue")
    );
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        exclude: vec!["radius-server-profiles/OTHER".to_string()],
        ..Options::default()
    };
    let c = convert(&xml::parse(&doc).unwrap(), &opts).unwrap();
    let text = c.report.render(true);
    assert_eq!(c.report.secrets_read, 1, "{text}");
    assert_eq!(c.report.secrets_unread, 0, "{text}");
    assert!(!text.contains("could not be read"), "{text}");
}
