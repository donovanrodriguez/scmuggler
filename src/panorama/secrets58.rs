use super::*;
use crate::diff::Snapshot;
use crate::import::{self, Consent, Limits, Mode};
use crate::json::json;
use crate::scratch::Scratch;
use crate::sim::Sim;

/// `example-secret-value` and an invented PEM key under the default
/// master key (made with openssl; see `src/mkey.rs`).
const SECRET: &str =
    "-AQ==ouuHloRfG4qSwRgpIR7LEaqmdhA=m9Wssm4d6JIhXTVDvcYt2fnUuFmStv6EuT4Ks92uSX0=";
const KEY: &str = "-AQ==XFV5QP+nzGVeB/C6Qy6IXtT9fk0=RO+Fy8Hp/9Jpcy+hn99nNdsBOqgCZhjxy9gMxvwCkmIRdO+HCTU10drPuEFXyRfXetDxcnH9BOYHlFh6kXISPQ==";
const KEY_TEXT: &str = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----";
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

fn doc() -> String {
    format!(
        r#"<config version="11.2.0"><shared>
  <server-profile><radius>
    <entry name="READ"><server><entry name="r1"><ip-address>192.0.2.30</ip-address>
      <secret>{SECRET}</secret></entry></server></entry>
    <entry name="OTHER-KEY"><server><entry name="r1"><ip-address>192.0.2.31</ip-address>
      <secret>-AQ==inventedencryptedvalue</secret></entry></server></entry>
  </radius></server-profile>
  <certificate>
    <entry name="WITH-KEY"><public-key>{PEM}</public-key><private-key>{KEY}</private-key></entry>
    <entry name="NO-KEY"><public-key>{PEM}</public-key>
      <private-key>-AQ==inventedencryptedvalue</private-key></entry>
  </certificate>
</shared><devices><entry name="localhost.localdomain"/></devices></config>"#
    )
}

fn options() -> Options {
    Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    }
}

fn item<'c>(c: &'c Converted, collection: &str, name: &str) -> &'c Value {
    c.files
        .iter()
        .filter(|(_, n, _)| *n == collection)
        .flat_map(|(_, _, items)| items)
        .find(|i| i["name"] == name)
        .unwrap_or_else(|| panic!("{collection}/{name}"))
}

/// A secret under the default master key is in the snapshot in the
/// plain form and one under another key is the placeholder. A key that
/// was read is a key block with a passphrase; two conversions are
/// equal. Nothing of it is in the report.
#[test]
fn what_the_default_master_key_opens_is_carried_and_the_rest_is_not() {
    let c = convert(&xml::parse(&doc()).unwrap(), &options()).unwrap();
    let read = &item(&c, "radius-server-profiles", "READ")["server"][0]["secret"];
    assert_eq!(
        snapshot::plain_text(read).as_deref(),
        Some("example-secret-value")
    );
    assert_eq!(
        item(&c, "radius-server-profiles", "OTHER-KEY")["server"][0]["secret"],
        snapshot::SECRET_PLACEHOLDER
    );
    let with = item(&c, "certificates", "WITH-KEY");
    assert_eq!(with["private_key"], KEY_TEXT);
    assert!(snapshot::is_key_passphrase(&with["passphrase"]));
    let without = item(&c, "certificates", "NO-KEY");
    assert!(without.get("private_key").is_none() && without.get("passphrase").is_none());
    let again = convert(&xml::parse(&doc()).unwrap(), &options()).unwrap();
    assert_eq!(c.files, again.files);
    let text = c.report.render(true);
    assert!(
        text.contains("2 secret(s) and private key(s) were under"),
        "{text}"
    );
    assert!(
        text.contains("2 encrypted value(s) are not under"),
        "{text}"
    );
    assert!(text.contains("field `private-key` (1)"), "{text}");
    for hidden in [
        "example-secret-value",
        "BBBB",
        "scmx1-",
        "scmk1-",
        "inventedencrypted",
    ] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    let files = format!("{:?}", c.files);
    assert!(
        !files.contains("-AQ=="),
        "a Panorama cipher text is in the snapshot"
    );
}

/// An import of the conversion sends the secret as its text and the
/// certificate with its key, shows neither in the plan, and leaves out
/// the profile whose secret could not be read.
#[test]
fn an_import_sends_what_was_read_and_shows_none_of_it() {
    let base = Scratch::new("secrets58-apply");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    let c = convert(&xml::parse(&doc()).unwrap(), &options()).unwrap();
    let dir = base.join("converted");
    crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
    let on_disk = Snapshot::open(&dir).unwrap();
    assert!(on_disk.manifest().converted_from.is_some());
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
        Mode::Apply(Consent::Yes),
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
    for hidden in ["example-secret-value", "BBBB", "scmx1-", "scmk1-"] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    assert!(text.contains("secret: <secret>"), "{text}");
    assert!(!text.contains("stored by another tenant"), "{text}");
    let stored = sim.objects();
    let radius = stored
        .iter()
        .find(|o| o.value["name"] == "READ")
        .unwrap_or_else(|| panic!("{text}"));
    assert_eq!(radius.value["server"][0]["secret"], "example-secret-value");
    assert!(
        stored.iter().all(|o| o.value["name"] != "OTHER-KEY"),
        "{text}"
    );
    assert!(sim.has_key("WITH-KEY") && !sim.has_key("NO-KEY"), "{text}");
    let _ = json!(null);
}

/// Mutation review of item 66: a secret the conversion could not read
/// is recorded in the file of missing secrets, and the value written
/// there is what the import sends.
#[test]
fn rev66_mut_a_secret_a_conversion_could_not_read_comes_from_the_file() {
    let base = Scratch::new("rev66-mut-converted");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    let c = convert(&xml::parse(&doc()).unwrap(), &options()).unwrap();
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
    let import = |mode: Mode| {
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
    };
    let text = import(Mode::DryRun);
    let file = dir.join(snapshot::MISSING_SECRETS_FILE);
    let place = "ngfw-shared/radius-server-profiles/OTHER-KEY/server[r1].secret";
    assert_eq!(
        std::fs::read_to_string(&file).unwrap_or_default(),
        format!("{place}: \"\"\n"),
        "{text}"
    );
    assert!(
        text.contains("the conversion could not read them"),
        "{text}"
    );
    std::fs::write(&file, format!("{place}: \"typed by the user\"\n")).unwrap();
    let text = import(Mode::Apply(Consent::Yes));
    assert!(!text.contains("typed by the user"), "{text}");
    let stored = sim.objects();
    let radius = stored
        .iter()
        .find(|o| o.value["name"] == "OTHER-KEY")
        .unwrap_or_else(|| panic!("{text}"));
    assert_eq!(radius.value["server"][0]["secret"], "typed by the user");
}

/// Mutation review of item 66, a wording fault: a converted snapshot
/// has the `tsg_id` `panorama`, which is never the tenant's, so the
/// note about a secret the conversion could not read says that
/// another tenant stored it.
#[test]
fn rev66_mut_bug_an_unread_secret_of_a_conversion_is_not_called_another_tenants() {
    let base = Scratch::new("rev66-mut-converted-why");
    let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All")]);
    let c = convert(&xml::parse(&doc()).unwrap(), &options()).unwrap();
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
    import::run_for(
        "lab",
        dir.to_str().unwrap(),
        &limits,
        Mode::DryRun,
        &mut connect,
        &mut out,
        &mut notices,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("secret(s) of the snapshot cannot be sent"),
        "{text}"
    );
    assert!(!text.contains("another tenant stored"), "{text}");
}

/// A `-AQ==` text that someone puts at a secret path of a converted
/// snapshot is never handed out, and neither is a plain secret in any
/// other field sent.
#[test]
fn a_converted_snapshot_never_hands_out_a_cipher_text() {
    let stored = format!("-AQ=={}", "A".repeat(72));
    let radius = crate::client::collection_named("radius-server-profiles")
        .unwrap()
        .1;
    let mut item = json!({"name": "x", "description": (stored.clone()),
            "server": [{"name": "r1", "secret": (stored.clone())}]});
    snapshot::converted_only(&mut item, radius.secret.paths);
    assert_eq!(item["server"][0]["secret"], snapshot::SECRET_PLACEHOLDER);
    assert_eq!(item["description"], snapshot::HIDDEN_TEXT);
    let misplaced = json!({"name": "x", "description": (snapshot::plain("oops")),
            "server": [{"name": "r1", "secret": (snapshot::plain("fine"))}]});
    assert!(crate::client::write_refusal(radius, "All", &misplaced).is_some());
    let placed = json!({"name": "x",
            "server": [{"name": "r1", "secret": (snapshot::plain("fine"))}]});
    assert!(crate::client::write_refusal(radius, "All", &placed).is_none());
}

/// A private key that the XML holds as a PEM block that is itself
/// encrypted with a passphrase (`ENCRYPTED PRIVATE KEY`) is carried
/// with a passphrase derived from the block, which cannot open it. The
/// import then sends a key and a wrong passphrase; the lab tenant was
/// seen (item 57) to answer HTTP 400 for a wrong passphrase and to
/// leave the certificate created without its key.
#[test]
fn rev58_sec_a_key_that_is_encrypted_with_an_unknown_passphrase_is_not_carried() {
    let key = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nCCCC\n-----END ENCRYPTED PRIVATE KEY-----";
    let doc = format!(
        r#"<config version="11.2.0"><shared><certificate>
    <entry name="LOCKED"><public-key>{PEM}</public-key><private-key>{key}</private-key></entry>
  </certificate></shared><devices><entry name="localhost.localdomain"/></devices></config>"#
    );
    let c = convert(&xml::parse(&doc).unwrap(), &options()).unwrap();
    let cert = item(&c, "certificates", "LOCKED");
    assert!(
        cert.get("private_key").is_none() && cert.get("passphrase").is_none(),
        "an encrypted key is in the snapshot with a passphrase that cannot open it: {:?}",
        snapshot::masked(cert)
    );
}
