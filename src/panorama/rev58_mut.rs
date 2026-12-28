use super::*;

const SECRET: &str =
    "-AQ==ouuHloRfG4qSwRgpIR7LEaqmdhA=m9Wssm4d6JIhXTVDvcYt2fnUuFmStv6EuT4Ks92uSX0=";
/// The empty text under the default master key (made with openssl).
const EMPTY: &str = "-AQ==2jmj7l5rSw0yVb/vlWAYkK/YBwk=RzW0dPCe3ljbVhepiVI+4A==";
const KEY_TEXT: &str = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----";
const OTHER_KEY: &str = "-----BEGIN PRIVATE KEY-----\nCCCC\n-----END PRIVATE KEY-----";
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

fn converted(shared: &str) -> Converted {
    let doc = format!(
        r#"<config version="11.2.0"><shared>{shared}</shared>
<devices><entry name="localhost.localdomain"/></devices></config>"#
    );
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    convert(&xml::parse(&doc).unwrap(), &opts).unwrap()
}

fn radius(entries: &[(&str, &str)]) -> String {
    let entries: String = entries
        .iter()
        .map(|(name, secret)| {
            format!(
                r#"<entry name="{name}"><server><entry name="r1">
<ip-address>192.0.2.30</ip-address><secret>{secret}</secret></entry></server></entry>"#
            )
        })
        .collect();
    format!("<server-profile><radius>{entries}</radius></server-profile>")
}

fn item<'c>(c: &'c Converted, collection: &str, name: &str) -> &'c Value {
    c.files
        .iter()
        .filter(|(_, n, _)| *n == collection)
        .flat_map(|(_, _, items)| items)
        .find(|i| i["name"] == name)
        .unwrap_or_else(|| panic!("{collection}/{name}"))
}

/// One secret that was read and one that could not be read each get
/// their line, and a secret that is no `-AQ==` text is neither: it is
/// the placeholder and no encrypted value.
#[test]
fn rev58_mut_one_read_and_one_unread_secret_are_counted_and_a_typed_one_is_neither() {
    let c = converted(&radius(&[
        ("READ", SECRET),
        ("OTHER", "-AQ==inventedencryptedvalue"),
        ("TYPED", "typed-by-hand"),
    ]));
    assert_eq!(
        (c.report.secrets_read, c.report.secrets_unread),
        (1, 1),
        "{}",
        c.report.render(true)
    );
    let text = c.report.render(false);
    assert!(
        text.contains("secrets: 1 secret(s) and private key(s)"),
        "{text}"
    );
    assert!(text.contains("secrets: 1 encrypted value(s)"), "{text}");
    assert_eq!(
        item(&c, "radius-server-profiles", "TYPED")["server"][0]["secret"],
        snapshot::SECRET_PLACEHOLDER
    );
    let none = converted(&radius(&[("TYPED", "typed-by-hand")]));
    let text = none.report.render(true);
    assert!(!text.contains("secrets:"), "{text}");
}

/// A private key that the config holds written out is carried like one
/// that was decrypted, and counts as read.
#[test]
fn rev58_mut_a_private_key_that_is_written_out_is_carried() {
    let c = converted(&format!(
        r#"<certificate><entry name="OPEN"><public-key>{PEM}</public-key>
<private-key>{KEY_TEXT}</private-key></entry></certificate>"#
    ));
    let cert = item(&c, "certificates", "OPEN");
    assert_eq!(cert["private_key"], KEY_TEXT);
    assert!(snapshot::is_key_passphrase(&cert["passphrase"]));
    assert_eq!(c.report.secrets_read, 1);
    let text = c.report.render(true);
    assert!(!text.contains("field `private-key`"), "{text}");
}

/// An encrypted empty text is no secret: the field holds the
/// placeholder and never the bare prefix of the plain form.
#[test]
fn rev58_mut_an_empty_secret_is_the_placeholder() {
    assert_eq!(crate::mkey::decrypt(EMPTY).as_deref(), Some(&b""[..]));
    let c = converted(&radius(&[("EMPTY", EMPTY)]));
    assert_eq!(
        item(&c, "radius-server-profiles", "EMPTY")["server"][0]["secret"],
        snapshot::SECRET_PLACEHOLDER
    );
    assert_eq!(c.report.secrets_read, 0);
}

/// The passphrase of a carried key is made from the first twelve bytes
/// of the SHA-256 of the key block, so two keys get two passphrases.
#[test]
fn rev58_mut_the_passphrase_of_a_carried_key_is_derived_from_the_key() {
    let c = converted(&format!(
        r#"<certificate>
<entry name="ONE"><public-key>{PEM}</public-key><private-key>{KEY_TEXT}</private-key></entry>
<entry name="TWO"><public-key>{PEM}</public-key><private-key>{OTHER_KEY}</private-key></entry>
</certificate>"#
    ));
    let pass = |key: &str| {
        let digest = crate::sha256::sha256(&[key.as_bytes()]);
        let mut seed = [0u8; 12];
        seed.copy_from_slice(&digest[..12]);
        snapshot::key_passphrase(&seed)
    };
    let (one, two) = (
        item(&c, "certificates", "ONE"),
        item(&c, "certificates", "TWO"),
    );
    assert_eq!(one["passphrase"], pass(KEY_TEXT).as_str());
    assert_eq!(two["passphrase"], pass(OTHER_KEY).as_str());
    assert_ne!(one["passphrase"], two["passphrase"]);
}

/// A `-AQ==` text in a field that is no secret does not reach the
/// snapshot.
#[test]
fn rev58_mut_a_cipher_text_in_a_field_that_is_no_secret_is_not_in_the_snapshot() {
    let c = converted(&format!(
        r#"<address><entry name="a"><ip-netmask>192.0.2.1/32</ip-netmask>
<description>{SECRET}</description></entry></address>"#
    ));
    let address = item(&c, "addresses", "a");
    assert_eq!(address["description"], snapshot::HIDDEN_TEXT);
    assert!(!format!("{:?}", c.files).contains("-AQ=="));
}
