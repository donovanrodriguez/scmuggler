use super::*;
use crate::json::json;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
const KEY: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";

/// The zones a rule names are the references the API was seen not to
/// check, in every rulebase, and no other reference is marked so.
#[test]
fn rev56_mut_only_the_zone_fields_of_the_rulebases_are_unchecked() {
    let mut marked = Vec::new();
    for c in all_collections() {
        for r in c.refs {
            let zones_of_a_rule = c.rulebase().is_some() && r.to == ["zones"];
            assert_eq!(r.unchecked, zones_of_a_rule, "{} {}", c.name, r.field);
            assert!(
                !(r.unchecked && (r.peer || r.deferrable)),
                "{} {}",
                c.name,
                r.field
            );
            if r.unchecked && c.rulebase() == Some(Rulebase::Pre) {
                marked.push(format!("{}/{}", c.name, r.field));
            }
        }
    }
    assert_eq!(
        marked,
        [
            "security-rules/from",
            "security-rules/to",
            "decryption-rules/from",
            "decryption-rules/to",
            "authentication-rules/from",
            "authentication-rules/to",
            "app-override-rules/from",
            "app-override-rules/to",
            "nat-rules/from",
            "nat-rules/to",
            "pbf-rules/from.zone",
            "dos-protection-rules/from.zone",
            "dos-protection-rules/to.zone",
            "dos-protection-rules/from",
            "dos-protection-rules/to",
            "sdwan-rules/from",
            "sdwan-rules/to",
            "network_packet_broker_rules/from",
            "network_packet_broker_rules/to",
        ]
    );
}

/// Under the key of a certificate a write carries a key block, or the
/// `null` that marks a certificate without a key, and nothing else.
#[test]
fn rev56_mut_the_key_of_a_certificate_is_a_key_block_or_null() {
    let certs = collection_named("certificates").unwrap().1;
    let pass = crate::snapshot::key_passphrase(&[7; 12]);
    let keyless = json!({"name": "c", "public_key": PEM, "private_key": null});
    assert!(!certs.holds_unsendable_secret(&keyless));
    let keyed = json!({"name": "c", "public_key": PEM, "private_key": KEY,
                           "passphrase": (pass.as_str())});
    assert!(!certs.holds_unsendable_secret(&keyed));
    for typed in [
        json!("typed by hand"),
        json!(pass.as_str()),
        json!(crate::snapshot::new_password(&[1; 16])),
        json!(crate::snapshot::SECRET_PLACEHOLDER),
        json!(7),
    ] {
        let cert = json!({"name": "c", "public_key": PEM, "private_key": typed});
        assert!(certs.holds_unsendable_secret(&cert), "{cert}");
    }
    // The passphrase is no place for a `null` or a key.
    let no_pass = json!({"name": "c", "public_key": PEM, "private_key": KEY,
                             "passphrase": null});
    assert!(certs.holds_unsendable_secret(&no_pass));
}

/// A made password is carried only under the key of a collection that
/// gets one, and only in its exact form.
#[test]
fn rev56_mut_a_made_password_is_sendable_only_as_the_password_of_a_local_user() {
    let users = collection_named("local-users").unwrap().1;
    assert_eq!(users.secret.new_secret, Some("password"));
    let with_new_secret: Vec<&str> = all_collections()
        .filter(|c| c.secret.new_secret.is_some())
        .map(|c| c.name)
        .collect();
    assert_eq!(with_new_secret, ["local-users"]);
    let made = crate::snapshot::new_password(&[9; 16]);
    assert!(!users.holds_unsendable_secret(&json!({"name": "u", "password": (made.as_str())})));
    for other in [
        format!("{made}0"),
        format!("{made} "),
        made[..made.len() - 1].to_string(),
        made.to_uppercase(),
        "$5$salt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ".to_string(),
    ] {
        let user = json!({"name": "u", "password": (other.as_str())});
        assert!(users.holds_unsendable_secret(&user), "{other}");
    }
    let bgp = collection_named("bgp-auth-profiles").unwrap().1;
    assert!(bgp.holds_unsendable_secret(&json!({"name": "b", "secret": (made.as_str())})));
    // A value that is no object has no key to allow.
    assert!(!users.holds_unsendable_secret(&json!([1])));
}
