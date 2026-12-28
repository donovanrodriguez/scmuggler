use super::*;
use crate::json::json;

#[test]
fn sec_review_pkcs12_and_key_pair_of_an_ipsec_profile_are_hidden() {
    let c = crate::sdwan::SDWAN.collection("ipsecprofiles").unwrap();
    let raw = json!({"id": "1", "_etag": 1, "name": "p", "authentication": {
            "type": "x509",
            "x509Objects": {"pkcs12_certificate": "MIIK-PKCS12-WITH-KEY",
                "keyPair": {"private": "KEYPAIR-PRIVATE"}, "private_key": "x"}}});
    let out = c.canonicalize(vec![raw]);
    let text = crate::json::to_string(&out[0]);
    assert!(!text.contains("MIIK-PKCS12-WITH-KEY"), "{text}");
    assert!(!text.contains("KEYPAIR-PRIVATE"), "{text}");
}

#[test]
fn sec_review_a_profile_with_only_a_pkcs12_bundle_counts_as_holding_a_secret() {
    let c = crate::sdwan::SDWAN.collection("ipsecprofiles").unwrap();
    let v = json!({"name": "p", "authentication": {
            "x509Objects": {"pkcs12_certificate": "MIIK", "keyPair": {"private": "k"}}}});
    assert!(c.has_secret(&v));
}

/// Mutation review of item 65. The relaxed check of `secret_blocks`
/// is for an object that uses the secret scmuggler can make and no
/// other. For any other object a `null` at a secret path counts, as
/// for `has_secret`, whatever the caller passes.
#[test]
fn rev65_mut_a_null_secret_blocks_every_profile_that_does_not_use_the_made_secret_alone() {
    let c = crate::sdwan::SDWAN.collection("ipsecprofiles").unwrap();
    let new = c.secret.new.expect("the profiles have a secret to make");
    let psk = json!({"name": "p", "authentication": {"type": "psk", "secret": null}});
    assert!(new.applies(&psk));
    assert!(!c.secret_blocks(&psk, true) && !c.secret_blocks(&psk, false));
    for (xauth, uses) in [("secret", false), ("none", true), ("", true)] {
        let v = json!({"name": "p", "authentication": {"type": "psk", "secret": null,
                "ikev1_params": {"xauth_type": xauth, "xauth_secret": null}}});
        assert_eq!(new.applies(&v), uses, "{xauth:?}");
        for create in [true, false] {
            assert_eq!(c.secret_blocks(&v, create), !uses, "{xauth:?} {create}");
        }
    }
    let cert = json!({"name": "p", "authentication": {"type": "x509", "secret": null,
            "private_key": null}});
    assert!(!new.applies(&cert));
    for create in [true, false] {
        assert!(c.secret_blocks(&cert, create), "{create}");
    }
    // Another secret with a value blocks a profile with a made key too.
    let made = crate::snapshot::new_password(&[3u8; 16]);
    let both = json!({"name": "p", "authentication": {"type": "psk", "secret": (made.clone()),
            "passphrase": "typed"}});
    assert!(c.secret_blocks(&both, true));
    let only = json!({"name": "p", "authentication": {"type": "psk", "secret": (made)}});
    assert!(!c.secret_blocks(&only, true) && c.secret_blocks(&only, false));
}

/// Mutation review of item 65. A URL with a credential blocks an
/// object that uses a made secret like any other object. No collection
/// of the registry has both today, so the collection is made here.
#[test]
fn rev65_mut_a_secret_url_blocks_an_object_that_uses_a_made_secret() {
    let c = TenantCollection {
        name: "made",
        secret: SecretSpec {
            paths: &["auth.secret"],
            urls: &["url"],
            new: Some(NewSecret {
                path: "auth.secret",
                when: ("auth.type", "psk"),
                base64: false,
                others: &[],
            }),
            ..PLAIN.secret
        },
        ..PLAIN
    };
    let plain = json!({"name": "p", "url": "https://host.example/list",
            "auth": {"type": "psk", "secret": null}});
    assert!(!c.secret_blocks(&plain, true));
    let with = json!({"name": "p", "url": "https://user:pw@host.example/list",
            "auth": {"type": "psk", "secret": null}});
    assert!(c.secret_blocks(&with, true) && c.secret_blocks(&with, false));
}

/// Mutation review of item 67. The serial numbers of a browser device
/// group (`never_kept`, a list, so a place ends in `[index]`) and the
/// receiver of an HTTPS log forwarding profile (`not_given`) never
/// come from the file of missing secrets; the other secrets of both
/// collections may.
#[test]
fn rev67_mut_serial_numbers_and_a_log_receiver_never_come_from_the_file() {
    let groups = BROWSER.collection("device-groups").unwrap();
    assert!(!groups.may_be_given("attributes.serialNumber.serials[0]"));
    assert!(!groups.may_be_given("attributes.serialNumber.serials"));
    assert!(
        groups.may_be_given("attributes.mobileDeviceManagement.systems[Jamf].configurationValue")
    );
    let https = LOG_FORWARDING.collection("https-profiles").unwrap();
    assert!(!https.may_be_given("destination.uri"));
    assert!(https.may_be_given("destination.profileToken"));
}

/// Mutation review of item 67, a latent fault. `may_be_given` cuts a
/// place at its first `[`, so a registry path that runs through a
/// list of objects (`servers.token`, whose place is
/// `servers[name].token`) never matches, and such a secret would come
/// from the file. No collection of the registry has such a path under
/// `not_given` or `never_kept` today.
#[test]
fn rev67_mut_bug_a_path_below_a_list_of_objects_is_kept_out_too() {
    let c = TenantCollection {
        name: "made",
        secret: SecretSpec {
            paths: &["servers.token"],
            not_given: &["servers.token"],
            ..PLAIN.secret
        },
        ..PLAIN
    };
    assert!(!c.may_be_given("servers[a].token"));
}

#[test]
fn sec_review_a_cloud_storage_secret_the_server_echoes_is_hidden() {
    let c = BROWSER.collection("cloud-storage").unwrap();
    let raw = json!({"id": "1", "displayName": "d", "type": "microsoft",
            "microsoft": {"tenantId": "t", "clientId": "c", "clientSecret": "AZURE-SECRET"},
            "google": {"emailAddress": "a@b", "serviceAccountKey": "GOOGLE-KEY"}});
    let text = crate::json::to_string(&c.canonicalize(vec![raw])[0]);
    assert!(
        !text.contains("AZURE-SECRET") && !text.contains("GOOGLE-KEY"),
        "{text}"
    );
}

/// A credential flag this version does not know still marks the
/// application as holding a secret.
#[test]
fn sec_review_an_unknown_credential_flag_fails_closed() {
    let c = SAA.collection("applications").unwrap();
    let app = |flags: Value| {
        let mut items = vec![json!({"app_id": "a", "name": "a", "type": "ssh",
                "ssh_settings": {"host_key": "k", "has_credentials": flags}})];
        c.localize(&mut items, &|_, _| None).unwrap();
        c.canonical_one(items.remove(0))
    };
    assert!(c.has_secret(&app(json!({"has_password": false, "has_otp_seed": true}))));
    assert!(c.has_secret(&app(json!("yes"))));
    let plain = app(json!({"has_password": false, "has_otp_seed": false}));
    assert!(!c.has_secret(&plain));
    assert_eq!(plain["ssh_settings"], json!({"host_key": "k"}));
}

/// A URL with user info is hidden and marks the object; a plain URL
/// stays.
#[test]
fn sec_review_a_url_with_user_info_is_a_secret() {
    assert!(has_user_info("https://u:p@host/x"));
    assert!(has_user_info("u@host"));
    assert!(!has_user_info("https://host/x?mail=a@b"));
    assert!(!has_user_info("https://host/a@b"));
    let edls = ADNS.collection("edls").unwrap();
    let listed = json!({"id": "1", "name": "e", "url": "https://u:TOKEN@edl.example.com/l"});
    assert!(edls.has_secret(&listed));
    let kept = edls.canonical_one(listed);
    assert_eq!(kept["url"], crate::snapshot::SECRET_PLACEHOLDER);
    assert!(edls.has_secret(&kept));
    let endpoints = crate::sdwan::SDWAN.collection("serviceendpoints").unwrap();
    let probe = |url: &str| json!({"name": "e", "liveliness_probe": {"http": [{"url": url}]}});
    let kept = endpoints.canonical_one(probe("https://u:TOKEN@probe.example.com/"));
    assert!(!crate::json::to_string(&kept).contains("TOKEN"));
    assert!(endpoints.has_secret(&kept));
    assert!(!endpoints.has_secret(&probe("https://probe.example.com/")));
}

/// The device management settings of a browser device group and the
/// whole of what a server adds to a cloud storage object are not kept.
#[test]
fn sec_review_device_management_values_and_extra_integration_keys_are_not_kept() {
    let groups = BROWSER.collection("device-groups").unwrap();
    let group = json!({"name": "g", "attributes": {"mobileDeviceManagement":
            {"systems": [{"name": "Jamf", "configurationValue": "MDM-TOKEN"}]}}});
    assert!(groups.has_secret(&group));
    assert!(!crate::json::to_string(&groups.canonical_one(group)).contains("MDM-TOKEN"));
    let storage = BROWSER.collection("cloud-storage").unwrap();
    let kept = storage.canonical_one(json!({"displayName": "d", "type": "google",
            "google": {"emailAddress": "a@example.com", "privateKeyId": "KEY-ID"}}));
    assert_eq!(kept["google"], json!({"emailAddress": "a@example.com"}));
}

/// The token goes to every path named here: the session call is under
/// its API's prefix, names no key and no action, and only the known
/// APIs have one or a region header.
#[test]
fn sec_review_session_paths_and_region_headers_are_pinned() {
    let special: Vec<(&str, Option<&str>, Option<&str>)> = TENANT_APIS
        .iter()
        .filter(|a| a.session_path.is_some() || a.region_header.is_some())
        .map(|a| (a.name, a.session_path, a.region_header))
        .collect();
    assert_eq!(
        special,
        [
            ("compliance", None, Some("X-PANW-Region")),
            ("ztna-connector", None, Some("x-panw-region")),
            ("sdwan", Some("/sdwan/v2.1/api/profile"), None),
        ]
    );
    for api in TENANT_APIS {
        if let Some(path) = api.session_path {
            let rest = path.strip_prefix(api.prefix);
            assert!(rest.is_some_and(|r| r.starts_with('/')), "{path}");
            let lower = path.to_ascii_lowercase();
            for word in [
                "apikey", "publish", "discard", "push", ":", "release", "enable",
            ] {
                assert!(!lower.contains(word), "{path}");
            }
        }
    }
}

/// A connector group whose name holds a comma cannot be told from two
/// groups in a list with commas, so the listing is refused.
#[test]
fn sec_review_a_group_name_with_a_comma_is_refused_and_not_split() {
    let apps = ZTNA.collection("applications").unwrap();
    let mut items = vec![json!({"oid": "a", "name": "app", "group": "g1"})];
    let err = apps
        .localize(&mut items, &|_, _| Some("east,west".to_string()))
        .unwrap_err();
    assert!(err.contains("whose name holds a comma"), "{err}");
    assert!(!err.contains("east"), "{err}");
}
