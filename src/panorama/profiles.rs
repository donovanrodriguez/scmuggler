use super::*;

/// The sinkhole of SCM that stands for the Palo Alto Networks sinkhole.
pub(super) const DEFAULT_SINKHOLE_V4: &str = "pan-sinkhole-default-ip";
/// The only IPv6 sinkhole SCM takes.
pub(super) const SINKHOLE_V6: &str = "::1";

/// Gives the DNS policies of a DNS security profile the sinkhole SCM
/// requires. Seen live on 2026-12-15: a profile whose list or category
/// action is `sinkhole` is refused without both addresses (`sinkhole
/// constraints failed`), `ipv4_address` must be `127.0.0.1` or
/// `pan-sinkhole-default-ip`, and `ipv6_address` must be `::1`. PAN-OS
/// names its own sinkhole `sinkhole.paloaltonetworks.com` and
/// `2600:5200::1`, which become the two SCM values; any other address has
/// no SCM value and gets a line.
pub(super) fn normalize_sinkholes(
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    for folder in own.iter_mut() {
        for profile in folder
            .get_mut("dns-security-profiles")
            .into_iter()
            .flatten()
        {
            let name = profile["name"].as_str().unwrap_or_default().to_string();
            let Some(Value::Object(domains)) = profile
                .as_object_mut()
                .and_then(|p| p.get_mut("botnet_domains"))
            else {
                continue;
            };
            let listed = |key: &str, hit: &dyn Fn(&Value) -> bool| {
                domains
                    .get(key)
                    .and_then(Value::as_array)
                    .is_some_and(|l| l.iter().any(|e| hit(&e["action"])))
            };
            let sinks = listed("lists", &|a| a.get("sinkhole").is_some())
                || listed("dns_security_categories", &|a| {
                    a.as_str() == Some("sinkhole")
                })
                || domains.contains_key("sinkhole");
            if !sinks {
                continue;
            }
            let given = |key: &str| {
                domains
                    .get("sinkhole")
                    .and_then(|s| s.get(key))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            let v4 = match given("ipv4_address").as_deref() {
                Some("127.0.0.1") => "127.0.0.1",
                None | Some("sinkhole.paloaltonetworks.com") | Some(DEFAULT_SINKHOLE_V4) => {
                    DEFAULT_SINKHOLE_V4
                }
                Some(other) => {
                    report.not_converted.push(format!(
                        "dns-security-profiles `{}`: the sinkhole address `{}`, because SCM takes \
                         only 127.0.0.1 or the Palo Alto Networks sinkhole; the profile uses the \
                         Palo Alto Networks sinkhole",
                        printable(&name),
                        printable(other)
                    ));
                    DEFAULT_SINKHOLE_V4
                }
            };
            if let Some(other) =
                given("ipv6_address").filter(|v| v != SINKHOLE_V6 && v != "2600:5200::1")
            {
                report.not_converted.push(format!(
                    "dns-security-profiles `{}`: the IPv6 sinkhole address `{}`, because SCM \
                     takes only ::1",
                    printable(&name),
                    printable(&other)
                ));
            }
            let mut sinkhole = json::Map::new();
            sinkhole.insert("ipv4_address".to_string(), Value::from(v4));
            sinkhole.insert("ipv6_address".to_string(), Value::from(SINKHOLE_V6));
            domains.insert("sinkhole".to_string(), Value::Object(sinkhole));
        }
    }
}

/// The collections whose rules take the default action as a missing
/// `action` key.
pub(super) const DEFAULT_ACTION_PROFILES: &[&str] =
    &["anti-spyware-profiles", "vulnerability-protection-profiles"];

/// Removes the empty `action` that a Panorama rule action `default` leaves
/// behind. Seen live on 2026-12-15 for both profile kinds: a create with
/// `action: {}` or `action: {default: {}}` in a rule answers HTTP 400
/// (`is missing 'action'`), and a create of the rule without `action` is
/// stored and means the default action.
/// Gives each object of a keyed collection (a certificate) its private key
/// as the registry holds one: the PEM key block that `convert` read, and a
/// passphrase derived from the key, so that two conversions are equal. A
/// key that could not be read is left out with a line, and the certificate
/// goes without it.
/// What the walker writes for an encrypted value it could not read, until
/// `carry_keys` counts it and puts the placeholder in its place.
pub(super) const UNREAD_SECRET: &str = "<secret not exported: not under the default master key>";

pub(super) fn carry_keys(own: &mut [BTreeMap<&'static str, Vec<Value>>], report: &mut Report) {
    fn count_unread(v: &mut Value) -> usize {
        match v {
            Value::String(text) if text == UNREAD_SECRET => {
                *v = Value::from(snapshot::SECRET_PLACEHOLDER);
                1
            }
            Value::Array(members) => members.iter_mut().map(count_unread).sum(),
            Value::Object(map) => map.values_mut().map(count_unread).sum(),
            _ => 0,
        }
    }
    report.secrets_unread = 0;
    // Counted here, on what the snapshot will hold: an object that was
    // excluded or left out took its secret along.
    fn plain_forms(v: &Value) -> usize {
        match v {
            Value::String(_) => usize::from(snapshot::plain_text(v).is_some()),
            Value::Array(members) => members.iter().map(plain_forms).sum(),
            Value::Object(map) => map.values().map(plain_forms).sum(),
            _ => 0,
        }
    }
    report.secrets_read = 0;
    for folder in own.iter_mut() {
        for (name, items) in folder.iter_mut() {
            let Some(keyed) = client::collection_named(name).and_then(|(_, c)| c.secret.keyed)
            else {
                continue;
            };
            for item in items.iter_mut() {
                let Some(fields) = item.as_object_mut() else {
                    continue;
                };
                let Some(held) = fields.remove(keyed.key) else {
                    continue;
                };
                if held.as_str() == Some(UNREAD_SECRET) {
                    report.secrets_unread += 1;
                }
                // A key under a passphrase of its own cannot be opened by
                // one scmuggler makes, so it is left out like an unread key.
                let text = snapshot::plain_text(&held);
                match text
                    .as_deref()
                    .and_then(snapshot::key_block_in)
                    .filter(|key| {
                        !key.starts_with("-----BEGIN ENCRYPTED")
                            && !key.contains("Proc-Type: 4,ENCRYPTED")
                    }) {
                    Some(key) => {
                        report.secrets_read += 1;
                        let digest = crate::sha256::sha256(&[key.as_bytes()]);
                        let mut seed = [0u8; 12];
                        seed.copy_from_slice(&digest[..12]);
                        fields.insert(keyed.key.to_string(), Value::from(key));
                        fields.insert(
                            keyed.passphrase.to_string(),
                            Value::from(snapshot::key_passphrase(&seed)),
                        );
                    }
                    None => {
                        *report
                            .left_out
                            .entry((name, "private-key".to_string()))
                            .or_default() += 1;
                    }
                }
            }
        }
    }
    report.secrets_read += own
        .iter()
        .flat_map(|folder| folder.values().flatten())
        .map(plain_forms)
        .sum::<usize>();
    report.secrets_unread += own
        .iter_mut()
        .flat_map(|folder| folder.values_mut().flatten())
        .map(count_unread)
        .sum::<usize>();
}

pub(super) fn drop_default_actions(own: &mut [BTreeMap<&'static str, Vec<Value>>]) {
    for folder in own.iter_mut() {
        for name in DEFAULT_ACTION_PROFILES {
            for profile in folder.get_mut(name).into_iter().flatten() {
                let Some(Value::Array(rules)) =
                    profile.as_object_mut().and_then(|p| p.get_mut("rules"))
                else {
                    continue;
                };
                for rule in rules.iter_mut() {
                    let Some(fields) = rule.as_object_mut() else {
                        continue;
                    };
                    if fields
                        .get("action")
                        .and_then(Value::as_object)
                        .is_some_and(|a| a.is_empty())
                    {
                        fields.remove("action");
                    }
                }
            }
        }
    }
}

/// Links profiles the way an SCM profile group names them. A group's
/// antivirus member takes the place of its WildFire member when it has
/// none (the antivirus profile is converted into a WildFire and antivirus
/// profile of its name); with both, the WildFire member is kept and the
/// antivirus member left out. A group without a DNS security member gets
/// the DNS security profile converted from its anti-spyware profile, when
/// the folder or one above it holds one of that name; a group whose
/// anti-spyware profile gives none (a predefined profile, or one without
/// DNS policies) gets a line.
pub(super) fn link_profiles(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    let lines = lineages(containers);
    for (at, line) in lines.iter().enumerate() {
        let mut dns: BTreeSet<String> = line
            .iter()
            .flat_map(|&i| own[i].get("dns-security-profiles").into_iter().flatten())
            .map(item_key)
            .collect();
        // A profile `--exclude` left out is still named: the group then
        // uses the tenant's profile of that name, as the warning says, and
        // does not lose DNS security without a word.
        for &i in line {
            let prefix = format!("{}/dns-security-profiles/", containers[i].folder);
            let left_out = report
                .excluded
                .iter()
                .filter_map(|e| e.strip_prefix(&prefix));
            dns.extend(left_out.map(str::to_string));
        }
        let spy: BTreeSet<String> = line
            .iter()
            .flat_map(|&i| own[i].get("anti-spyware-profiles").into_iter().flatten())
            .map(item_key)
            .collect();
        for group in own[at].get_mut("profile-groups").into_iter().flatten() {
            let Value::Object(m) = group else { continue };
            if let Some(virus) = m.remove("virus") {
                if m.contains_key("virus_and_wildfire_analysis") {
                    *report
                        .left_out
                        .entry(("profile-groups", "virus".to_string()))
                        .or_default() += 1;
                } else {
                    m.insert("virus_and_wildfire_analysis".into(), virus);
                }
            }
            if m.contains_key("dns_security") {
                continue;
            }
            let spyware = m
                .get("spyware")
                .and_then(|s| s[0].as_str())
                .map(str::to_string);
            let Some(name) = spyware else { continue };
            // `substitute_predefined_profiles` gives such a group the
            // predefined DNS security profile of SCM.
            if is_panos_predefined("spyware", &name) && !spy.contains(&name) {
                continue;
            }
            if dns.contains(&name) {
                m.insert(
                    "dns_security".into(),
                    Value::Array(vec![name.as_str().into()]),
                );
                continue;
            }
            report.not_converted.push(format!(
                "profile-groups `{}` of folder `{}`: its anti-spyware profile `{}` gives no \
                 converted DNS security profile (it is predefined or has no DNS policies), so \
                 the group names none",
                printable(m.get("name").and_then(Value::as_str).unwrap_or_default()),
                printable(&containers[at].folder),
                printable(&name)
            ));
        }
    }
}

/// The security profiles PAN-OS ships with, by the member of a profile
/// group that names them and the collection a converted profile of that
/// kind is in. SCM has none of them; its predefined profile of every kind
/// is `best-practice` (seen in the lab tenant's listings).
pub(super) const PANOS_PREDEFINED: &[(&str, &str, &[&str])] = &[
    ("spyware", "anti-spyware-profiles", &["default", "strict"]),
    (
        "vulnerability",
        "vulnerability-protection-profiles",
        &["default", "strict"],
    ),
    (
        "virus_and_wildfire_analysis",
        "wildfire-anti-virus-profiles",
        &["default"],
    ),
    ("url_filtering", "url-access-profiles", &["default"]),
    (
        "file_blocking",
        "file-blocking-profiles",
        &["basic file blocking", "strict file blocking"],
    ),
];

/// The predefined profile of SCM that stands in for a PAN-OS one.
pub(super) const SCM_PREDEFINED: &str = "best-practice";

pub(super) fn is_panos_predefined(member: &str, name: &str) -> bool {
    PANOS_PREDEFINED
        .iter()
        .any(|(m, _, names)| *m == member && names.contains(&name))
}

/// Replaces a profile group member that names a profile PAN-OS ships with
/// (`default`, `strict`, the two file blocking profiles) by `best-practice`,
/// the predefined profile of SCM, unless the folder or one above it
/// converted a profile of that name. Seen live on 2026-12-15: the create of
/// a group that names the URL filtering profile `default` is refused,
/// `'default' is not a valid reference`. A group whose anti-spyware profile
/// is replaced and that names no DNS security profile gets `best-practice`
/// there too. Each replacement is a line, and the default output counts
/// them, because `best-practice` can block what the PAN-OS profile allowed.
pub(super) fn substitute_predefined_profiles(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    let mut replaced = 0usize;
    let lines = lineages(containers);
    for (at, line) in lines.iter().enumerate() {
        let converted: Vec<BTreeSet<String>> = PANOS_PREDEFINED
            .iter()
            .map(|(_, collection, _)| {
                line.iter()
                    .flat_map(|&i| own[i].get(collection).into_iter().flatten())
                    .map(item_key)
                    .collect()
            })
            .collect();
        for group in own[at].get_mut("profile-groups").into_iter().flatten() {
            let Value::Object(m) = group else { continue };
            let group_name = m
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let mut spyware_replaced = false;
            for ((member, _, _), have) in PANOS_PREDEFINED.iter().zip(&converted) {
                let Some(Value::Array(names)) = m.get_mut(*member) else {
                    continue;
                };
                for value in names.iter_mut() {
                    let Some(name) = value.as_str().map(str::to_string) else {
                        continue;
                    };
                    if !is_panos_predefined(member, &name) || have.contains(&name) {
                        continue;
                    }
                    *value = Value::from(SCM_PREDEFINED);
                    replaced += 1;
                    spyware_replaced |= *member == "spyware";
                    report.not_converted.push(format!(
                        "profile-groups `{}` of folder `{}`: `{member}` named the PAN-OS \
                         predefined profile `{}`, which SCM does not have; it names the SCM \
                         predefined profile `{SCM_PREDEFINED}` now",
                        printable(&group_name),
                        printable(&containers[at].folder),
                        printable(&name)
                    ));
                }
            }
            if spyware_replaced && !m.contains_key("dns_security") {
                m.insert(
                    "dns_security".into(),
                    Value::Array(vec![SCM_PREDEFINED.into()]),
                );
            }
        }
    }
    if replaced > 0 {
        report.notes.push(format!(
            "{replaced} profile group member(s) named a predefined PAN-OS profile (`default`, \
             `strict`, a predefined file blocking profile), which SCM does not have; each names \
             the SCM predefined profile `{SCM_PREDEFINED}` now, which can block more than the \
             PAN-OS profile did (--verbose lists them)"
        ));
    }
}
