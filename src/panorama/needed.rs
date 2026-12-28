use super::*;

/// What an item names, as the collections the name can be in and the name:
/// its registry reference fields, `tag`, and `$` variable names. A profile
/// group also names the DNS security profile of the name of each of its
/// anti-spyware profiles, which `link_profiles` gives it later.
pub(super) fn named_by(collection: &str, item: &Value) -> Vec<(&'static [&'static str], String)> {
    const TAGS: &[&str] = &["tags"];
    const DNS: &[&str] = &["dns-security-profiles"];
    let refs = client::collection_named(collection).map_or(&[][..], |(_, c)| c.refs);
    let fields = refs.iter().map(|r| (r.field, r.to)).chain([("tag", TAGS)]);
    let mut out = Vec::new();
    for (field, to) in fields {
        let parts: Vec<&str> = field.split('.').collect();
        let mut names = Vec::new();
        strings_below(item, &parts, &mut names);
        out.extend(names.into_iter().map(|n| (to, n.to_string())));
    }
    let mut dollars = Vec::new();
    dollar_strings(item, &mut dollars);
    out.extend(
        dollars
            .into_iter()
            .map(|n| (VARIABLE_TARGETS, n.to_string())),
    );
    // `link_profiles` later gives a profile group the DNS security profile
    // of each anti-spyware profile it names.
    if collection == "profile-groups" {
        let mut spyware = Vec::new();
        strings_below(item, &["spyware"], &mut spyware);
        out.extend(spyware.into_iter().map(|n| (DNS, n.to_string())));
    }
    for (c, field, to) in EXTRA_NAMES {
        if *c == collection {
            let parts: Vec<&str> = field.split('.').collect();
            let mut names = Vec::new();
            strings_below(item, &parts, &mut names);
            out.extend(names.into_iter().map(|n| (*to, n.to_string())));
        }
    }
    out
}

/// Names that no registry reference covers and that `--shared-needed`
/// follows: the antivirus profile of a profile group's `virus` member
/// (`link_profiles` runs later), the data objects of a data filtering
/// profile, the lists of a DNS security profile and the exception list of
/// an anti-spyware profile, and the categories of a URL category of type
/// Category Match (a list of URLs names nothing a folder holds).
pub(super) const EXTRA_NAMES: &[(&str, &str, &[&str])] = &[
    // A static route can give its destination and its next hop as an
    // address object (PAN-OS; not checked against a tenant). A literal
    // prefix or address names nothing.
    (
        "virtual-routers",
        "routing_table.ip.static_route.destination",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "routing_table.ip.static_route.nexthop.ip_address",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "routing_table.ipv6.static_route.destination",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "routing_table.ipv6.static_route.nexthop.ipv6_address",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.routing_table.ip.static_route.destination",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.routing_table.ip.static_route.nexthop.ip_address",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.routing_table.ipv6.static_route.destination",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.routing_table.ipv6.static_route.nexthop.ipv6_address",
        &["addresses"],
    ),
    // More places PAN-OS takes an address object by name (from memory of
    // PAN-OS, as the static route rows; a literal address names nothing).
    (
        "pbf-rules",
        "action.forward.nexthop.ip_address",
        &["addresses"],
    ),
    (
        "pbf-rules-post",
        "action.forward.nexthop.ip_address",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "protocol.bgp.peer_group.peer.peer_address.ip",
        &["addresses"],
    ),
    (
        "virtual-routers",
        "protocol.bgp.peer_group.peer.local_address.ip",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.bgp.peer_group.peer.peer_address.ip",
        &["addresses"],
    ),
    (
        "logical-routers",
        "vrf.bgp.peer_group.peer.local_address.ip",
        &["addresses"],
    ),
    ("ike-gateways", "peer_address.ip", &["addresses"]),
    ("ike-gateways", "local_address.ip", &["addresses"]),
    // The User-ID include and exclude lists of a zone hold addresses and
    // address groups (item 46 had taken them for users).
    (
        "zones",
        "user_acl.include_list",
        &["addresses", "address-groups"],
    ),
    (
        "zones",
        "user_acl.exclude_list",
        &["addresses", "address-groups"],
    ),
    ("profile-groups", "virus", &["wildfire-anti-virus-profiles"]),
    (
        "data-filtering-profiles",
        "rules.data_object",
        &["data-objects"],
    ),
    (
        "dns-security-profiles",
        "botnet_domains.lists.name",
        &["external-dynamic-lists"],
    ),
    (
        "anti-spyware-profiles",
        "inline_exception_edl_url",
        &["external-dynamic-lists"],
    ),
    ("url-categories", "list", &["url-categories"]),
    // The management profile and the address objects of an interface, and
    // the certificate of an IKE gateway: the registry follows the profile
    // only for an ethernet interface and none of the others.
    (
        "aggregate-interfaces",
        "layer3.interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    (
        "layer3-subinterfaces",
        "interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    (
        "vlan-interfaces",
        "interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    (
        "loopback-interfaces",
        "interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    (
        "tunnel-interfaces",
        "interface_management_profile",
        MANAGEMENT_PROFILES,
    ),
    ("ethernet-interfaces", "layer3.ip.name", ADDRESSES),
    ("aggregate-interfaces", "layer3.ip.name", ADDRESSES),
    ("layer3-subinterfaces", "ip.name", ADDRESSES),
    ("vlan-interfaces", "ip.name", ADDRESSES),
    ("loopback-interfaces", "ip.name", ADDRESSES),
    ("tunnel-interfaces", "ip.name", ADDRESSES),
    (
        "ike-gateways",
        "authentication.certificate.local_certificate.local_certificate_name",
        CERTIFICATES,
    ),
    // Certificates and certificate profiles that the registry does not
    // follow, each read in the shape of its mapping.
    (
        "certificate-profiles",
        "ca_certificates.ocsp_verify_cert",
        CERTIFICATES,
    ),
    (
        "authentication-profiles",
        "method.saml_idp.request_signing_certificate",
        CERTIFICATES,
    ),
    (
        "ssl-decryption-settings",
        "ssl_decrypt.root_ca_exclude_list",
        CERTIFICATES,
    ),
    (
        "hip-objects",
        "certificate.criteria.certificate_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "radius-server-profiles",
        "protocol.EAP_TTLS_with_PAP.radius_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "radius-server-profiles",
        "protocol.PEAP_MSCHAPv2.radius_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "radius-server-profiles",
        "protocol.PEAP_with_GTC.radius_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "ethernet-interfaces",
        "layer3.ddns_config.ddns_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "aggregate-interfaces",
        "layer3.ddns_config.ddns_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "layer3-subinterfaces",
        "ddns_config.ddns_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "vlan-interfaces",
        "ddns_config.ddns_cert_profile",
        CERTIFICATE_PROFILES,
    ),
    (
        "url-access-profiles",
        "mlav_category_exception",
        &["url-categories", "external-dynamic-lists"],
    ),
];

pub(super) const CERTIFICATES: &[&str] = &["certificates"];
pub(super) const CERTIFICATE_PROFILES: &[&str] = &["certificate-profiles"];

pub(super) const MANAGEMENT_PROFILES: &[&str] = &["interface-management-profiles"];
pub(super) const ADDRESSES: &[&str] = &["addresses"];

/// The custom signatures each kind of security profile uses by severity
/// and not by name, with the profile-group field that names that kind.
pub(super) const SIGNATURES: &[(&str, &str, &str)] = &[
    (
        "anti-spyware-signatures",
        "anti-spyware-profiles",
        "spyware",
    ),
    (
        "vulnerability-protection-signatures",
        "vulnerability-protection-profiles",
        "vulnerability",
    ),
];

pub(super) const VARIABLE_TARGETS: &[&str] = &[VARIABLES];

/// The tags a dynamic address group's filter names: quoted (`'a'` or
/// `"a"`) or bare words between `and`, `or`, `not`, and parentheses.
/// `None` when the filter cannot be read (an open quote, unbalanced
/// parentheses, or no tag at all).
pub(super) fn filter_tags(filter: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = filter.chars().collect();
    let (mut at, mut depth, mut tags) = (0, 0i32, Vec::new());
    while at < chars.len() {
        match chars[at] {
            c if c.is_whitespace() => at += 1,
            '(' => (depth, at) = (depth + 1, at + 1),
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
                at += 1;
            }
            quote @ ('\'' | '"') => {
                let end = chars[at + 1..].iter().position(|c| *c == quote)? + at + 1;
                tags.push(chars[at + 1..end].iter().collect());
                at = end + 1;
            }
            _ => {
                let start = at;
                while at < chars.len()
                    && !chars[at].is_whitespace()
                    && !matches!(chars[at], '(' | ')' | '\'' | '"')
                {
                    at += 1;
                }
                let word: String = chars[start..at].iter().collect();
                if !["and", "or", "not"].contains(&word.to_ascii_lowercase().as_str()) {
                    tags.push(word);
                }
            }
        }
    }
    (depth == 0 && !tags.is_empty()).then_some(tags)
}

/// The collections whose objects do something only when another object
/// or a rule names them: objects, profiles, and server profiles. An object
/// of another collection (a rule, an interface, a zone, a router, a
/// settings object) is config by itself.
pub(super) const REFERENCED_KINDS: &[&str] = &[
    "addresses",
    "address-groups",
    "services",
    "service-groups",
    "tags",
    "regions",
    "schedules",
    "certificates",
    "certificate-profiles",
    "application-filters",
    "application-groups",
    "applications",
    "external-dynamic-lists",
    "url-categories",
    "hip-objects",
    "hip-profiles",
    "dynamic-user-groups",
    "syslog-server-profiles",
    "http-server-profiles",
    "log-forwarding-profiles",
    "kerberos-server-profiles",
    "ldap-server-profiles",
    "radius-server-profiles",
    "saml-server-profiles",
    "tacacs-server-profiles",
    "authentication-profiles",
    "authentication-sequences",
    "interface-management-profiles",
    "zone-protection-profiles",
    "ike-crypto-profiles",
    "ipsec-crypto-profiles",
    "qos-profiles",
    "anti-spyware-profiles",
    "vulnerability-protection-profiles",
    "wildfire-anti-virus-profiles",
    "dns-security-profiles",
    "file-blocking-profiles",
    "url-access-profiles",
    "data-objects",
    "data-filtering-profiles",
    "decryption-profiles",
    "dos-protection-profiles",
    "profile-groups",
];

/// One `--exclude` value: the folder it is limited to, the collection, and
/// the name of the object.
pub(super) fn exclusion(value: &str) -> Result<(Option<&str>, &'static str, &str)> {
    let known = |name: &str| client::collection_named(name).map(|(_, c)| c.name);
    let (first, rest) = value.split_once('/').unwrap_or((value, ""));
    if let Some(collection) = known(first) {
        if !rest.is_empty() {
            return Ok((None, collection, rest));
        }
    }
    let (second, name) = rest.split_once('/').unwrap_or((rest, ""));
    match (known(second), name.is_empty()) {
        (Some(collection), false) => Ok((Some(first), collection, name)),
        _ => bail!(
            "--exclude `{}` is not <collection>/<name> or <folder>/<collection>/<name> with a \
             collection scmuggler knows",
            printable(value)
        ),
    }
}

/// Takes the objects `--exclude` names out of the conversion, before
/// anything is derived from them. A value that matches no object is an
/// error, so a typing mistake does not go unseen. Each object that is left
/// out is listed, and a warning names the converted objects that name it:
/// an import creates those only when the tenant has an object of that name.
pub(super) fn exclude_objects(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    walked: &mut [BTreeMap<&'static str, usize>],
    values: &[String],
    report: &mut Report,
) -> Result<StillNamed> {
    if values.is_empty() {
        return Ok(StillNamed::default());
    }
    let mut gone: HashSet<(usize, &'static str, usize)> = HashSet::new();
    for value in values {
        // A value is read as `<collection>/<name>` first. When that names
        // nothing and the value also reads as `<folder>/<collection>/<name>`
        // (a folder named like a collection), that reading is tried.
        let mut readings = vec![exclusion(value)?];
        if let (None, _, rest) = readings[0] {
            let first = value.split('/').next().unwrap_or_default();
            let known = |n: &str| client::collection_named(n).map(|(_, c)| c.name);
            if let Some((second, name)) = rest.split_once('/') {
                if let (Some(collection), false) = (known(second), name.is_empty()) {
                    readings.push((Some(first), collection, name));
                }
            }
        }
        let mut found = false;
        for (folder, collection, name) in &readings {
            if folder.is_some_and(|f| !containers.iter().any(|c| c.folder == f)) {
                continue;
            }
            for (i, container) in containers.iter().enumerate() {
                if folder.is_some_and(|f| f != container.folder) {
                    continue;
                }
                let Some((collection, list)) = own[i].get_key_value(collection) else {
                    continue;
                };
                for (idx, item) in list.iter().enumerate() {
                    if shown_key(&item_key(item)) == *name {
                        found = true;
                        gone.insert((i, *collection, idx));
                    }
                }
            }
            if found {
                break;
            }
        }
        if found {
            continue;
        }
        if let [(Some(folder), ..)] = readings.as_slice() {
            if !containers.iter().any(|c| c.folder == *folder) {
                bail!(
                    "--exclude `{}`: the conversion has no folder `{}`",
                    printable(value),
                    printable(folder)
                );
            }
        }
        bail!(
            "--exclude `{}` matches no converted object; names are case-sensitive and are \
             the names of the Panorama config",
            printable(value)
        );
    }
    // What names an object that goes. A name resolves as an import
    // resolves it, in the folder of what names it and then the folders
    // above, and when no folder of that line defines it, in the folders
    // below, where `place_dependents` later moves what names it.
    let lines: Vec<Vec<usize>> = lineages(containers);
    let lowers = lowers_of(&lines);
    let mut by_name: HashMap<(usize, &str, String), usize> = HashMap::new();
    for (i, map) in own.iter().enumerate() {
        for (c, list) in map {
            for (idx, item) in list.iter().enumerate() {
                by_name.entry((i, c, item_key(item))).or_insert(idx);
            }
        }
    }
    let label = |i: usize, c: &str, item: &Value| {
        format!(
            "{}/{c}/{}",
            containers[i].folder,
            shown_key(&item_key(item))
        )
    };
    let without_folder = |v: &Value| {
        let mut v = v.clone();
        if let Some(fields) = v.as_object_mut() {
            fields.remove("folder");
        }
        v
    };
    // What a name resolves to from a folder: the nearest object of one of
    // the collections in the folder's line.
    let resolve = |from: usize, targets: &[&'static str], name: &str| {
        lines[from].iter().rev().find_map(|&j| {
            targets.iter().find_map(|t| {
                let at = by_name.get(&(j, *t, name.to_string()))?;
                Some((j, *t, *at))
            })
        })
    };
    // Two objects of one name are the same for what names them when their
    // text is the same and every name in them resolves to the same object
    // from both folders (a group of the same members whose member is
    // overridden below is another group).
    let same_object = |a: (usize, &'static str, usize), b: (usize, &'static str, usize)| {
        let (x, y) = (&own[a.0][a.1][a.2], &own[b.0][b.1][b.2]);
        if without_folder(x) != without_folder(y) {
            return false;
        }
        let mut wanted = named_by(a.1, x);
        wanted.extend(named_in_expressions(a.1, x));
        wanted
            .iter()
            .all(|(targets, name)| resolve(a.0, targets, name) == resolve(b.0, targets, name))
    };
    let mut named = StillNamed::default();
    for (i, map) in own.iter().enumerate() {
        for (c, list) in map {
            for (idx, item) in list.iter().enumerate() {
                if gone.contains(&(i, *c, idx)) {
                    continue;
                }
                let by = (i, *c, item_key(item));
                let mut wanted = named_by(c, item);
                wanted.extend(named_in_expressions(c, item));
                for (targets, name) in wanted {
                    let hits_in = |folders: &[usize]| -> Vec<(usize, &'static str, usize)> {
                        let mut hits = Vec::new();
                        for &j in folders {
                            for t in targets {
                                let at = by_name.get(&(j, *t, name.clone()));
                                if let (Some(at), Some((t, _))) = (at, own[j].get_key_value(t)) {
                                    hits.push((j, *t, *at));
                                }
                            }
                        }
                        hits
                    };
                    let nearest_first: Vec<usize> = lines[i].iter().rev().copied().collect();
                    let above = hits_in(&nearest_first);
                    let Some(&(j, t, at)) = above.first() else {
                        // Defined only below: each object of that name that
                        // goes is one the mover of this item would need.
                        for (j, t, at) in hits_in(&lowers[i]) {
                            if gone.contains(&(j, t, at)) {
                                let target = label(j, t, &own[j][t][at]);
                                named.gone.entry(target).or_default().insert(by.clone());
                            }
                        }
                        continue;
                    };
                    // An object of the name in a folder below overrides the
                    // one this item sees for the firewalls of that folder.
                    // When it goes, they get the one above instead.
                    for low in hits_in(&lowers[i]) {
                        if !gone.contains(&low) {
                            continue;
                        }
                        let next = lines[low.0].iter().rev().skip(1).find_map(|&k| {
                            targets.iter().find_map(|u| {
                                let at = by_name.get(&(k, *u, name.clone()))?;
                                let hit = (k, own[k].get_key_value(u)?.0, *at);
                                (!gone.contains(&(hit.0, *hit.1, hit.2))).then_some(hit)
                            })
                        });
                        if let Some((k, u, at)) = next {
                            if !same_object((k, *u, at), low) {
                                let target = label(low.0, low.1, &own[low.0][low.1][low.2]);
                                let now = label(k, u, &own[k][u][at]);
                                named
                                    .uncovered
                                    .entry((target, now))
                                    .or_default()
                                    .insert(by.clone());
                            }
                        }
                    }
                    if !gone.contains(&(j, t, at)) {
                        continue;
                    }
                    let target = label(j, t, &own[j][t][at]);
                    match above.iter().find(|hit| !gone.contains(hit)) {
                        // The name now resolves to an object above.
                        Some(&(k, u, next)) => {
                            let now = &own[k][u][next];
                            if !same_object((k, u, next), (j, t, at)) {
                                named
                                    .uncovered
                                    .entry((target, label(k, u, now)))
                                    .or_default()
                                    .insert(by.clone());
                            }
                        }
                        None => {
                            named.gone.entry(target).or_default().insert(by.clone());
                        }
                    }
                }
            }
        }
    }
    // A dynamic address group loses the members that go: an address or an
    // address group that carries a tag its filter names.
    for (j, t, at) in &gone {
        if !["addresses", "address-groups"].contains(t) {
            continue;
        }
        let member = &own[*j][*t][*at];
        let mut carried = Vec::new();
        strings_below(member, &["tag"], &mut carried);
        for (i, map) in own.iter().enumerate() {
            let groups = map.get_key_value("address-groups");
            for (idx, group) in groups.iter().flat_map(|(_, l)| l.iter().enumerate()) {
                let (c, _) = groups.expect("some, or no group");
                if gone.contains(&(i, *c, idx)) {
                    continue;
                }
                let filter = group["dynamic"]["filter"].as_str();
                let tags = filter.and_then(filter_tags).unwrap_or_default();
                // Only a group whose firewalls see the member loses it: the
                // member is in the group's line, or below the group.
                let sees = lines[i].contains(j) || lowers[i].contains(j);
                if sees && tags.iter().any(|tag| carried.contains(&tag.as_str())) {
                    named
                        .members
                        .entry(label(*j, t, member))
                        .or_default()
                        .insert((i, *c, item_key(group)));
                }
            }
        }
    }
    // A rule that goes changes the policy by itself, whatever names it.
    let mut rules: Vec<String> = Vec::new();
    for (j, t, at) in &gone {
        let is_rule = client::collection_named(t).is_some_and(|(_, c)| c.rulebase().is_some());
        if !is_rule {
            continue;
        }
        let rule = &own[*j][*t][*at];
        let action = match rule["action"].as_str() {
            Some(action) => format!(" (action {})", printable(action)),
            None => String::new(),
        };
        rules.push(format!(
            "--exclude left out the rule {}{action}, so it is not in the converted policy, and \
             what it matched falls to the rules below it",
            printable(&label(*j, t, rule))
        ));
    }
    rules.sort();
    report.warnings.extend(rules);
    let mut excluded: Vec<String> = Vec::new();
    for (i, map) in own.iter_mut().enumerate() {
        for (c, list) in map.iter_mut() {
            let mut at = 0;
            let own_items = walked[i].get(c).copied().unwrap_or(0);
            let mut own_gone = 0;
            list.retain(|item| {
                let idx = at;
                at += 1;
                if !gone.contains(&(i, *c, idx)) {
                    return true;
                }
                if idx < own_items {
                    own_gone += 1;
                }
                excluded.push(format!(
                    "{}/{c}/{}",
                    containers[i].folder,
                    shown_key(&item_key(item))
                ));
                false
            });
            if let Some(count) = walked[i].get_mut(c) {
                *count -= own_gone;
            }
        }
    }
    excluded.sort();
    report.excluded = excluded;
    let referrers = named
        .gone
        .values()
        .chain(named.uncovered.values())
        .chain(named.members.values());
    let mut was = BTreeMap::new();
    for by in referrers.flatten() {
        let list = own[by.0].get(by.1).map(Vec::as_slice).unwrap_or_default();
        if let Some(item) = list.iter().find(|v| item_key(v) == by.2) {
            was.insert(by.clone(), item.clone());
        }
    }
    named.was = was;
    Ok(named)
}

/// What names an object: its container, collection, and key.
pub(super) type Referrers = BTreeSet<(usize, &'static str, String)>;

/// The objects `--exclude` left out that a converted object still names.
#[derive(Default)]
pub(super) struct StillNamed {
    /// By the label of the excluded object: what names it, when no object
    /// of that name is left for it in the conversion.
    pub(super) gone: BTreeMap<String, Referrers>,
    /// By the labels of the excluded object and of the object of that name
    /// in a folder above, which has other content and which the name now
    /// resolves to.
    pub(super) uncovered: BTreeMap<(String, String), Referrers>,
    /// By the label of an excluded address or address group: the dynamic
    /// address groups that can see it and whose filter matches a tag it
    /// carries.
    pub(super) members: BTreeMap<String, Referrers>,
    /// Each referrer as it was when the objects were excluded, so that an
    /// object of its name that a folder below defines itself is not taken
    /// for it after `place_dependents` moved things.
    pub(super) was: BTreeMap<(usize, &'static str, String), Value>,
}

/// One warning for each excluded object that an object still in the
/// conversion names (`--shared-needed` may have left a referrer out since).
pub(super) fn warn_still_named(
    containers: &[Container],
    own: &[BTreeMap<&'static str, Vec<Value>>],
    named: StillNamed,
    report: &mut Report,
) {
    let lines: Vec<Vec<usize>> = lineages(containers);
    let lowers = lowers_of(&lines);
    // The referrer itself, not another object of its name: the content is
    // the one it had when the objects were excluded.
    let holds = |i: usize, by: &(usize, &'static str, String)| {
        let list = own[i].get(by.1).map(Vec::as_slice).unwrap_or_default();
        // `place_dependents` gives a copy the folder it goes to.
        let bare = |v: &Value| {
            let mut v = v.clone();
            if let Some(fields) = v.as_object_mut() {
                fields.remove("folder");
            }
            v
        };
        let was = named.was.get(by).map(bare);
        list.iter()
            .any(|v| item_key(v) == by.2 && was.as_ref().is_some_and(|w| *w == bare(v)))
    };
    // A referrer is named where it is now: in its folder, or in the
    // folders below that `place_dependents` moved it to. One that is not
    // converted any more is not named.
    let shown = |by: &Referrers| -> Option<String> {
        let mut labels: Vec<String> = Vec::new();
        for referrer in by {
            let (i, c, key) = referrer;
            let at: Vec<usize> = match holds(*i, referrer) {
                true => vec![*i],
                false => lowers[*i]
                    .iter()
                    .copied()
                    .filter(|&j| holds(j, referrer))
                    .collect(),
            };
            for j in at {
                labels.push(printable(&format!(
                    "{}/{c}/{}",
                    containers[j].folder,
                    shown_key(key)
                )));
            }
        }
        (!labels.is_empty()).then(|| labels.join(", "))
    };
    for (target, by) in &named.gone {
        let Some(by) = shown(by) else { continue };
        report.warnings.push(format!(
            "--exclude left out {}, which {by} still name(s); an import creates what names it \
             only when the tenant has an object of that name in that folder or above it, and \
             what names it then uses the tenant's object, whatever that holds",
            printable(target)
        ));
    }
    for (target, by) in &named.members {
        let Some(by) = shown(by) else { continue };
        report.warnings.push(format!(
            "--exclude left out {}, which carries a tag that the filter of {by} matches, so \
             that dynamic address group loses it as a member unless the tenant has an object \
             with that tag",
            printable(target)
        ));
    }
    for ((target, now), by) in &named.uncovered {
        let Some(by) = shown(by) else { continue };
        report.warnings.push(format!(
            "--exclude left out {}, which {by} still name(s); the name now resolves to {}, \
             which has other content, so what names it uses that object",
            printable(target),
            printable(now)
        ));
    }
}

/// Records the objects of `REFERENCED_KINDS` that nothing converted names:
/// everything else is a root, and a name is followed as `reach` follows
/// it. A certificate is recorded apart, named or not, because an import
/// never writes one.
pub(super) fn note_unused(
    containers: &[Container],
    own: &[BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    let lines: Vec<Vec<usize>> = lineages(containers);
    let lowers = lowers_of(&lines);
    let found = reach(
        own,
        &lines,
        |_, c, _| !REFERENCED_KINDS.contains(&c),
        |_| true,
        Some(&lowers),
    );
    for (i, container) in containers.iter().enumerate() {
        for (c, list) in &own[i] {
            if !REFERENCED_KINDS.contains(c) {
                continue;
            }
            for (idx, item) in list.iter().enumerate() {
                let used = found.kept.contains(&(i, *c, idx));
                let name = shown_key(&item_key(item)).to_string();
                if *c == "certificates" {
                    report
                        .certificates
                        .entry(container.folder.clone())
                        .or_default()
                        .push((name, used));
                } else if !used {
                    report
                        .unused
                        .entry((container.folder.clone(), *c))
                        .or_default()
                        .insert(name);
                }
            }
        }
    }
}

/// For each container, the containers below it, from their lineages.
pub(super) fn lowers_of(lines: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut lowers: Vec<Vec<usize>> = vec![Vec::new(); lines.len()];
    for (d, line) in lines.iter().enumerate() {
        for &a in line.iter().filter(|&&a| a != d) {
            lowers[a].push(d);
        }
    }
    lowers
}

/// What an item names through an expression, next to `named_by`: the tags
/// of a dynamic address group's filter, and the HIP objects and tags in
/// the filter of a dynamic user group or the match of a HIP profile, as
/// `reach` follows them. Nothing for an expression that cannot be read.
pub(super) fn named_in_expressions(
    collection: &str,
    item: &Value,
) -> Vec<(&'static [&'static str], String)> {
    const TAGS: &[&str] = &["tags"];
    const WORDS: &[&str] = &["hip-objects", "tags"];
    let (text, targets) = match collection {
        "address-groups" => (item["dynamic"]["filter"].as_str(), TAGS),
        "dynamic-user-groups" => (item["filter"].as_str(), WORDS),
        "hip-profiles" => (item["match"].as_str(), WORDS),
        _ => (None, TAGS),
    };
    let words = text.and_then(filter_tags).unwrap_or_default();
    words.into_iter().map(|w| (targets, w)).collect()
}

/// What `reach` found.
pub(super) struct Reach {
    /// The items that are roots or that a kept item names, transitively,
    /// as (container, collection, index).
    pub(super) kept: HashSet<(usize, &'static str, usize)>,
    /// The dynamic address groups whose filter was read.
    pub(super) dynamic: BTreeSet<String>,
    /// The dynamic address groups whose filter could not be read.
    pub(super) unreadable: BTreeSet<String>,
    /// The dynamic user groups and HIP profiles whose expression could not
    /// be read.
    pub(super) unreadable_expressions: BTreeSet<String>,
}

/// The items that `root` names and everything they name, transitively,
/// through `named_by`, the tags of a dynamic address group's filter (which
/// also keep the addresses and address groups that carry one, in the
/// containers `tagged_in` accepts), and the HIP objects and tags in the
/// expressions of dynamic user groups and HIP profiles. A name resolves in
/// the container of the item that names it or the nearest one above.
pub(super) fn reach(
    own: &[BTreeMap<&'static str, Vec<Value>>],
    lines: &[Vec<usize>],
    root: impl Fn(usize, &str, usize) -> bool,
    tagged_in: impl Fn(usize) -> bool,
    below: Option<&[Vec<usize>]>,
) -> Reach {
    let mut by_name: HashMap<(usize, &str, String), usize> = HashMap::new();
    let mut kept: HashSet<(usize, &'static str, usize)> = HashSet::new();
    let mut queue: Vec<(usize, &'static str, usize)> = Vec::new();
    for (i, map) in own.iter().enumerate() {
        for (c, list) in map {
            for (idx, item) in list.iter().enumerate() {
                by_name.entry((i, c, item_key(item))).or_insert(idx);
                if root(i, c, idx) {
                    kept.insert((i, c, idx));
                    queue.push((i, c, idx));
                }
            }
        }
    }
    // The addresses and address groups of the needed folders by the tags
    // they carry, for the filters of dynamic address groups.
    let mut tagged: HashMap<String, Vec<(usize, &'static str, usize)>> = HashMap::new();
    for (j, map) in own.iter().enumerate().filter(|(j, _)| tagged_in(*j)) {
        for (coll, list) in map
            .iter()
            .filter(|(c, _)| ["addresses", "address-groups"].contains(c))
        {
            for (at, v) in list.iter().enumerate() {
                let mut carried = Vec::new();
                strings_below(v, &["tag"], &mut carried);
                for t in carried {
                    tagged.entry(t.to_string()).or_default().push((j, coll, at));
                }
            }
        }
    }
    let mut dynamic: BTreeSet<String> = BTreeSet::new();
    let mut unreadable: BTreeSet<String> = BTreeSet::new();
    let mut unreadable_expressions: BTreeSet<String> = BTreeSet::new();
    let mut keep = |at: (usize, &'static str, usize), queue: &mut Vec<_>| {
        if kept.insert(at) {
            queue.push(at);
        }
    };
    while let Some((i, c, idx)) = queue.pop() {
        let item = &own[i][c][idx];
        let mut wanted = named_by(c, item);
        if c == "address-groups" {
            if let Some(filter) = item["dynamic"]["filter"].as_str() {
                match filter_tags(filter) {
                    Some(tags) => {
                        dynamic.insert(item_key(item));
                        for tag in &tags {
                            wanted.push((&["tags"], tag.clone()));
                        }
                        // With `below`, only a member the group's firewalls
                        // see counts: one in its line or below it.
                        let sees = |j: usize| {
                            below.is_none_or(|b| lines[i].contains(&j) || b[i].contains(&j))
                        };
                        for tag in &tags {
                            for &at in tagged.get(tag).into_iter().flatten() {
                                if sees(at.0) {
                                    keep(at, &mut queue);
                                }
                            }
                        }
                    }
                    None => {
                        unreadable.insert(item_key(item));
                    }
                }
            }
        }
        // The names in a dynamic user group's filter or a HIP profile's
        // match that are HIP objects or tags of the folders above.
        let expression = match c {
            "dynamic-user-groups" => item["filter"].as_str(),
            "hip-profiles" => item["match"].as_str(),
            _ => None,
        };
        if let Some(expression) = expression {
            match filter_tags(expression) {
                Some(words) => {
                    for word in words {
                        wanted.push((&["hip-objects", "tags"], word));
                    }
                }
                None => {
                    unreadable_expressions.insert(format!("{c} `{}`", printable(&item_key(item))));
                }
            }
        }
        for (targets, name) in wanted {
            let found = lines[i].iter().rev().find_map(|&j| {
                targets.iter().find_map(|t| {
                    let at = by_name.get(&(j, *t, name.clone()))?;
                    let (t, _) = own[j].get_key_value(t)?;
                    Some((j, *t, *at))
                })
            });
            if let Some(at) = found {
                keep(at, &mut queue);
                // Without `below` the nearest object is the one: an
                // override in a folder below is not looked for.
            }
            // With `below`, every object of that name in a container below
            // counts too: it overrides the name for the firewalls of that
            // folder, and for a name no container of the line defines,
            // `place_dependents` later moves what names it down to them.
            for &j in below.map_or(&[][..], |b| &b[i]) {
                for t in targets {
                    let at = by_name.get(&(j, *t, name.clone()));
                    if let (Some(at), Some((t, _))) = (at, own[j].get_key_value(t)) {
                        keep((j, *t, *at), &mut queue);
                    }
                }
            }
        }
    }
    Reach {
        kept,
        dynamic,
        unreadable,
        unreadable_expressions,
    }
}

/// With `--shared-needed`: of the objects the `ROLE_NEEDED` folders define
/// in their own Panorama element (the first `walked` items of each
/// collection), keeps the ones that a kept item names, transitively, and
/// drops the rest. Rules, settings objects, and template items are kept
/// and are roots, as is everything of the other folders. A name resolves
/// in the folder of the item that names it or the nearest folder above. A
/// kept dynamic address group keeps the tags its filter names and every
/// address and address group of a needed folder in its line that carries
/// one of them.
pub(super) fn keep_needed(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    walked: &[BTreeMap<&'static str, usize>],
    report: &mut Report,
) {
    let needed: Vec<bool> = containers
        .iter()
        .map(|c| report.roles.get(&c.folder).copied() == Some(ROLE_NEEDED))
        .collect();
    if !needed.contains(&true) {
        return;
    }
    // Rules, settings objects, and log match lists act by themselves.
    let kept_whole = |c: &str| {
        c.ends_with("-match-list")
            || client::collection_named(c).is_none_or(|(_, c)| {
                c.rulebase().is_some() || c.shape.identity == client::Identity::Single
            })
    };
    let candidate = |i: usize, c: &str, idx: usize| {
        needed[i] && idx < walked[i].get(c).copied().unwrap_or(0) && !kept_whole(c)
    };
    let lines: Vec<Vec<usize>> = lineages(containers);
    let Reach {
        mut kept,
        dynamic,
        unreadable,
        unreadable_expressions,
    } = reach(
        own,
        &lines,
        |i, c, idx| !candidate(i, c, idx),
        |j| needed[j],
        None,
    );
    // A custom signature is used by every profile of its kind whose rules
    // cover its severity, so the signatures of the needed folders stay
    // whole when a kept object uses a profile of that kind.
    let mut signatures = 0;
    for (sigs, profiles, field) in SIGNATURES {
        let used = kept.iter().any(|(i, c, idx)| {
            *c == *profiles
                || (*c == "profile-groups"
                    && own[*i][*c][*idx][*field]
                        .as_array()
                        .is_some_and(|a| !a.is_empty()))
        });
        if !used {
            continue;
        }
        for (i, map) in own.iter().enumerate() {
            let Some((sigs, list)) = map.get_key_value(sigs) else {
                continue;
            };
            for idx in 0..list.len() {
                if candidate(i, sigs, idx) && kept.insert((i, sigs, idx)) {
                    signatures += 1;
                }
            }
        }
    }
    if signatures > 0 {
        report.notes.push(format!(
            "--shared-needed keeps the {signatures} custom threat signature(s) of the folders \
             above, because the kept security profiles use them by severity and not by name"
        ));
    }
    let expressions = kept
        .iter()
        .filter(|(i, c, idx)| {
            let v = &own[*i][*c][*idx];
            (*c == "dynamic-user-groups" && v.get("filter").is_some())
                || (*c == "hip-profiles" && v.get("match").is_some())
        })
        .count();
    for (i, container) in containers.iter().enumerate() {
        if !needed[i] {
            continue;
        }
        let (mut total, mut left) = (0, 0);
        for (c, list) in own[i].iter_mut() {
            let mut at = 0;
            list.retain(|v| {
                let (idx, drop) = (at, candidate(i, c, at) && !kept.contains(&(i, *c, at)));
                at += 1;
                if candidate(i, c, idx) {
                    total += 1;
                }
                if drop {
                    left += 1;
                    report
                        .needed_left_out
                        .entry((container.folder.clone(), *c))
                        .or_default()
                        .insert(item_key(v));
                }
                !drop
            });
        }
        if total > 0 {
            report.notes.push(format!(
                "--shared-needed: folder `{}` keeps {} of its {total} objects, the ones the \
                 selected folders and the kept rules name, and leaves out {left} (--verbose \
                 lists them); its rules are kept",
                printable(&container.folder),
                total - left
            ));
        }
    }
    if !dynamic.is_empty() {
        let names: Vec<String> = dynamic
            .iter()
            .map(|n| format!("`{}`", printable(n)))
            .collect();
        report.notes.push(format!(
            "the dynamic address group(s) {} name their members by tag, so --shared-needed keeps \
             the tags their filters name and every address and address group of the folders \
             above that carries one of them",
            names.join(", ")
        ));
    }
    for name in &unreadable {
        report.warnings.push(format!(
            "--shared-needed cannot read the filter of the dynamic address group `{}`, so the \
             addresses and groups it matches in the folders above may be missing",
            printable(name)
        ));
    }
    if expressions > 0 {
        report.notes.push(format!(
            "--shared-needed follows the filters of dynamic user groups and the match \
             expressions of HIP profiles only to the HIP objects and tags of the folders above, \
             so what {expressions} kept object(s) name that way otherwise (users, user groups, \
             other attributes) may be missing"
        ));
    }
    for name in &unreadable_expressions {
        report.warnings.push(format!(
            "--shared-needed cannot read the expression of {name}, so the HIP objects and tags \
             it names in the folders above may be missing"
        ));
    }
}

/// With `--device-group-only`: records under `Report::left_out_names` every
/// object that a converted object names through a registry reference (or
/// as a tag) and that only `omitted` defines, the containers whose content
/// was left out. A name that the folder of the object or a folder above it
/// defines in one of the reference's collections is not one of them.
pub(super) fn note_left_out_names(
    containers: &[Container],
    own: &[BTreeMap<&'static str, Vec<Value>>],
    omitted: &[&Element],
    lines: &[Vec<usize>],
    report: &mut Report,
) {
    if omitted.is_empty() {
        return;
    }
    // What the omitted containers define. Their own report is dropped: the
    // user left them out.
    let mut gone: HashSet<(&'static str, String)> = HashSet::new();
    for element in omitted {
        let mut walker = Walker::new("", "");
        walker.walk(element, &[], None, false, &mut Report::default());
        for (collection, items) in walker.finish() {
            gone.extend(items.iter().map(|v| (collection, item_key(v))));
        }
    }
    let defined: Vec<HashSet<(&'static str, String)>> = own
        .iter()
        .map(|m| {
            m.iter()
                .flat_map(|(c, list)| list.iter().map(move |v| (*c, item_key(v))))
                .collect()
        })
        .collect();
    const TAGS: &[&str] = &["tags"];
    for (at, _) in containers.iter().enumerate() {
        for (collection, items) in &own[at] {
            let refs = client::collection_named(collection).map_or(&[][..], |(_, c)| c.refs);
            let fields = refs.iter().map(|r| (r.field, r.to)).chain([("tag", TAGS)]);
            for (field, to) in fields {
                let parts: Vec<&str> = field.split('.').collect();
                for item in items {
                    let mut names = Vec::new();
                    strings_below(item, &parts, &mut names);
                    for name in names {
                        let here = |t: &&'static str| {
                            lines[at]
                                .iter()
                                .any(|&i| defined[i].contains(&(*t, name.to_string())))
                        };
                        if to.iter().any(here) {
                            continue;
                        }
                        let left = to.iter().find(|t| gone.contains(&(**t, name.to_string())));
                        if let Some(target) = left {
                            report
                                .left_out_names
                                .entry((collection, target))
                                .or_default()
                                .insert(name.to_string());
                        }
                    }
                }
            }
        }
    }
}

/// The zones and the interfaces (names and `default_value`s) the folders
/// at `indexes` define.
pub(super) fn names_in(
    own: &[BTreeMap<&'static str, Vec<Value>>],
    indexes: &[usize],
) -> BTreeMap<&'static str, BTreeSet<String>> {
    let mut out: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for &i in indexes {
        for (collection, items) in &own[i] {
            let kind = match *collection {
                "zones" => "zones",
                c if c.ends_with("interfaces") => "interfaces",
                _ => continue,
            };
            for item in items {
                for key in ["name", "default_value"] {
                    if let Some(n) = item[key].as_str() {
                        out.entry(kind).or_default().insert(n.to_string());
                    }
                }
            }
        }
    }
    out
}
