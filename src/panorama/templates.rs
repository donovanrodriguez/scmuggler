use super::*;

/// The `oneOf` choices of the mapped shapes, by the PAN-OS element that
/// holds them (for a named entry, the list it sits in): each choice is a
/// list of branches, and each branch the elements it consists of. Derived
/// from the `oneOf` groups of the spec's request schemas, plus the static
/// route next hops and the interface modes the spec leaves out.
pub(super) const CHOICES: &[(&str, &[&[&str]])] = &[
    (
        "action",
        &[
            &["allow"],
            &["alert"],
            &["drop"],
            &["reset-client"],
            &["reset-server"],
            &["reset-both"],
            &["block-ip"],
        ],
    ),
    (
        "action",
        &[
            &["default"],
            &["allow"],
            &["alert"],
            &["drop"],
            &["reset-client"],
            &["reset-server"],
            &["reset-both"],
            &["block-ip"],
        ],
    ),
    ("action", &[&["forward"], &["discard"], &["no-pbf"]]),
    (
        "action",
        &[
            &["allow"],
            &["alert"],
            &["block"],
            &["duration", "track-by"],
        ],
    ),
    ("action", &[&["warning-only"], &["restart"]]),
    (
        "action",
        &[&["alert"], &["allow"], &["block"], &["sinkhole"]],
    ),
    ("action", &[&["deny"], &["allow"], &["protect"]]),
    (
        "address",
        &[&["ip-netmask"], &["ip-range"], &["ip-wildcard"], &["fqdn"]],
    ),
    ("address", &[&["address-type"], &["container-type"]]),
    ("address-group", &[&["static"], &["dynamic"]]),
    ("address-group", &[&["group-type"], &["container-type"]]),
    ("affected-host", &[&["client"], &["server"]]),
    (
        "aggregate-ethernet",
        &[
            &["layer2"],
            &["layer3"],
            &["virtual-wire"],
            &["ha"],
            &["tap"],
            &["decrypt-mirror"],
        ],
    ),
    (
        "algorithm",
        &[&["rsa-number-of-bits"], &["ecdsa-number-of-bits"]],
    ),
    (
        "algorithm",
        &[
            &["ip-modulo"],
            &["ip-hash"],
            &["weighted-round-robin"],
            &["balanced-round-robin"],
        ],
    ),
    ("allowas-in", &[&["origin"], &["occurrence"]]),
    ("auth-profile", &[&["password"], &["md5"]]),
    ("authentication", &[&["pre-shared-key"], &["certificate"]]),
    (
        "authentication-type",
        &[&["none"], &["symmetric-key"], &["autokey"]],
    ),
    ("bgp", &[&["ospf"], &["rib"]]),
    (
        "certificate-attributes",
        &[
            &["rfc822name"],
            &["dnsname"],
            &["uniform-resource-identifier"],
        ],
    ),
    ("class-bandwidth-type", &[&["mbps"], &["percentage"]]),
    ("client-version", &[&["contains"], &["is"], &["is-not"]]),
    ("connected-static", &[&["bgp"], &["ospf"], &["rib"]]),
    (
        "contains",
        &[
            &["Microsoft"],
            &["Apple"],
            &["Google"],
            &["Linux"],
            &["Other"],
        ],
    ),
    (
        "default",
        &[
            &["port"],
            &["ident-by-ip-protocol"],
            &["ident-by-icmp-type"],
            &["ident-by-icmp6-type"],
        ],
    ),
    (
        "default-action",
        &[
            &["allow"],
            &["alert"],
            &["drop"],
            &["reset-client"],
            &["reset-server"],
            &["reset-both"],
            &["block-ip"],
        ],
    ),
    ("dns-setting", &[&["servers"], &["dns-proxy-object"]]),
    ("domain", &[&["contains"], &["is"], &["is-not"]]),
    ("encryption-state", &[&["is"], &["is-not"]]),
    (
        "ethernet",
        &[
            &["aggregate-group"],
            &["tap"],
            &["layer2"],
            &["layer3"],
            &["virtual-wire"],
            &["ha"],
            &["decrypt-mirror"],
            &["log-card"],
        ],
    ),
    ("fallback", &[&["translated-address"], &["interface"]]),
    ("fallback", &[&["ip"], &["floating-ip"]]),
    ("from", &[&["zone"], &["interface"]]),
    ("has-malware", &[&["no"], &["yes"]]),
    ("host-id", &[&["contains"], &["is"], &["is-not"]]),
    ("host-name", &[&["contains"], &["is"], &["is-not"]]),
    ("imei", &[&["contains"], &["is"], &["is-not"]]),
    ("interface", &[&["server"], &["relay"]]),
    ("ipsec-crypto-profiles", &[&["esp"], &["ah"]]),
    ("is", &[&["wifi"], &["mobile"], &["unknown"]]),
    (
        "is-not",
        &[&["wifi"], &["mobile"], &["ethernet"], &["unknown"]],
    ),
    (
        "last-backup-time",
        &[&["not-available"], &["within"], &["not-within"]],
    ),
    ("last-checkin-time", &[&["within"], &["not-within"]]),
    (
        "last-scan-time",
        &[&["not-available"], &["within"], &["not-within"]],
    ),
    ("layer3", &[&["ip"], &["dhcp-client"], &["pppoe"]]),
    ("layer3", &[&["ip"], &["dhcp-client"]]),
    ("lease", &[&["unlimited"], &["timeout"]]),
    ("link-type", &[&["broadcast"], &["p2p"], &["p2mp"]]),
    ("local-rp", &[&["static-rp"], &["candidate-rp"]]),
    ("lifesize", &[&["kb"], &["mb"], &["gb"], &["tb"]]),
    (
        "lifetime",
        &[&["seconds"], &["minutes"], &["hours"], &["days"]],
    ),
    (
        "method",
        &[
            &["local-database"],
            &["saml-idp"],
            &["ldap"],
            &["radius"],
            &["tacplus"],
            &["kerberos"],
            &["cloud"],
        ],
    ),
    (
        "mfa-vendor-type",
        &[
            &["okta-adaptive-v1"],
            &["ping-identity-v1"],
            &["rsa-securid-access-v1"],
            &["duo-security-v2"],
        ],
    ),
    ("mgmt-type", &[&["static"], &["dhcp-client"]]),
    (
        "mode",
        &[&["forward-error-correction"], &["packet-duplication"]],
    ),
    ("model", &[&["contains"], &["is"], &["is-not"]]),
    (
        "monitor-mode",
        &[&["adaptive"], &["static-ip"], &["http-https"]],
    ),
    (
        "network",
        &[
            &["tap"],
            &["virtual-wire"],
            &["layer2"],
            &["layer3"],
            &["tunnel"],
            &["external"],
        ],
    ),
    ("network", &[&["is"], &["is-not"]]),
    ("next-hop", &[&["self"], &["self-force"]]),
    (
        "nexthop",
        &[
            &["ip-address"],
            &["ipv6-address"],
            &["fqdn"],
            &["next-vr"],
            &["next-lr"],
            &["discard"],
            &["receive"],
            &["tunnel"],
        ],
    ),
    ("not-within", &[&["days"], &["versions"]]),
    ("not-within", &[&["days"], &["hours"]]),
    (
        "operator",
        &[
            &["pattern-match"],
            &["greater-than"],
            &["less-than"],
            &["equal-to"],
        ],
    ),
    ("ospf", &[&["bgp"], &["rib"]]),
    ("peer-address", &[&["ip"], &["fqdn"], &["dynamic"]]),
    ("phone-number", &[&["contains"], &["is"], &["is-not"]]),
    ("prefix", &[&["network"], &["entry"]]),
    (
        "product-version",
        &[
            &["greater-equal"],
            &["greater-than"],
            &["is"],
            &["is-not"],
            &["less-equal"],
            &["less-than"],
            &["contains"],
            &["within"],
            &["not-within"],
        ],
    ),
    ("protection", &[&["aggregate"], &["classified"]]),
    ("protocol", &[&["tcp"], &["udp"]]),
    ("protocol", &[&["number"], &["tcp"], &["udp"]]),
    (
        "protocol",
        &[
            &["CHAP"],
            &["EAP-TTLS-with-PAP"],
            &["PAP"],
            &["PEAP-MSCHAPv2"],
            &["PEAP-with-GTC"],
        ],
    ),
    ("recurring", &[&["weekly"], &["daily"]]),
    (
        "recurring",
        &[
            &["five-minute"],
            &["hourly"],
            &["daily"],
            &["weekly"],
            &["monthly"],
        ],
    ),
    (
        "recurring",
        &[
            &["none"],
            &["every-30-mins"],
            &["hourly"],
            &["daily"],
            &["weekly"],
        ],
    ),
    (
        "recurring",
        &[&["none"], &["hourly"], &["daily"], &["weekly"]],
    ),
    (
        "recurring",
        &[
            &["none"],
            &["real-time"],
            &["every-min"],
            &["every-15-mins"],
            &["every-30-mins"],
            &["every-hour"],
        ],
    ),
    (
        "redistribution",
        &[&["bgp"], &["ospf"], &["connected-static"]],
    ),
    ("remove-private-AS", &[&["all"], &["replace-AS"]]),
    ("scan-white-list", &[&["ipv4"], &["ipv6"]]),
    ("scep-challenge", &[&["none"], &["fixed"], &["dynamic"]]),
    ("schedule-type", &[&["recurring"], &["non-recurring"]]),
    (
        "send-community",
        &[
            &["all"],
            &["both"],
            &["extended"],
            &["large"],
            &["standard"],
        ],
    ),
    ("serial-number", &[&["contains"], &["is"], &["is-not"]]),
    ("service", &[&["source"], &["source-v6"]]),
    (
        "severity",
        &[
            &["greater-equal"],
            &["greater-than"],
            &["is"],
            &["is-not"],
            &["less-equal"],
            &["less-than"],
        ],
    ),
    ("signature", &[&["combination"], &["standard"]]),
    (
        "source-translation",
        &[&["translated-address"], &["interface"]],
    ),
    ("source-translation", &[&["ip"], &["floating-ip"]]),
    ("static-ip", &[&["ip-address"], &["fqdn"]]),
    ("tag", &[&["contains"], &["is"], &["is-not"]]),
    ("tagging", &[&["no-tag"], &["tag"]]),
    ("tcp-syn", &[&["red"], &["syn-cookies"]]),
    (
        "type",
        &[
            &["predefined-ip"],
            &["predefined-url"],
            &["ip"],
            &["domain"],
            &["url"],
            &["imsi"],
            &["imei"],
        ],
    ),
    (
        "type",
        &[&["ssl-forward-proxy"], &["ssl-inbound-inspection"]],
    ),
    ("type", &[&["regular"], &["large"], &["extended"]]),
    ("type", &[&["normal"], &["stub"], &["nssa"]]),
    (
        "type",
        &[&["ibgp"], &["ebgp"], &["ibgp-confed"], &["ebgp-confed"]],
    ),
    ("type", &[&["ef"], &["af"], &["cs"], &["tos"], &["custom"]]),
    ("units", &[&["ip"], &["dhcp-client"]]),
    ("user-defined", &[&["ip"], &["ascii"], &["hex"]]),
    ("virdef-version", &[&["within"], &["not-within"]]),
    ("within", &[&["days"], &["versions"]]),
    ("within", &[&["days"], &["hours"]]),
];

/// The (choice, branch) pairs an element named `name` belongs to below an
/// element of context `ctx`.
pub(super) fn choices_of<'c>(
    ctx: &'c str,
    name: &'c str,
) -> impl Iterator<Item = (usize, usize)> + 'c {
    CHOICES
        .iter()
        .enumerate()
        .filter(move |(_, (c, _))| *c == ctx)
        .flat_map(move |(i, (_, branches))| {
            branches
                .iter()
                .position(|b| b.contains(&name))
                .map(|b| (i, b))
        })
}

/// The key a merge finds a child by: its element name and `name` attribute.
pub(super) fn child_key(e: &Element) -> (String, Option<String>) {
    (e.name.clone(), e.attr("name").map(str::to_string))
}

/// True when a merge descends into `e` instead of keeping it whole: it holds
/// children and is no member list.
pub(super) fn is_branch(e: &Element) -> bool {
    !e.children.is_empty() && e.children.iter().all(|c| c.name != "member")
}

/// Merges the children of `other` into `base`, whose context (`CHOICES`)
/// is `ctx`: a child `base` lacks is added, and one both have (same name and
/// same `name` attribute) is merged when both hold named children, so `base`
/// wins on every leaf and on every member list. A child of a choice whose
/// other branch `base` holds is left out, so a choice is never mixed. This
/// is how a template stack overrides its templates and an earlier template
/// overrides a later one.
pub(super) fn merge_into(base: &mut Element, other: &Element, ctx: &str) {
    let mut index: HashMap<(String, Option<String>), usize> = base
        .children
        .iter()
        .enumerate()
        .map(|(i, c)| (child_key(c), i))
        .collect();
    let held: Vec<(usize, usize)> = match CHOICES.iter().any(|(c, _)| *c == ctx) {
        true => base
            .children
            .iter()
            .flat_map(|c| choices_of(ctx, &c.name).collect::<Vec<_>>())
            .collect(),
        false => Vec::new(),
    };
    for oc in &other.children {
        let lost = choices_of(ctx, &oc.name)
            .any(|(choice, branch)| held.iter().any(|(c, b)| *c == choice && *b != branch));
        if lost {
            continue;
        }
        let key = child_key(oc);
        match index.get(&key) {
            Some(&i) => {
                let inner = match oc.name.as_str() {
                    "entry" => base.name.clone(),
                    name => name.to_string(),
                };
                let bc = &mut base.children[i];
                if is_branch(bc) && is_branch(oc) {
                    merge_into(bc, oc, &inner);
                }
            }
            None => {
                index.insert(key, base.children.len());
                base.children.push(oc.clone());
            }
        }
    }
}

/// Records `scope` as the owner of every named entry in `e` (the first
/// entry level of each branch), at its path below `path`.
pub(super) fn record_owners(
    e: &Element,
    path: &str,
    scope: &str,
    owners: &mut HashMap<String, String>,
) {
    if e.name == "entry" {
        owners.insert(path.to_string(), scope.to_string());
        return;
    }
    for c in &e.children {
        let part = match c.name.as_str() {
            "entry" => c.attr("name").unwrap_or_default(),
            name => name,
        };
        record_owners(c, &join(path, part), scope, owners);
    }
}

/// Merges one scope of a template (a virtual system, or the template's
/// shared area) into `base`. Containers merge, but a named entry is a whole
/// object: one `base` already has is kept, and one of another content is a
/// line in `conflicts` that names both scopes.
pub(super) fn merge_scopes(
    base: &mut Element,
    other: &Element,
    path: &str,
    scope: &str,
    owners: &mut HashMap<String, String>,
    conflicts: &mut Vec<String>,
) {
    let mut index: HashMap<(String, Option<String>), usize> = base
        .children
        .iter()
        .enumerate()
        .map(|(i, c)| (child_key(c), i))
        .collect();
    for oc in &other.children {
        let part = match oc.name.as_str() {
            "entry" => oc.attr("name").unwrap_or_default(),
            name => name,
        };
        let at = join(path, part);
        match index.get(&child_key(oc)) {
            None => {
                index.insert(child_key(oc), base.children.len());
                base.children.push(oc.clone());
                record_owners(oc, &at, scope, owners);
            }
            Some(&i) if oc.name == "entry" => {
                if base.children[i] != *oc {
                    let owner = owners.get(&at).map_or("an earlier scope", String::as_str);
                    conflicts.push(format!(
                        "`{}` of {scope} differs from the one of {owner}, which is kept",
                        printable(&at)
                    ));
                }
            }
            Some(&i) => {
                if is_branch(&base.children[i]) && is_branch(oc) {
                    merge_scopes(&mut base.children[i], oc, &at, scope, owners, conflicts);
                }
            }
        }
    }
}

/// One template's config as one element that `MAPPINGS` reads: the
/// children of every virtual system, of `config/shared`, the other areas of
/// `config/devices/entry` (`network`, `deviceconfig`), and every other
/// child of `config`. Objects of one name in two scopes are not mixed: a
/// virtual system's wins (PAN-OS resolves a name to it), the first virtual
/// system wins over a later one, and each conflict is returned as a line.
pub(super) fn flatten_template(t: &Element) -> (Element, Vec<String>) {
    let mut out = Element {
        name: "config".to_string(),
        ..Element::default()
    };
    let mut owners: HashMap<String, String> = HashMap::new();
    let mut conflicts: Vec<String> = Vec::new();
    let Some(config) = t.child("config") else {
        return (out, conflicts);
    };
    let wrap = |e: &Element| Element {
        children: vec![e.clone()],
        ..Element::default()
    };
    let devices = config.children.iter().filter(|p| p.name == "devices");
    let device_entries: Vec<&Element> = devices
        .flat_map(|d| d.children.iter().filter(|e| e.name == "entry"))
        .collect();
    for device in &device_entries {
        for vsys in device
            .children
            .iter()
            .filter(|a| a.name == "vsys")
            .flat_map(|a| a.children.iter().filter(|e| e.name == "entry"))
        {
            let scope = format!(
                "virtual system `{}`",
                printable(vsys.attr("name").unwrap_or_default())
            );
            merge_scopes(&mut out, vsys, "", &scope, &mut owners, &mut conflicts);
        }
    }
    for part in &config.children {
        match part.name.as_str() {
            "devices" => {}
            "shared" => merge_scopes(
                &mut out,
                part,
                "",
                "the template's shared area",
                &mut owners,
                &mut conflicts,
            ),
            _ => merge_scopes(
                &mut out,
                &wrap(part),
                "",
                "the template",
                &mut owners,
                &mut conflicts,
            ),
        }
    }
    for device in &device_entries {
        for area in device.children.iter().filter(|a| a.name != "vsys") {
            merge_scopes(
                &mut out,
                &wrap(area),
                "",
                "the template",
                &mut owners,
                &mut conflicts,
            );
        }
    }
    (out, conflicts)
}

/// The stacks and templates of a config, each template flattened once.
pub(super) struct Templates<'a> {
    pub(super) stacks: HashMap<&'a str, &'a Element>,
    pub(super) templates: HashMap<&'a str, &'a Element>,
    pub(super) flat: HashMap<String, Element>,
    /// The names of the stacks and templates read.
    pub(super) used: BTreeSet<String>,
}

impl<'a> Templates<'a> {
    pub(super) fn of(root: &'a Element) -> Templates<'a> {
        let index = |list: &str| -> HashMap<&'a str, &'a Element> {
            let mut out = HashMap::new();
            for e in root.entries(&["devices", "entry", list]) {
                if let Some(name) = e.attr("name") {
                    out.entry(name).or_insert(e);
                }
            }
            out
        };
        Templates {
            stacks: index("template-stack"),
            templates: index("template"),
            flat: HashMap::new(),
            used: BTreeSet::new(),
        }
    }

    /// The flattened config of a stack's own config (`stack` true) or of a
    /// template, flattened on first use, with its scope conflicts reported.
    pub(super) fn flat(
        &mut self,
        name: &str,
        stack: bool,
        report: &mut Report,
    ) -> Option<&Element> {
        let key = format!("{}{name}", if stack { "s:" } else { "t:" });
        if !self.flat.contains_key(&key) {
            let source = match stack {
                true => self.stacks.get(name)?,
                false => self.templates.get(name)?,
            };
            let (element, conflicts) = flatten_template(source);
            let kind = if stack { "template stack" } else { "template" };
            for line in conflicts {
                report
                    .not_converted
                    .push(format!("{kind} `{}`: {line}", printable(name)));
            }
            self.used.insert(name.to_string());
            self.flat.insert(key.clone(), element);
        }
        self.flat.get(&key)
    }

    /// The merged config a device group gets through one reference: a
    /// template stack's own config, then its templates in stack order, or
    /// one template, with a label for report lines.
    pub(super) fn root(
        &mut self,
        reference: &str,
        report: &mut Report,
    ) -> Option<(Element, String)> {
        if let Some(stack) = self.stacks.get(reference).copied() {
            let mut merged = self.flat(reference, true, report)?.clone();
            for t in stack
                .child("templates")
                .map(Element::members)
                .unwrap_or_default()
            {
                if let Some(template) = self.flat(t, false, report) {
                    merge_into(&mut merged, template, "config");
                }
            }
            return Some((merged, format!("template stack `{}`", printable(reference))));
        }
        let template = self.flat(reference, false, report)?.clone();
        Some((template, format!("template `{}`", printable(reference))))
    }
}

/// The items each device group folder gets from its templates, and its
/// variables (`vars`).
///
/// A folder gets the config of the template stacks (and templates) its
/// `reference-templates` names, each reference converted once, the first
/// reference winning an object; another one with other content is a line.
/// In Panorama a firewall gets only its own stack, while in SCM a folder
/// lists everything the folders above it define, so the config is placed so
/// that no folder sees template config of a folder above it while it holds
/// template config of its own: an object of a folder stays there only when
/// every folder below it that holds template config holds the same object
/// with the same content. Every other object goes, as copies, to the
/// topmost folders below it that neither hold template config nor have a
/// folder below them that does, and one line counts them for the folder
/// (whose own firewalls do not get them). When there is no such folder they
/// go to a new folder for the group's own firewalls, unless the group is
/// converted only because a selected one is below it (`ROLE_ABOVE`): then
/// they are left out with a note. Then an object a folder above
/// already holds with the same content is dropped, because the folder lists
/// it as a copy. A stack or template no device group references is
/// reported.
pub(super) fn template_items(
    root: &Element,
    containers: &[Container],
    mut vars: BTreeMap<String, Vec<Value>>,
    report: &mut Report,
) -> TemplateItems {
    let mut templates = Templates::of(root);
    let mut cache: HashMap<String, Option<BTreeMap<&'static str, Vec<Value>>>> = HashMap::new();
    let n = containers.len();
    let mut orig: Vec<BTreeMap<&'static str, Vec<Value>>> = vec![BTreeMap::new(); n];
    for (at, c) in containers.iter().enumerate() {
        let Some(element) = c.element.filter(|_| c.parent.is_some()) else {
            continue;
        };
        let refs = element.child("reference-templates").map(Element::members);
        let mut combined: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
        let mut first: HashMap<(&'static str, String), (String, String)> = HashMap::new();
        for reference in refs.unwrap_or_default() {
            if !cache.contains_key(reference) {
                let converted = templates.root(reference, report).map(|(merged, label)| {
                    let mut walker = Walker::new("", &label);
                    walker.walk(&merged, &[], None, false, report);
                    walker.finish()
                });
                cache.insert(reference.to_string(), converted);
            }
            let Some(items) = cache[reference].as_ref() else {
                report.not_converted.push(format!(
                    "{} references `{}`, which is no template or template stack of this config",
                    printable(&c.from),
                    printable(reference)
                ));
                continue;
            };
            for (collection, list) in items {
                let mine = combined.entry(collection).or_default();
                for item in list {
                    let key = item_key(item);
                    let content = content_of(item);
                    match first.get(&(*collection, key.clone())) {
                        None => {
                            first.insert((collection, key), (reference.to_string(), content));
                            mine.push(item.clone());
                        }
                        Some((_, kept)) if *kept == content => {}
                        Some((from, _)) => report.not_converted.push(format!(
                            "{collection} `{}` of folder `{}`: the template stacks of {} give it \
                             different content; the one from `{}` is kept",
                            printable(shown_key(&key)),
                            printable(&c.folder),
                            printable(&c.from),
                            printable(from)
                        )),
                    }
                }
            }
        }
        if let Some(found) = vars.remove(&c.folder) {
            combined.insert("variables", found);
        }
        for list in combined.values_mut() {
            for item in list.iter_mut() {
                if let Value::Object(m) = item {
                    m.insert("folder".into(), c.folder.as_str().into());
                }
            }
        }
        orig[at] = combined;
    }
    let lines: Vec<Vec<usize>> = lineages(containers);
    let holds: Vec<bool> = orig
        .iter()
        .map(|m| m.values().any(|l| !l.is_empty()))
        .collect();
    let below = |d: usize, f: usize| d != f && lines[d].contains(&f);
    let content: Vec<HashMap<(&'static str, String), String>> = orig
        .iter()
        .map(|m| {
            m.iter()
                .flat_map(|(c, list)| list.iter().map(move |v| ((*c, item_key(v)), content_of(v))))
                .collect()
        })
        .collect();
    let mut placed: Vec<BTreeMap<&'static str, Vec<Value>>> = vec![BTreeMap::new(); n];
    let mut taken: BTreeSet<String> = containers.iter().map(|c| c.folder.clone()).collect();
    let mut extra: Vec<(usize, String, ByCollection)> = Vec::new();
    for f in (0..n).filter(|&f| holds[f]) {
        let holders: Vec<usize> = (0..n).filter(|&d| holds[d] && below(d, f)).collect();
        let free = |e: usize| {
            !holds[e]
                && below(e, f)
                && !lines[e].iter().any(|&a| a != e && holds[a] && below(a, f))
                && !(0..n).any(|d| holds[d] && below(d, e))
        };
        let candidates: Vec<usize> = (0..n).filter(|&e| free(e)).collect();
        let targets: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&e| !lines[e].iter().any(|a| *a != e && candidates.contains(a)))
            .collect();
        let mut moved = 0;
        let mut own_firewalls: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
        for (collection, list) in &orig[f] {
            for item in list {
                let key = (*collection, item_key(item));
                let stays = holders
                    .iter()
                    .all(|&d| content[d].get(&key) == content[f].get(&key));
                if stays {
                    placed[f].entry(collection).or_default().push(item.clone());
                    continue;
                }
                moved += 1;
                if targets.is_empty() {
                    own_firewalls
                        .entry(collection)
                        .or_default()
                        .push(item.clone());
                }
                for &e in &targets {
                    let mut copy = item.clone();
                    if let Value::Object(m) = &mut copy {
                        m.insert("folder".into(), containers[e].folder.as_str().into());
                    }
                    placed[e].entry(collection).or_default().push(copy);
                }
            }
        }
        if moved == 0 {
            continue;
        }
        // A group that is converted only because a selected one is below it
        // (`--device-group`) gets no folder for its own firewalls: they are
        // not selected, and no selected folder sees that folder.
        let role = report.roles.get(&containers[f].folder).copied();
        let above_only = role == Some(ROLE_ABOVE) || role == Some(ROLE_NEEDED);
        let whereto = match (targets.is_empty(), above_only) {
            (true, true) => {
                let group = printable(&containers[f].folder);
                report.notes.push(format!(
                    "{moved} template object(s) of folder `{group}` are left out: only the \
                     firewalls assigned directly to that device group get them, and the device \
                     group is converted only because a selected one is below it \
                     (--device-group); name it with --device-group to get them in the folder \
                     `{}`",
                    printable(&firewalls_folder(&containers[f].folder, &taken))
                ));
                "no folder below it is free of template config, and the device group's own \
                 firewalls are not selected, so they are left out (--device-group)"
                    .to_string()
            }
            (true, false) => {
                let name = firewalls_folder(&containers[f].folder, &taken);
                taken.insert(name.clone());
                for list in own_firewalls.values_mut() {
                    for item in list.iter_mut() {
                        if let Value::Object(m) = item {
                            m.insert("folder".into(), name.as_str().into());
                        }
                    }
                }
                let line = format!(
                    "they go to the new folder `{}` below it, for the device group's own \
                     firewalls, because no folder below it is free of template config",
                    printable(&name)
                );
                extra.push((f, name, own_firewalls));
                line
            }
            (false, _) => {
                let names: Vec<String> = targets
                    .iter()
                    .map(|&e| format!("`{}`", printable(&containers[e].folder)))
                    .collect();
                format!(
                    "the folders below it that get no template config of their own get them \
                     instead ({}), and the device group's own firewalls get them from no folder",
                    names.join(", ")
                )
            }
        };
        report.placed.push(format!(
            "{moved} template object(s) of folder `{}` are not placed in it, because device \
             groups below it get other template config and a firewall gets only its own \
             stack; {whereto}",
            printable(&containers[f].folder)
        ));
    }
    let mut out: BTreeMap<String, BTreeMap<&'static str, Vec<Value>>> = BTreeMap::new();
    for at in 0..n {
        let above: HashSet<(&'static str, String)> = lines[at][..lines[at].len() - 1]
            .iter()
            .flat_map(|&i| {
                placed[i]
                    .iter()
                    .flat_map(|(c, list)| list.iter().map(move |v| (*c, content_of(v))))
            })
            .collect();
        let mut mine = std::mem::take(&mut placed[at]);
        for (collection, list) in mine.iter_mut() {
            list.retain(|v| !above.contains(&(*collection, content_of(v))));
        }
        mine.retain(|_, list| !list.is_empty());
        if !mine.is_empty() {
            out.insert(containers[at].folder.clone(), mine);
        }
        placed[at] = out.get(&containers[at].folder).cloned().unwrap_or_default();
    }
    let mut folders: Vec<(usize, String)> = Vec::new();
    for (f, name, mut mine) in extra {
        let above: HashSet<(&'static str, String)> = lines[f]
            .iter()
            .flat_map(|&i| {
                placed[i]
                    .iter()
                    .flat_map(|(c, list)| list.iter().map(move |v| (*c, content_of(v))))
            })
            .collect();
        for (collection, list) in mine.iter_mut() {
            list.retain(|v| !above.contains(&(*collection, content_of(v))));
        }
        mine.retain(|_, list| !list.is_empty());
        out.insert(name.clone(), mine);
        folders.push((f, name));
    }
    for (kind, list) in [
        ("template stack", "template-stack"),
        ("template", "template"),
    ] {
        for t in root.entries(&["devices", "entry", list]) {
            let name = t.attr("name").unwrap_or_default();
            let held = t.child("config").map_or(0, entries_below);
            let left = report.left_templates.contains(name);
            if held > 0 && !templates.used.contains(name) && !left {
                report.not_converted.push(format!(
                    "{kind} `{}`: {held} entries, because no device group references it, so its \
                     config has no folder",
                    printable(name)
                ));
            }
        }
    }
    TemplateItems {
        items: out,
        folders,
    }
}

/// Items by collection.
pub(super) type ByCollection = BTreeMap<&'static str, Vec<Value>>;

/// What `template_items` gives: the template items of each folder, and the
/// folders it adds for the own firewalls of a device group (the index of
/// the group's container and the new folder's name).
pub(super) struct TemplateItems {
    pub(super) items: BTreeMap<String, BTreeMap<&'static str, Vec<Value>>>,
    pub(super) folders: Vec<(usize, String)>,
}

/// The name of the folder for the own firewalls of the device group whose
/// folder is `group`: `<group>-firewalls`, the group's name shortened so the
/// whole fits the 64 characters of a folder name, and `-firewalls-2`,
/// `-firewalls-3`, and so on when the name (in any letter case) is taken.
pub(super) fn firewalls_folder(group: &str, taken: &BTreeSet<String>) -> String {
    let taken: BTreeSet<String> = taken.iter().map(|t| t.to_lowercase()).collect();
    for n in 1.. {
        let suffix = match n {
            1 => "-firewalls".to_string(),
            n => format!("-firewalls-{n}"),
        };
        let keep = MAX_FOLDER_NAME.saturating_sub(suffix.chars().count());
        let base: String = group.chars().take(keep).collect();
        let name = format!("{}{suffix}", base.trim_end());
        if is_folder_name(&name) && !taken.contains(&name.to_lowercase()) {
            return name;
        }
    }
    unreachable!("some number gives a free name")
}
