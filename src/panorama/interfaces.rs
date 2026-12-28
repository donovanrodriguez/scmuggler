use super::*;

/// The collections whose items are interfaces that an SCM folder names
/// through a variable: the name is `$` and the PAN-OS name (`variable_name`),
/// which the item keeps as its `default_value`. Seen on the lab tenant for
/// tunnel interfaces ("Item 22 API facts") and for ethernet interfaces,
/// whose create under the PAN-OS name is refused ("Item 29 facts"); the
/// spec's patterns say it for loopback and VLAN interfaces, and aggregate
/// interfaces are taken to follow the ethernet ones.
pub(super) const VARIABLE_INTERFACES: &[&str] = &[
    "ethernet-interfaces",
    "aggregate-interfaces",
    "loopback-interfaces",
    "tunnel-interfaces",
    "vlan-interfaces",
];

/// The subinterface collections. A subinterface has no `default_value`;
/// its name is the name of its parent interface and what follows it in the
/// PAN-OS name (`ethernet1/1.100` below `$ethernet1_1` is
/// `$ethernet1_1.100`), which is the form the spec's example gives
/// (`parent-interface.vlan-tag`). No tenant showed one.
pub(super) const SUBINTERFACES: &[&str] = &["layer3-subinterfaces", "layer2-subinterfaces"];

/// The `$` name of the interface PAN-OS calls `name`: `$` and the name,
/// with `_` for every character outside the pattern the spec gives a
/// loopback interface name (`^\$[a-zA-Z\d\-_\. ]+$`), so `ethernet1/1` is
/// `$ethernet1_1`.
pub(super) fn variable_name(name: &str) -> String {
    let kept = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ');
    let body: String = name
        .chars()
        .map(|c| if kept(c) { c } else { '_' })
        .collect();
    format!("${body}")
}

/// The fields of the template collections whose values name an interface,
/// written like a registry `refs` path (object keys joined with `.`, an
/// array adds no part). A collection whose top-level `name` is an interface
/// lists `name`. The rule collections name interfaces through their
/// registry `refs`.
pub(super) const INTERFACE_FIELDS: &[(&str, &str)] = &[
    ("zones", "network.layer3"),
    ("zones", "network.layer2"),
    ("zones", "network.virtual_wire"),
    ("zones", "network.tap"),
    ("zones", "network.external"),
    ("ethernet-interfaces", "aggregate_group"),
    ("layer3-subinterfaces", "parent_interface"),
    ("layer2-subinterfaces", "parent_interface"),
    ("dhcp-interfaces", "name"),
    ("dns-proxies", "interface"),
    ("ipsec-tunnels", "tunnel_interface"),
    ("gre-tunnels", "tunnel_interface"),
    ("gre-tunnels", "local_address.interface"),
    ("ike-gateways", "local_address.interface"),
    (
        "lldp-profiles",
        "option_tlvs.management_address.iplist.interface",
    ),
    ("virtual-routers", "interface"),
    ("virtual-routers", "routing_table.ip.static_route.interface"),
    (
        "virtual-routers",
        "routing_table.ipv6.static_route.interface",
    ),
    ("virtual-routers", "protocol.ospf.area.interface.name"),
    ("virtual-routers", "protocol.ospfv3.area.interface.name"),
    ("virtual-routers", "protocol.rip.interface.name"),
    (
        "virtual-routers",
        "protocol.bgp.peer_group.peer.local_address.interface",
    ),
    (
        "virtual-routers",
        "ecmp.algorithm.weighted_round_robin.interface.name",
    ),
    ("virtual-routers", "multicast.interface_group.interface"),
    (
        "virtual-routers",
        "multicast.rp.local_rp.static_rp.interface",
    ),
    (
        "virtual-routers",
        "multicast.rp.local_rp.candidate_rp.interface",
    ),
    ("vlan-interfaces", "arp.interface"),
    ("logical-routers", "vrf.interface"),
    (
        "logical-routers",
        "vrf.routing_table.ip.static_route.interface",
    ),
    (
        "logical-routers",
        "vrf.routing_table.ipv6.static_route.interface",
    ),
    ("logical-routers", "vrf.ospf.area.interface.name"),
    ("logical-routers", "vrf.ospfv3.area.interface.name"),
    ("logical-routers", "vrf.rip.interface.name"),
    (
        "logical-routers",
        "vrf.bgp.peer_group.peer.local_address.interface",
    ),
    (
        "logical-routers",
        "vrf.ecmp.algorithm.weighted_round_robin.interface.name",
    ),
    ("logical-routers", "vrf.multicast.static_route.interface"),
    ("logical-routers", "vrf.multicast.static_route6.interface"),
    ("logical-routers", "vrf.multicast.pim.interface.name"),
    (
        "logical-routers",
        "vrf.multicast.pim.rp.local_rp.static_rp.interface",
    ),
    (
        "logical-routers",
        "vrf.multicast.pim.rp.local_rp.candidate_rp.interface",
    ),
    ("logical-routers", "vrf.multicast.pim6.interface.name"),
    (
        "logical-routers",
        "vrf.multicast.igmp.dynamic.interface.name",
    ),
    ("logical-routers", "vrf.multicast.igmp.static.interface"),
    (
        "logical-routers",
        "vrf.multicast.mld.dynamic.interface.name",
    ),
    ("logical-routers", "vrf.multicast.mld.static.interface"),
    (
        "logical-routers",
        "vrf.multicast.msdp.originator_id.interface",
    ),
    (
        "logical-routers",
        "vrf.multicast.msdp.peer.local_address.interface",
    ),
    ("logical-routers", "vrf.multicast.interface_group.interface"),
    (
        "logical-routers",
        "vrf.multicast.rp.local_rp.static_rp.interface",
    ),
    (
        "logical-routers",
        "vrf.multicast.rp.local_rp.candidate_rp.interface",
    ),
    ("service-route", "route.service.source.interface"),
    ("service-route", "route.service.source_v6.interface"),
    ("service-route", "route.destination.source.interface"),
];

/// Rewrites the strings at `parts` below `v` that `renamed` names.
pub(super) fn rename_at(v: &mut Value, parts: &[&str], renamed: &HashMap<String, String>) {
    match v {
        Value::Array(list) => list.iter_mut().for_each(|v| rename_at(v, parts, renamed)),
        Value::String(s) if parts.is_empty() => {
            if let Some(new) = renamed.get(s.as_str()) {
                *s = new.clone();
            }
        }
        Value::Object(m) => {
            if let Some((first, rest)) = parts.split_first() {
                if let Some(child) = m.get_mut(*first) {
                    rename_at(child, rest, renamed);
                }
            }
        }
        _ => {}
    }
}

/// Gives the interfaces of `VARIABLE_INTERFACES` and `SUBINTERFACES` their
/// `$` names and makes the values that name one of them use the new name:
/// the fields of `INTERFACE_FIELDS` and the registry references to an
/// interface collection, in the folder that defines the interface and the
/// folders below it. An interface of a name that a folder above defines
/// gets the name it has there. Two interfaces with different PAN-OS names
/// never get one `$` name: the later one gets a number behind it, with a
/// line.
pub(super) fn rename_interfaces(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    // The PAN-OS name and the `$` name of each interface a folder defines.
    let mut defined: Vec<Vec<(String, String)>> = vec![Vec::new(); own.len()];
    let lines = lineages(containers);
    for at in 0..own.len() {
        // What this folder sees from the folders above it.
        let mut seen: HashMap<String, String> = lines[at]
            .iter()
            .copied()
            .filter(|i| *i != at)
            .flat_map(|i| defined[i].iter().cloned())
            .collect();
        let mut taken: HashSet<String> = seen.values().cloned().collect();
        // An interface whose PAN-OS name already starts with `$` keeps it,
        // so no other interface of the folder may get that name.
        for collection in VARIABLE_INTERFACES.iter().chain(SUBINTERFACES) {
            for item in own[at].get(collection).into_iter().flatten() {
                if let Some(name) = item["name"].as_str().filter(|n| n.starts_with('$')) {
                    taken.insert(name.to_string());
                }
            }
        }
        // The next number to try behind a wanted name that is taken, so
        // many interfaces of one wanted name are numbered in one pass.
        let mut next_number: HashMap<String, usize> = HashMap::new();
        let folder = containers[at].folder.clone();
        let mut assign = |old: &str, wanted: String, report: &mut Report| -> String {
            if let Some(known) = seen.get(old) {
                return known.clone();
            }
            let mut name = wanted.clone();
            if taken.contains(&name) {
                let n = next_number.entry(wanted.clone()).or_insert(2);
                loop {
                    name = format!("{wanted}-{n}");
                    *n += 1;
                    if !taken.contains(&name) {
                        break;
                    }
                }
            }
            if name != wanted {
                report.notes.push(format!(
                    "interface `{}` of folder `{}` is named `{}`, because `{}` is the name of \
                     another interface there",
                    printable(old),
                    printable(&folder),
                    printable(&name),
                    printable(&wanted)
                ));
            }
            taken.insert(name.clone());
            seen.insert(old.to_string(), name.clone());
            name
        };
        let mut mine: Vec<(String, String)> = Vec::new();
        // The interfaces of this folder by their PAN-OS name, so a
        // subinterface finds its parent without a search.
        let mut by_old: HashMap<String, String> = HashMap::new();
        for collection in VARIABLE_INTERFACES {
            for item in own[at].get_mut(collection).into_iter().flatten() {
                let Value::Object(m) = item else { continue };
                let Some(old) = m.get("name").and_then(Value::as_str).map(str::to_string) else {
                    continue;
                };
                if old.starts_with('$') {
                    continue;
                }
                let new = assign(&old, variable_name(&old), report);
                m.entry("default_value".to_string())
                    .or_insert_with(|| old.as_str().into());
                m.insert("name".into(), new.as_str().into());
                by_old.insert(old.clone(), new.clone());
                mine.push((old, new));
            }
        }
        for collection in SUBINTERFACES {
            for item in own[at].get_mut(collection).into_iter().flatten() {
                let Value::Object(m) = item else { continue };
                let Some(old) = m.get("name").and_then(Value::as_str).map(str::to_string) else {
                    continue;
                };
                if old.starts_with('$') {
                    continue;
                }
                // The parent still has its PAN-OS name here; the fields
                // that name an interface are rewritten below.
                // The API takes a subinterface only under the name
                // `<variable name of the parent>.<tag>` (seen live for layer
                // 3). PAN-OS lets the number behind the dot differ from the
                // tag, so the name is built from the tag where there is
                // one, which no tenant was shown; without a tag it is what
                // follows the parent in the PAN-OS name.
                let parent = m.get("parent_interface").and_then(Value::as_str);
                let tag = ["tag", "vlan_tag"]
                    .iter()
                    .find_map(|key| match m.get(*key) {
                        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                        Some(Value::Number(n)) => Some(n.to_string()),
                        _ => None,
                    });
                let below = parent.and_then(|p| {
                    let rest = old.strip_prefix(p)?;
                    let renamed = by_old.get(p);
                    let renamed = renamed.or_else(|| seen_name(&defined, &lines[at], at, p))?;
                    Some(match &tag {
                        Some(tag) => {
                            format!("{renamed}{}", &variable_name(&format!(".{tag}"))[1..])
                        }
                        None => format!("{renamed}{}", &variable_name(rest)[1..]),
                    })
                });
                let wanted = below.unwrap_or_else(|| variable_name(&old));
                let new = assign(&old, wanted, report);
                m.insert("name".into(), new.as_str().into());
                mine.push((old, new));
            }
        }
        defined[at] = mine;
    }
    for (at, items) in own.iter_mut().enumerate() {
        let renamed: HashMap<String, String> = lines[at]
            .iter()
            .copied()
            .flat_map(|i| defined[i].iter().cloned())
            .collect();
        if renamed.is_empty() {
            continue;
        }
        for (collection, list) in items.iter_mut() {
            let mut paths: Vec<&str> = INTERFACE_FIELDS
                .iter()
                .filter(|(c, _)| c == collection)
                .map(|(_, p)| *p)
                .collect();
            if let Some((_, c)) = client::collection_named(collection) {
                paths.extend(
                    c.refs
                        .iter()
                        .filter(|r| r.to.iter().any(|t| t.ends_with("interfaces")))
                        .map(|r| r.field),
                );
            }
            paths.sort_unstable();
            paths.dedup();
            for path in paths {
                let parts: Vec<&str> = path.split('.').collect();
                list.iter_mut().for_each(|v| rename_at(v, &parts, &renamed));
            }
        }
    }
}
