use super::*;

/// A field through which an object needs another object of the conversion:
/// the object `field` names, in one of the collections `of`, must be
/// defined in the object's folder or in a folder above it.
pub(super) struct Requirement {
    pub(super) collection: &'static str,
    pub(super) field: &'static str,
    pub(super) of: &'static [&'static str],
    /// True when the object cannot exist anywhere without the named one (a
    /// subinterface and its parent interface, seen live). Such an object is
    /// not converted when no folder that could hold it defines the named
    /// one. Any other object stays where it is then, because the name may
    /// be one the tenant defines.
    pub(super) must: bool,
}

/// The interfaces a subinterface can sit below.
pub(super) const PARENT_INTERFACES: &[&str] = &["ethernet-interfaces", "aggregate-interfaces"];

/// Every collection that holds interfaces.
pub(super) const INTERFACE_COLLECTIONS: &[&str] = &[
    "ethernet-interfaces",
    "aggregate-interfaces",
    "loopback-interfaces",
    "tunnel-interfaces",
    "vlan-interfaces",
    "layer3-subinterfaces",
    "layer2-subinterfaces",
];

/// What an object needs besides the interfaces `INTERFACE_FIELDS` lists.
/// The lab tenant refused a layer 3 subinterface in a folder that does not
/// list its parent interface ("Item 29 facts"); the layer 2 row follows the
/// spec's field of the same name. A router needs the routers its static
/// routes name (seen live for virtual routers, "Reference loops and
/// ports"), and an IPsec tunnel its IKE gateway.
pub(super) const REQUIREMENTS: &[Requirement] = &[
    Requirement {
        collection: "layer3-subinterfaces",
        field: "parent_interface",
        of: PARENT_INTERFACES,
        must: true,
    },
    Requirement {
        collection: "layer2-subinterfaces",
        field: "parent_interface",
        of: PARENT_INTERFACES,
        must: true,
    },
    Requirement {
        collection: "virtual-routers",
        field: "routing_table.ip.static_route.nexthop.next_vr",
        of: &["virtual-routers"],
        must: false,
    },
    Requirement {
        collection: "virtual-routers",
        field: "routing_table.ipv6.static_route.nexthop.next_vr",
        of: &["virtual-routers"],
        must: false,
    },
    Requirement {
        collection: "logical-routers",
        field: "vrf.routing_table.ip.static_route.nexthop.next_lr",
        of: &["logical-routers"],
        must: false,
    },
    Requirement {
        collection: "logical-routers",
        field: "vrf.routing_table.ipv6.static_route.nexthop.next_lr",
        of: &["logical-routers"],
        must: false,
    },
    Requirement {
        collection: "ipsec-tunnels",
        field: "auto_key.ike_gateway.name",
        of: &["ike-gateways"],
        must: false,
    },
];

/// What every object but a rule and a variable needs: the variables its
/// values name. A string value that starts with `$` and is the name of a
/// variable of the conversion names that variable, wherever it sits in the
/// object (the spec does not say which fields take one), and a write that
/// names a variable its folder does not list is refused (seen live, item
/// 20).
pub(super) static NAMED_VARIABLE: Requirement = Requirement {
    collection: "",
    field: "",
    of: &[VARIABLES],
    must: false,
};

/// The collection of the variables.
pub(super) const VARIABLES: &str = "variables";

/// The strings below `v` that start with `$`.
pub(super) fn dollar_strings<'v>(v: &'v Value, found: &mut Vec<&'v str>) {
    match v {
        Value::String(s) if s.starts_with('$') => found.push(s),
        Value::Array(list) => list.iter().for_each(|v| dollar_strings(v, found)),
        Value::Object(m) => m.values().for_each(|v| dollar_strings(v, found)),
        _ => {}
    }
}

/// The requirements of `collection`: its rows of `REQUIREMENTS`, one for
/// each of its `INTERFACE_FIELDS`, which name an interface of any kind, and
/// one for each registry reference of a collection that is no rulebase
/// (an interface names its management profile, a zone its protection
/// profile and log setting, a tunnel its crypto profile). Rules never move.
pub(super) fn requirements_of(collection: &str) -> Vec<&'static Requirement> {
    static FROM_FIELDS: std::sync::OnceLock<Vec<Requirement>> = std::sync::OnceLock::new();
    let from_fields = FROM_FIELDS.get_or_init(|| {
        let mut rows: Vec<Requirement> = Vec::new();
        let taken = |rows: &[Requirement], c: &str, f: &str| {
            REQUIREMENTS
                .iter()
                .chain(rows.iter())
                .any(|r| r.collection == c && r.field == f)
        };
        for (collection, field) in INTERFACE_FIELDS {
            if !taken(&rows, collection, field) {
                rows.push(Requirement {
                    collection,
                    field,
                    of: INTERFACE_COLLECTIONS,
                    must: false,
                });
            }
        }
        for c in client::all_collections().filter(|c| c.rulebase().is_none()) {
            for r in c.refs {
                if !taken(&rows, c.name, r.field) {
                    rows.push(Requirement {
                        collection: c.name,
                        field: r.field,
                        of: r.to,
                        must: false,
                    });
                }
            }
        }
        rows
    });
    REQUIREMENTS
        .iter()
        .chain(from_fields)
        .filter(|r| r.collection == collection)
        .collect()
}

/// The strings at `parts` below `v`, as `rename_at` finds them.
pub(super) fn strings_below<'v>(v: &'v Value, parts: &[&str], found: &mut Vec<&'v str>) {
    match v {
        Value::Array(list) => list.iter().for_each(|v| strings_below(v, parts, found)),
        Value::String(s) if parts.is_empty() => found.push(s),
        Value::Object(m) => {
            if let Some((first, rest)) = parts.split_first() {
                if let Some(child) = m.get(*first) {
                    strings_below(child, rest, found);
                }
            }
        }
        _ => {}
    }
}

/// Puts every object that needs another object of the conversion
/// (`REQUIREMENTS`, `INTERFACE_FIELDS`) into folders that define that
/// object. The template placement can part the two: it keeps a
/// subinterface that every folder below gets alike in the folder of the
/// parent device group, and moves the ethernet interface, which differs,
/// down. An object whose folder and the folders above it do not define
/// what it names, while folders below do, goes as copies to the topmost
/// folders below that define everything it lacks, and leaves its folder;
/// what names it follows the same way, round after round. A subinterface
/// that no folder can hold with its parent is not converted. Runs before
/// the interfaces get their `$` names, so the names here are the PAN-OS
/// ones and the rename then works in the folder an object ends up in.
pub(super) fn place_dependents(
    containers: &[Container],
    own: &mut [BTreeMap<&'static str, Vec<Value>>],
    report: &mut Report,
) {
    let n = own.len();
    let lines: Vec<Vec<usize>> = lineages(containers);
    let mut lowers: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (d, line) in lines.iter().enumerate() {
        for &a in line.iter().filter(|&&a| a != d) {
            lowers[a].push(d);
        }
    }
    // The names of the variables of the conversion. Every object but a
    // rule and a variable follows the ones it names.
    let variables: HashSet<&str> = own
        .iter()
        .flat_map(|m| m.get(VARIABLES).into_iter().flatten())
        .filter_map(|v| v["name"].as_str())
        .collect();
    let variables: HashSet<String> = variables.into_iter().map(str::to_string).collect();
    let is_rulebase =
        |c: &str| client::collection_named(c).is_some_and(|(_, c)| c.rulebase().is_some());
    let names_variables = |c: &str| !variables.is_empty() && c != VARIABLES && !is_rulebase(c);
    let dependents: Vec<&'static str> = own
        .iter()
        .flat_map(|m| m.keys().copied())
        .filter(|c| !requirements_of(c).is_empty() || names_variables(c))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if dependents.is_empty() {
        return;
    }
    // The named objects each folder defines, by collection and key.
    let needed: BTreeSet<&'static str> = dependents
        .iter()
        .flat_map(|c| requirements_of(c))
        .flat_map(|r| r.of.iter().copied())
        .chain((!variables.is_empty()).then_some(VARIABLES))
        .collect();
    let mut defined: Vec<HashSet<(&'static str, String)>> = own
        .iter()
        .map(|m| {
            m.iter()
                .filter(|(c, _)| needed.contains(*c))
                .flat_map(|(c, list)| list.iter().map(move |v| (*c, item_key(v))))
                .collect()
        })
        .collect();
    let in_line = |defined: &[HashSet<(&'static str, String)>],
                   at: usize,
                   of: &[&'static str],
                   name: &str| {
        lines[at].iter().any(|&i| {
            of.iter()
                .any(|c| defined[i].contains(&(*c, name.to_string())))
        })
    };
    // Per folder: the objects that left it and the folders they went to.
    let mut moved: Vec<(BTreeSet<String>, BTreeSet<usize>)> =
        vec![(BTreeSet::new(), BTreeSet::new()); n];
    let mut gone: Vec<HashSet<(&'static str, String)>> = vec![HashSet::new(); n];
    let mut settled: HashSet<(usize, &'static str, String)> = HashSet::new();
    loop {
        let mut changed = false;
        for at in 0..n {
            for &collection in &dependents {
                let Some(list) = own[at].get(collection) else {
                    continue;
                };
                let rows: Vec<&'static Requirement> = requirements_of(collection);
                let mut leaving: Vec<(usize, Vec<usize>, Option<String>)> = Vec::new();
                for (index, item) in list.iter().enumerate() {
                    let key = item_key(item);
                    if settled.contains(&(at, collection, key.clone())) {
                        continue;
                    }
                    // What the folder's line lacks: (collections, name).
                    let mut lacking: Vec<(&'static Requirement, &str)> = Vec::new();
                    let mut named: Vec<(&'static Requirement, &str)> = Vec::new();
                    for row in &rows {
                        let parts: Vec<&str> = row.field.split('.').collect();
                        let mut names = Vec::new();
                        strings_below(item, &parts, &mut names);
                        named.extend(names.into_iter().map(|name| (*row, name)));
                    }
                    if names_variables(collection) {
                        let mut names = Vec::new();
                        dollar_strings(item, &mut names);
                        names.retain(|name| variables.contains(*name));
                        names.sort_unstable();
                        names.dedup();
                        named.extend(names.into_iter().map(|name| (&NAMED_VARIABLE, name)));
                    }
                    {
                        for (row, name) in named {
                            if in_line(&defined, at, row.of, name) {
                                continue;
                            }
                            let below = lowers[at].iter().any(|&d| {
                                row.of
                                    .iter()
                                    .any(|c| defined[d].contains(&(*c, name.to_string())))
                            });
                            if below || row.must {
                                lacking.push((row, name));
                            }
                        }
                    }
                    if lacking.is_empty() {
                        continue;
                    }
                    let fits = |d: usize| {
                        lacking
                            .iter()
                            .all(|(row, name)| in_line(&defined, d, row.of, name))
                    };
                    let candidates: Vec<usize> =
                        lowers[at].iter().copied().filter(|&d| fits(d)).collect();
                    let targets: Vec<usize> = candidates
                        .iter()
                        .copied()
                        .filter(|&d| !lines[d].iter().any(|a| *a != d && candidates.contains(a)))
                        .collect();
                    let must = lacking.iter().find(|(row, _)| row.must);
                    match (targets.is_empty(), must) {
                        (false, _) => leaving.push((index, targets, None)),
                        (true, Some((row, name))) => {
                            let line = format!(
                                "{collection} `{}` of folder `{}`: its `{}` `{}` is an interface \
                                 that neither this folder, a folder above it, nor a folder below \
                                 it defines, and the API takes a subinterface only where its \
                                 parent interface is",
                                printable(shown_key(&key)),
                                printable(&containers[at].folder),
                                row.field,
                                printable(name)
                            );
                            leaving.push((index, Vec::new(), Some(line)));
                        }
                        (true, None) => {
                            let names: Vec<String> = lacking
                                .iter()
                                .map(|(_, name)| format!("`{}`", printable(name)))
                                .collect();
                            report.not_converted.push(format!(
                                "{collection} `{}` of folder `{}` names {}, which only folders \
                                 below it define, and no single folder below defines all of \
                                 them; it stays in `{}`, where the tenant will refuse it",
                                printable(shown_key(&key)),
                                printable(&containers[at].folder),
                                names.join(", "),
                                printable(&containers[at].folder)
                            ));
                            settled.insert((at, collection, key));
                        }
                    }
                }
                if leaving.is_empty() {
                    continue;
                }
                changed = true;
                for (index, targets, dropped) in leaving.into_iter().rev() {
                    let list = own[at].get_mut(collection).expect("the list was read");
                    let item = list.remove(index);
                    let key = item_key(&item);
                    defined[at].remove(&(collection, key.clone()));
                    if let Some(line) = dropped {
                        report.not_converted.push(line);
                        continue;
                    }
                    gone[at].insert((collection, key.clone()));
                    moved[at]
                        .0
                        .insert(format!("{collection} `{}`", printable(shown_key(&key))));
                    moved[at].1.extend(targets.iter().copied());
                    for d in targets {
                        let there = own[d].entry(collection).or_default();
                        // An object of that key which the folder already
                        // defines is the folder's own and wins.
                        if there.iter().any(|v| item_key(v) == key) {
                            continue;
                        }
                        let mut copy = item.clone();
                        if let Value::Object(m) = &mut copy {
                            m.insert("folder".into(), containers[d].folder.as_str().into());
                        }
                        there.push(copy);
                        if needed.contains(collection) {
                            defined[d].insert((collection, key.clone()));
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    for (at, (objects, targets)) in moved.iter().enumerate() {
        if objects.is_empty() {
            continue;
        }
        let names: Vec<&str> = objects.iter().map(String::as_str).collect();
        let folders: Vec<String> = targets
            .iter()
            .map(|&d| format!("`{}`", printable(&containers[d].folder)))
            .collect();
        report.placed.push(format!(
            "{} object(s) of folder `{}` name an interface or another object that only folders \
             below it define ({}); each goes to the folders below that define what it names ({})",
            objects.len(),
            printable(&containers[at].folder),
            names.join(", "),
            folders.join(", ")
        ));
    }
    note_moved_names(own, &lines, &gone, report);
}

/// Records, for the rules of each folder, the names they hold at a registry
/// reference that name an object `place_dependents` moved out of the
/// folder's line (`gone`) and that the line no longer defines. Rules never
/// move, so such a rule names an object its folder does not list. The zone
/// and interface fields of `TEMPLATE_REFS` have their own line.
pub(super) fn note_moved_names(
    own: &[BTreeMap<&'static str, Vec<Value>>],
    lines: &[Vec<usize>],
    gone: &[HashSet<(&'static str, String)>],
    report: &mut Report,
) {
    if gone.iter().all(HashSet::is_empty) {
        return;
    }
    for (at, folder) in own.iter().enumerate() {
        let line = &lines[at];
        for (&collection, items) in folder {
            let Some((_, c)) = client::collection_named(collection) else {
                continue;
            };
            if c.rulebase().is_none() {
                continue;
            }
            for r in c.refs {
                let template = TEMPLATE_REFS
                    .iter()
                    .any(|(tc, _, path)| *tc == collection && *path == r.field);
                if template {
                    continue;
                }
                let parts: Vec<&str> = r.field.split('.').collect();
                for item in items {
                    let mut names = Vec::new();
                    strings_below(item, &parts, &mut names);
                    for name in names {
                        let target = r.to.iter().find(|t| {
                            line.iter()
                                .any(|&i| gone[i].contains(&(**t, name.to_string())))
                        });
                        let Some(target) = target else { continue };
                        let listed = line.iter().any(|&i| {
                            r.to.iter().any(|t| {
                                own[i]
                                    .get(t)
                                    .is_some_and(|list| list.iter().any(|v| item_key(v) == name))
                            })
                        });
                        if listed {
                            continue;
                        }
                        report
                            .moved_names
                            .entry((collection, target, own_folder(item)))
                            .or_default()
                            .insert(name.to_string());
                    }
                }
            }
        }
    }
}

/// The `folder` of a converted item.
pub(super) fn own_folder(item: &Value) -> String {
    item["folder"].as_str().unwrap_or_default().to_string()
}

/// The `$` name a folder above the one at `at` gave the interface `old`.
pub(super) fn seen_name<'d>(
    defined: &'d [Vec<(String, String)>],
    line: &[usize],
    at: usize,
    old: &str,
) -> Option<&'d String> {
    let above = line.iter().copied().filter(|i| *i != at);
    above
        .flat_map(|i| defined[i].iter())
        .find(|(from, _)| from == old)
        .map(|(_, to)| to)
}
