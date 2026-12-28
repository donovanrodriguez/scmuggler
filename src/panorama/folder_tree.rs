use super::*;

/// Folders a tenant has without anyone creating them (the lab tenant's
/// listing, "SCM API facts"). A device group never becomes one of them by
/// its own name.
pub const WELL_KNOWN_FOLDERS: &[&str] = &[
    "All",
    "Shared",
    "Prisma Access",
    "Mobile Users Container",
    "Mobile Users",
    "Mobile Users Explicit Proxy",
    "Remote Networks",
    "Service Connections",
    "Colo Connect",
    "ngfw-shared",
];

/// For each container, its index and the indexes of the converted folders
/// above it, the one nearest the root first. The folder index is built once.
pub(super) fn lineages(containers: &[Container]) -> Vec<Vec<usize>> {
    let index = folder_index(containers);
    (0..containers.len())
        .map(|at| lineage_in(containers, &index, at))
        .collect()
}

pub(super) fn folder_index<'c>(containers: &'c [Container]) -> HashMap<&'c str, usize> {
    let mut index = HashMap::with_capacity(containers.len());
    for (i, c) in containers.iter().enumerate() {
        index.insert(c.folder.as_str(), i);
    }
    index
}

pub(super) fn lineage_in(
    containers: &[Container],
    index: &HashMap<&str, usize>,
    at: usize,
) -> Vec<usize> {
    let mut line = vec![at];
    let mut current = at;
    while let Some(parent) = containers[current].parent.as_deref() {
        match index.get(parent).copied() {
            Some(i) if !line.contains(&i) => {
                line.push(i);
                current = i;
            }
            _ => break,
        }
    }
    line.reverse();
    line
}

/// What the default output says about where the folders are in the tenant:
/// that shared rules in the root also apply to Prisma Access, that the
/// device groups must be able to see the shared folder, and that a folder
/// may sit deeper than SCM was seen to allow.
pub(super) fn note_placement(
    containers: &[Container],
    own: &[BTreeMap<&'static str, Vec<Value>>],
    opts: &Options,
    report: &mut Report,
) {
    let shared = &opts.shared_folder;
    let group_parent = opts.group_parent();
    let rules: usize = client::all_collections()
        .filter(|c| c.rulebase().is_some())
        .filter_map(|c| own.first()?.get(c.name))
        .map(Vec::len)
        .sum();
    if *shared == ROOT_FOLDER && rules > 0 {
        report.notes.push(format!(
            "the {rules} rule(s) of Panorama's shared rulebases are in the folder `{ROOT_FOLDER}` \
             (Global), where they also apply to Prisma Access, which a Panorama for firewalls \
             never covered; `--shared-folder {DEFAULT_DEVICE_GROUP_PARENT}` keeps them on \
             firewalls only"
        ));
    }
    if *shared != ROOT_FOLDER && group_parent != shared && containers.len() > 1 {
        report.notes.push(format!(
            "the device groups are placed below `{}`, which in the tenant must be `{}` or a \
             folder below it; otherwise their folders do not see the shared objects",
            printable(group_parent),
            printable(shared)
        ));
    }
    // The level of each folder below All Firewalls, as far as it is known
    // without the tenant: a parent other than that folder is at least one
    // level down, and two when the conversion defines it below another.
    let base = match (group_parent, opts.shared_parent.as_deref()) {
        (DEFAULT_DEVICE_GROUP_PARENT, _) => 0,
        (parent, Some(above)) if parent == shared && above != DEFAULT_DEVICE_GROUP_PARENT => 2,
        _ => 1,
    };
    // A device group with a folder path (`--map-device-group FROM=A/B/C`):
    // the path counts, from the level its first element has at least.
    let path_of = |c: &Container| -> Option<Vec<&str>> {
        let name = c.from.strip_prefix("device group ")?;
        let (_, to) = opts.device_groups.iter().find(|(from, _)| from == name)?;
        let path: Vec<&str> = to.split('/').collect();
        (path.len() > 1 && c.parent.as_deref() == Some(shared.as_str())).then_some(path)
    };
    for c in containers.iter().skip(1) {
        let Some(path) = path_of(c) else {
            continue;
        };
        let first = path[0];
        if *shared != ROOT_FOLDER && !path.contains(&shared.as_str()) {
            report.notes.push(format!(
                "device group `{}` goes to `{}`, so in the tenant `{}` must be `{}` or a folder \
                 below it; otherwise its folder does not see the shared objects",
                printable(c.from.strip_prefix("device group ").unwrap_or(&c.from)),
                printable(&path.join("/")),
                printable(first),
                printable(shared)
            ));
        }
    }
    let mut level: BTreeMap<&str, usize> = BTreeMap::new();
    let mut deepest: Option<(usize, &str)> = None;
    for c in containers.iter().skip(1) {
        let above = c.below.as_deref().and_then(|p| level.get(p)).copied();
        let mine = match path_of(c) {
            Some(path) => {
                let first = match path[0] {
                    DEFAULT_DEVICE_GROUP_PARENT | ROOT_FOLDER => 0,
                    p if p == group_parent => base,
                    _ => base.max(1),
                };
                first + path.len() - 1
            }
            None => above.unwrap_or(base) + 1,
        };
        level.insert(&c.folder, mine);
        if deepest.is_none_or(|(most, _)| mine > most) {
            deepest = Some((mine, &c.folder));
        }
    }
    if let Some((mine, folder)) = deepest.filter(|(mine, _)| *mine > MAX_FOLDER_LEVELS) {
        let counted = match base {
            0 => String::new(),
            _ => format!(
                " (counting `{}` as level {base}, which is the least it can be below All \
                 Firewalls)",
                printable(group_parent)
            ),
        };
        report.warnings.push(format!(
            "folder `{}` is at level {mine} below `{DEFAULT_DEVICE_GROUP_PARENT}` (All \
             Firewalls){counted}, and SCM was seen to refuse a fifth folder level there, so an \
             import may fail to create it; give the device groups a flatter place with \
             --map-device-group or --device-group-parent",
            printable(folder)
        ));
    }
}

/// The definitions in `tenant/setup/folders.yaml`: every device group
/// folder below the tenant folder it belongs under, and the shared folder
/// when `--shared-parent` names its parent.
pub(super) fn folder_definitions(
    containers: &[Container],
    parents: &[(String, String)],
) -> Vec<Value> {
    let mut out = Vec::new();
    for (name, parent) in parents {
        let mut m = json::Map::new();
        m.insert("name".into(), name.as_str().into());
        m.insert("parent".into(), parent.as_str().into());
        m.insert("type".into(), "container".into());
        out.push(Value::Object(m));
    }
    for c in containers {
        let Some(parent) = c.below.as_deref() else {
            continue;
        };
        let mut m = json::Map::new();
        m.insert("name".into(), c.folder.as_str().into());
        m.insert("parent".into(), parent.into());
        m.insert("type".into(), "container".into());
        if let Some(d) = &c.description {
            m.insert("description".into(), d.as_str().into());
        }
        out.push(Value::Object(m));
    }
    out
}

pub(super) type Placed<'a> = (Vec<Container<'a>>, Vec<&'a Element>, Vec<(String, String)>);

/// The shared folder and one folder per device group, parents first, the
/// elements whose content `--device-group-only` leaves out, and the
/// folders `--create-parents` defines with their parents.
pub(super) fn containers<'a>(
    root: &'a Element,
    opts: &Options,
    report: &mut Report,
) -> Result<Placed<'a>> {
    let groups = root.entries(&["devices", "entry", "device-group"]);
    let parents: BTreeMap<&str, &str> = root
        .entries(&["readonly", "devices", "entry", "device-group"])
        .into_iter()
        .filter_map(|e| {
            let parent = e.child("parent-dg")?.text.trim();
            Some((e.attr("name")?, parent))
        })
        .filter(|(_, p)| !p.is_empty())
        .collect();
    let known: BTreeSet<&str> = groups.iter().filter_map(|g| g.attr("name")).collect();
    for (from, _) in &opts.device_groups {
        if !known.contains(from.as_str()) {
            bail!(
                "--map-device-group names `{}`, which is no device group of this config",
                printable(from)
            );
        }
    }
    let group_parent = opts.group_parent().to_string();
    let paths = folder_paths(opts, &group_parent)?;
    let folder_of = |dg: &str| -> String {
        match opts.device_groups.iter().find(|(from, _)| from == dg) {
            Some((_, to)) => to.rsplit('/').next().unwrap_or(to).to_string(),
            None => format!("{}{dg}", opts.prefix),
        }
    };
    let mut out = vec![Container {
        element: root.child("shared"),
        from: "shared".to_string(),
        folder: opts.shared_folder.clone(),
        parent: None,
        below: opts.shared_parent.clone(),
        description: None,
    }];
    // Parents first: a device group comes after the one above it.
    // The walk stops one level past the limit, so a long chain costs no
    // more than that per group. A loop is looked for once, in one pass over
    // the parents, and only when some group passes the limit.
    let parent = |at: &str| parents.get(at).copied().filter(|p| known.contains(p));
    let depth = |dg: &str| -> usize {
        let (mut at, mut depth) = (dg, 0);
        while let Some(p) = parent(at) {
            at = p;
            depth += 1;
            if depth > MAX_DEVICE_GROUP_LEVELS {
                break;
            }
        }
        depth
    };
    let mut ordered: Vec<(usize, &str, &Element)> = Vec::new();
    for g in &groups {
        let Some(name) = g.attr("name") else {
            report
                .not_converted
                .push("a device group without a name".to_string());
            continue;
        };
        ordered.push((depth(name), name, g));
    }
    if ordered.iter().any(|(d, _, _)| *d > MAX_DEVICE_GROUP_LEVELS) {
        let mut done: HashSet<&str> = HashSet::new();
        for start in &known {
            let mut path: HashSet<&str> = HashSet::new();
            let mut at = *start;
            while !done.contains(at) {
                if !path.insert(at) {
                    bail!("the device groups' parents form a loop");
                }
                match parent(at) {
                    Some(p) => at = p,
                    None => break,
                }
            }
            done.extend(path);
        }
    }
    if let Some((_, name, _)) = ordered
        .iter()
        .find(|(d, _, _)| *d >= MAX_DEVICE_GROUP_LEVELS)
    {
        bail!(
            "device group `{}` sits below more than {MAX_DEVICE_GROUP_LEVELS} levels of device \
             groups, and Panorama allows {MAX_DEVICE_GROUP_LEVELS}, so this is no Panorama config",
            printable(name)
        );
    }
    ordered.sort_by_key(|(depth, name, _)| (*depth, *name));
    // --device-group: the named groups and the groups below them are
    // selected, and the groups above a selected one come along.
    let selecting = !opts.only_groups.is_empty();
    if let Some(unknown) = opts
        .only_groups
        .iter()
        .find(|name| !known.contains(name.as_str()))
    {
        let names: Vec<String> = known
            .iter()
            .map(|n| format!("`{}`", printable(n)))
            .collect();
        bail!(
            "--device-group names `{}`, which is no device group of this config; the device \
             groups are {}",
            printable(unknown),
            names.join(", ")
        );
    }
    let above = |dg: &str| -> Vec<&str> {
        let mut line = Vec::new();
        let mut at = dg;
        while let Some(p) = parents.get(at).filter(|p| known.contains(**p)) {
            line.push(*p);
            at = p;
        }
        line
    };
    let named = |dg: &str| opts.only_groups.iter().any(|n| n == dg);
    let selected: BTreeSet<&str> = known
        .iter()
        .copied()
        .filter(|dg| !selecting || named(dg) || above(dg).iter().any(|a| named(a)))
        .collect();
    let came_along: BTreeSet<&str> = selected
        .iter()
        .flat_map(|dg| above(dg))
        .filter(|a| !selected.contains(a))
        .collect();
    let mut omitted: Vec<&'a Element> = Vec::new();
    let mut dropped: Vec<&'a Element> = Vec::new();
    if selecting {
        let role = match (opts.selected_only, opts.shared_needed) {
            (true, _) => ROLE_FOLDER_ONLY,
            (false, true) => ROLE_NEEDED,
            (false, false) => ROLE_ABOVE,
        };
        report.roles.insert(opts.shared_folder.clone(), role);
        if opts.selected_only {
            omitted.extend(out[0].element.take());
        }
    }
    for (_, name, g) in ordered {
        if !selected.contains(name) && !came_along.contains(name) {
            dropped.push(g);
            report.left_out_groups += 1;
            continue;
        }
        // A group above a selected one keeps its folder; with
        // --device-group-only it loses its content.
        let folder_only = opts.selected_only && came_along.contains(name);
        if selecting {
            let role = match (selected.contains(name), folder_only) {
                (true, _) => ROLE_SELECTED,
                (false, true) => ROLE_FOLDER_ONLY,
                (false, false) if opts.shared_needed => ROLE_NEEDED,
                (false, false) => ROLE_ABOVE,
            };
            report.roles.insert(folder_of(name), role);
        }
        if folder_only {
            omitted.push(g);
        }
        // A top device group sees the shared folder and is defined below
        // the device-group parent, which may be another folder.
        // A folder path puts a folder below its next-to-last element.
        let path = paths.get(name);
        let top = match path {
            Some(path) => (opts.shared_folder.clone(), path[path.len() - 2].to_string()),
            None => (opts.shared_folder.clone(), group_parent.clone()),
        };
        let (parent, below) = match parents.get(name) {
            Some(p) if known.contains(*p) => {
                let above = folder_of(p);
                if let Some(path) = path.filter(|path| path[path.len() - 2] != above) {
                    bail!(
                        "device group `{}` is below device group `{}`, whose folder is `{}`, so \
                         the folder path --map-device-group gives it must end in `{}/<folder>`, \
                         and `{}` does not",
                        printable(name),
                        printable(p),
                        printable(&above),
                        printable(&above),
                        printable(&path.join("/"))
                    );
                }
                (above.clone(), above)
            }
            Some(p) => {
                report.not_converted.push(format!(
                    "the parent `{}` of device group `{}` is no device group of this config, \
                     so its folder is placed with the top device groups",
                    printable(p),
                    printable(name)
                ));
                top
            }
            None => top,
        };
        let description = g
            .child("description")
            .map(|d| d.text.clone())
            .filter(|d| !d.is_empty());
        out.push(Container {
            element: (!folder_only).then_some(g),
            from: format!("device group {name}"),
            folder: folder_of(name),
            parent: Some(parent),
            below: Some(below),
            description,
        });
    }
    // A device group named like a folder every tenant has would be imported
    // into that folder: its rules would land in `Mobile Users` or `All`.
    // Only a name the user gave with --map-device-group may be one. A space
    // at either end is refused, so no name differs from one only by it.
    for (name, c) in out.iter().skip(1).filter_map(|c| {
        let name = c.from.strip_prefix("device group ")?;
        Some((name, c))
    }) {
        if c.folder.trim() != c.folder {
            bail!(
                "device group `{}` would become the folder `{}`, which starts or ends with a \
                 space; give it another folder name with --map-device-group",
                printable(name),
                printable(&c.folder)
            );
        }
    }
    for (name, c) in out.iter().skip(1).filter_map(|c| {
        let name = c.from.strip_prefix("device group ")?;
        Some((name, c))
    }) {
        let Some(known) = WELL_KNOWN_FOLDERS
            .iter()
            .find(|k| k.eq_ignore_ascii_case(c.folder.trim()))
        else {
            continue;
        };
        if opts.device_groups.iter().any(|(from, _)| from == name) {
            report.warnings.push(format!(
                "device group `{}` is mapped to `{}`, a folder every tenant has, so its objects \
                 and rules go into that folder",
                printable(name),
                printable(&c.folder)
            ));
            continue;
        }
        bail!(
            "device group `{}` would become the folder `{}`, and `{known}` is a folder a tenant \
             already has, so an import would write the device group's config into it; give the \
             device group another folder name with --map-device-group or --device-group-prefix \
             (or map it to that folder on purpose with --map-device-group)",
            printable(name),
            printable(&c.folder)
        );
    }
    let bad: Vec<String> = out
        .iter()
        .filter(|c| !is_folder_name(&c.folder))
        .map(|c| format!("`{}` (from {})", printable(&c.folder), printable(&c.from)))
        .collect();
    if !bad.is_empty() {
        bail!(
            "these folder names do not match the SCM pattern ^[a-zA-Z\\d\\-_\\. ]+$ or are longer \
             than {MAX_FOLDER_NAME} characters: {}; give each another name with \
             --map-device-group or --shared-folder",
            bad.join(", ")
        );
    }
    if let Some(parent) = &opts.device_group_parent {
        if !is_folder_name(parent) {
            bail!(
                "--device-group-parent `{}` does not match the SCM pattern ^[a-zA-Z\\d\\-_\\. ]+$ \
                 or is longer than {MAX_FOLDER_NAME} characters",
                printable(parent)
            );
        }
    }
    if let Some(parent) = &opts.shared_parent {
        if opts.shared_folder == ROOT_FOLDER {
            bail!(
                "--shared-parent cannot be used when the shared folder is `{ROOT_FOLDER}`: that \
                 is the root of the tenant's folders and has no parent; name another folder \
                 with --shared-folder, or leave --shared-parent out"
            );
        }
        if *parent == group_parent && group_parent != opts.shared_folder {
            bail!(
                "--shared-parent and --device-group-parent both name `{}`, which would put \
                 the device groups next to the shared folder, where they cannot see its \
                 objects",
                printable(parent)
            );
        }
        if !is_folder_name(parent) {
            bail!(
                "--shared-parent `{}` does not match the SCM pattern ^[a-zA-Z\\d\\-_\\. ]+$ or is \
                 longer than {MAX_FOLDER_NAME} characters",
                printable(parent)
            );
        }
        if *parent == opts.shared_folder {
            bail!(
                "--shared-parent `{}` is the shared folder itself",
                printable(parent)
            );
        }
        if out.iter().any(|c| c.folder == *parent) {
            bail!(
                "--shared-parent `{}` is a folder this conversion defines below the shared \
                 folder, so the folders would form a loop",
                printable(parent)
            );
        }
    }
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for c in &out {
        if let Some(other) = seen.insert(&c.folder, &c.from) {
            bail!(
                "{} and {} would both become the folder `{}`; give one another name with \
                 --map-device-group",
                printable(other),
                printable(&c.from),
                printable(&c.folder)
            );
        }
    }
    // The folders --create-parents defines above the device groups' own.
    let mut defined: Vec<(String, String)> = Vec::new();
    if opts.create_parents {
        for (name, path) in &paths {
            let top = out.iter().any(|c| {
                c.from == format!("device group {name}")
                    && c.parent.as_deref() == Some(&opts.shared_folder)
            });
            if !top {
                continue;
            }
            for (k, element) in path[..path.len() - 1].iter().enumerate() {
                let parent = match k {
                    0 if is_given_folder(element, opts, &group_parent) => continue,
                    0 => group_parent.clone(),
                    _ => path[k - 1].to_string(),
                };
                if out.iter().any(|c| c.folder.eq_ignore_ascii_case(element)) {
                    bail!(
                        "`{}` of the folder path `{}` is also a folder this conversion makes of \
                         `shared` or a device group",
                        printable(element),
                        printable(&path.join("/"))
                    );
                }
                match defined
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(element))
                {
                    Some((n, _)) if n != element => bail!(
                        "the folder paths of --map-device-group name `{}` and `{}`, which differ \
                         only in letter case",
                        printable(n),
                        printable(element)
                    ),
                    Some((_, other)) if *other != parent => bail!(
                        "the folder paths of --map-device-group put `{}` below both `{}` and \
                         `{}`",
                        printable(element),
                        printable(other),
                        printable(&parent)
                    ),
                    Some(_) => {}
                    None => defined.push((element.to_string(), parent)),
                }
            }
        }
    }
    if let Some(group) = out.iter().skip(1).find(|c| c.folder == group_parent) {
        bail!(
            "{} would become the folder `{}`, which is the folder the device groups go below, \
             so the folders would form a loop; give the device group another folder with \
             --map-device-group, or name another folder with --device-group-parent",
            printable(&group.from),
            printable(&group_parent)
        );
    }
    if selecting {
        // The stacks and templates that only groups without converted
        // content reference are left out with them.
        let stacks = root.entries(&["devices", "entry", "template-stack"]);
        let referenced = |groups: &mut dyn Iterator<Item = &'a Element>| -> BTreeSet<String> {
            let mut names = BTreeSet::new();
            for group in groups {
                let refs = group.child("reference-templates").map(Element::members);
                for name in refs.unwrap_or_default() {
                    names.insert(name.to_string());
                    let stack = stacks.iter().find(|s| s.attr("name") == Some(name));
                    let members = stack
                        .and_then(|s| s.child("templates"))
                        .map(Element::members);
                    names.extend(members.unwrap_or_default().into_iter().map(str::to_string));
                }
            }
            names
        };
        let kept = referenced(&mut out.iter().skip(1).filter_map(|c| c.element));
        let left = referenced(&mut dropped.iter().chain(&omitted).copied());
        report.left_templates = left.difference(&kept).cloned().collect();
        let folders = |role: &str| -> Vec<String> {
            let mut names: Vec<String> = out
                .iter()
                .filter(|c| report.roles.get(&c.folder).copied() == Some(role))
                .map(|c| format!("`{}`", printable(&c.folder)))
                .collect();
            names.dedup();
            names
        };
        let along = folders(ROLE_ABOVE);
        if !along.is_empty() {
            report.notes.push(format!(
                "{} folder(s) are converted only because a selected device group is below \
                 them ({}); an import creates their objects and rules too \
                 (--device-group-only leaves their content out)",
                along.len(),
                along.join(", ")
            ));
        }
        let bare = folders(ROLE_FOLDER_ONLY);
        if !bare.is_empty() {
            report.notes.push(format!(
                "--device-group-only: the content of {} folder(s) above the selected device \
                 groups is left out ({}); the folders are kept so the selected ones have a \
                 place, and what the selected objects name there is listed under `needed:`",
                bare.len(),
                bare.join(", ")
            ));
        }
        if report.left_out_groups > 0 || !report.left_templates.is_empty() {
            report.notes.push(format!(
                "{} device group(s) and {} template stack(s) or template(s) that only \
                 left-out device groups reference are left out (--device-group)",
                report.left_out_groups,
                report.left_templates.len()
            ));
        }
    }
    Ok((out, omitted, defined))
}

/// Refuses a folder path element above the last that is a folder the
/// conversion makes (a `-firewalls` folder included), in any letter case:
/// the device group's folder would be placed below another group's folder
/// and see its config. The one exception is the next-to-last element of a
/// child group's path, which must be the folder of its parent group.
pub(super) fn refuse_converted_in_paths(containers: &[Container], opts: &Options) -> Result<()> {
    for c in containers.iter().skip(1) {
        let Some(name) = c.from.strip_prefix("device group ") else {
            continue;
        };
        let Some((_, to)) = opts.device_groups.iter().find(|(from, _)| from == name) else {
            continue;
        };
        let path: Vec<&str> = to.split('/').collect();
        let child = c.parent.as_deref() != Some(opts.shared_folder.as_str());
        let group_parent = opts.group_parent();
        for (k, element) in path[..path.len() - 1].iter().enumerate() {
            if k == 0 && is_given_folder(element, opts, group_parent) {
                continue;
            }
            let parent_folder =
                child && k == path.len() - 2 && c.parent.as_deref() == Some(*element);
            if parent_folder {
                continue;
            }
            if containers
                .iter()
                .any(|o| o.folder.eq_ignore_ascii_case(element))
            {
                bail!(
                    "`{}` of the folder path `{}` is also a folder this conversion makes of \
                     `shared` or a device group (letter case aside), so device group `{}` would \
                     be placed below it and see its config",
                    printable(element),
                    printable(to),
                    printable(name)
                );
            }
        }
    }
    Ok(())
}

/// The root, the shared folder, and the device-group parent: the folders a
/// conversion places things in without defining them.
pub(super) fn is_given_folder(name: &str, opts: &Options, group_parent: &str) -> bool {
    name == ROOT_FOLDER || name == opts.shared_folder || name == group_parent
}

/// The folder paths `--map-device-group` gives (`A/B/C`), by device group,
/// each checked: every element is a folder name, none is empty or named
/// twice, the path has at most `MAX_FOLDER_LEVELS` elements, and only the
/// first may be the root, the shared folder, or the device-group parent,
/// while no element above the last is another folder every tenant has.
/// `--create-parents` needs a path.
pub(super) fn folder_paths<'o>(
    opts: &'o Options,
    group_parent: &str,
) -> Result<BTreeMap<&'o str, Vec<&'o str>>> {
    let mut paths = BTreeMap::new();
    for (from, to) in opts.device_groups.iter().filter(|(_, to)| to.contains('/')) {
        let elements: Vec<&str> = to.split('/').collect();
        let shown = || format!("{}={}", printable(from), printable(to));
        if elements.iter().any(|e| e.is_empty()) {
            bail!(
                "--map-device-group `{}` has an empty element in its folder path; write a path as \
                 A/B/C",
                shown()
            );
        }
        if elements.len() > MAX_FOLDER_LEVELS {
            bail!(
                "the folder path of --map-device-group `{}` has {} elements, and SCM was seen to \
                 take at most {MAX_FOLDER_LEVELS} folder levels below All Firewalls",
                shown(),
                elements.len()
            );
        }
        if let Some(bad) = elements.iter().find(|e| !is_folder_name(e)) {
            bail!(
                "`{}` of the folder path of --map-device-group `{}` does not match the SCM pattern \
                 ^[a-zA-Z\\d\\-_\\. ]+$ or is longer than {MAX_FOLDER_NAME} characters",
                printable(bad),
                shown()
            );
        }
        for (k, e) in elements.iter().enumerate() {
            if elements[..k].contains(e) {
                bail!(
                    "the folder path of --map-device-group `{}` names `{}` twice",
                    shown(),
                    printable(e)
                );
            }
        }
        for (k, e) in elements[..elements.len() - 1].iter().enumerate() {
            let given = is_given_folder(e, opts, group_parent);
            if k > 0 && given {
                bail!(
                    "`{}` in the folder path of --map-device-group `{}` is the root, the shared \
                     folder, or the device-group parent, which only the first element of a path \
                     may be",
                    printable(e),
                    shown()
                );
            }
            let known = WELL_KNOWN_FOLDERS
                .iter()
                .find(|w| w.eq_ignore_ascii_case(e.trim()));
            if let (Some(known), false) = (known, given) {
                bail!(
                    "`{known}` is a folder every tenant has, so it cannot hold the folder path of \
                     --map-device-group `{}`",
                    shown()
                );
            }
        }
        paths.insert(from.as_str(), elements);
    }
    if opts.create_parents && paths.is_empty() {
        bail!(
            "--create-parents defines the folders of a --map-device-group folder path (A/B/C), \
             and no --map-device-group value has one"
        );
    }
    Ok(paths)
}
