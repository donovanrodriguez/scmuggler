use super::*;

/// The items without the other side's objects that an `Item::Provided` of
/// the same place names as its provider: the `=` or `~` line accounts for
/// them, so they are not counted again among what only that side holds.
pub(super) fn without_providers(items: Vec<Item>) -> Vec<Item> {
    let providers: BTreeSet<(String, &'static str, ObjectKey)> = items
        .iter()
        .filter_map(|i| match i {
            Item::Provided {
                place,
                by,
                by_collection,
                also,
                ..
            } => Some(std::iter::once(by).chain(also).map(move |by| {
                (
                    place.folder.clone(),
                    *by_collection,
                    ObjectKey::keyed(by_collection, by, &place.folder),
                )
            })),
            _ => None,
        })
        .flatten()
        .collect();
    if providers.is_empty() {
        return items;
    }
    items
        .into_iter()
        .filter(|i| match i {
            Item::Added { place, key, .. } | Item::Deleted { place, key, .. } => {
                let at = (place.folder.clone(), place.collection, key.object.clone());
                place.scope != Scope::Folder || !providers.contains(&at)
            }
            _ => true,
        })
        .collect()
}

/// One listing of a side with its objects by name, read once per
/// comparison.
struct Indexed {
    items: SharedItems,
    by_name: HashMap<String, Vec<usize>>,
}

/// The listings of one side that `provided_above` reads, each loaded once.
struct Listings<'s> {
    side: &'s Snapshot,
    cache: HashMap<(String, &'static str), Option<Rc<Indexed>>>,
}

impl<'s> Listings<'s> {
    fn new(side: &'s Snapshot) -> Self {
        Listings {
            side,
            cache: HashMap::new(),
        }
    }

    fn get(&mut self, folder: &str, collection: &'static str) -> Result<Option<Rc<Indexed>>> {
        let key = (folder.to_string(), collection);
        if let Some(found) = self.cache.get(&key) {
            return Ok(found.clone());
        }
        let loaded = self.side.shared_listing(folder, collection)?.map(|items| {
            let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
            for (i, v) in items.iter().enumerate() {
                if let Some(name) = ObjectKey::keyed(collection, v, folder).name {
                    by_name.entry(name).or_default().push(i);
                }
            }
            Rc::new(Indexed { items, by_name })
        });
        self.cache.insert(key, loaded.clone());
        Ok(loaded)
    }
}

/// (collection, name) to the (folder, label) of each converted object that
/// names it.
type Referrers = HashMap<(&'static str, String), Vec<(String, String)>>;

/// What `provided_above` needs of a comparison, read once.
struct Lookup<'s> {
    mine: Listings<'s>,
    other: Listings<'s>,
    /// The parents the converted side defines.
    parents: BTreeMap<String, String>,
    /// The other side's folder tree, when it has one.
    tree: Option<folders::Tree>,
    /// The snippets the other side has locked (predefined or read-only).
    locked: BTreeSet<String>,
    /// The converted side's own objects by what they name: (collection,
    /// name) to (folder, label) of each object that names it.
    referrers: Option<Referrers>,
    /// The other providers of the settings object `provider` found last.
    also: Vec<Value>,
    /// `provided_prefix` by folder, collection, and kind.
    prefixes: HashMap<(String, &'static str, bool), BTreeSet<String>>,
}

/// The items of a comparison with a converted snapshot on side `conv`, with
/// each object only that side holds in a folder turned into an
/// `Item::Provided` when the other side already lists an object of its name
/// there that a folder above or a snippet defines. For a folder the other
/// side lacks, its listing of the nearest folder above is used, by the
/// parents the converted side defines, and only when the other side has
/// that folder below the parent the converted side gives it. Rules
/// that no snippet holds (`rule_provider`), settings objects that are never
/// written, entries the server names, nameless objects, objects
/// with a value at a secret path on either side, and an object whose own
/// side lists such an object too (the converted config overrides it on
/// purpose) are left as they are. Each listing is read once.
pub(super) fn provided_above(
    items: Vec<Item>,
    conv: Which,
    a: &Snapshot,
    b: &Snapshot,
) -> Result<Vec<Item>> {
    let (mine, other) = match conv {
        Which::A => (a, b),
        Which::B => (b, a),
    };
    let snippets = scope::SETUP.collection(scope::SETUP_SNIPPETS);
    let mut locked: BTreeSet<String> = client::LOCKED_SNIPPETS
        .iter()
        .map(|n| n.to_string())
        .collect();
    if let (Some(c), Some(defined)) = (snippets, other.shared_snippet_definitions()?) {
        let names = defined.iter().filter(|v| c.is_locked(v));
        locked.extend(names.filter_map(|v| c.name_of(v)).map(str::to_string));
    }
    let mut lookup = Lookup {
        mine: Listings::new(mine),
        other: Listings::new(other),
        parents: mine.defined_parents()?,
        tree: other.folder_tree()?,
        locked,
        referrers: None,
        also: Vec::new(),
        prefixes: HashMap::new(),
    };
    let mut out = Vec::with_capacity(items.len());
    // The provided rules, for `without_other_objects`.
    let mut rules: Vec<usize> = Vec::new();
    for item in items {
        let candidate = match (&item, conv) {
            (
                Item::Added {
                    place, key, value, ..
                },
                Which::B,
            )
            | (
                Item::Deleted {
                    place, key, value, ..
                },
                Which::A,
            ) => Some((place, key, value)),
            _ => None,
        };
        let found = match candidate {
            Some((place, key, value)) => provider(&mut lookup, place, key, value)?,
            None => None,
        };
        match (found, candidate) {
            (Some((by, by_collection, same)), Some((place, key, value))) => {
                let named_by = match same {
                    true => Vec::new(),
                    false => lookup.named_by(place, key)?,
                };
                let locked = by["snippet"]
                    .as_str()
                    .is_some_and(|s| lookup.locked.contains(s));
                let also = std::mem::take(&mut lookup.also);
                let ordered =
                    client::collection_named(place.collection).is_some_and(|(_, c)| c.is_ordered());
                if ordered {
                    rules.push(out.len());
                }
                out.push(Item::Provided {
                    place: place.clone(),
                    key: key.clone(),
                    value: value.clone(),
                    by,
                    by_collection,
                    side: conv,
                    same,
                    locked,
                    named_by,
                    also,
                    names_other: None,
                })
            }
            _ => out.push(item),
        }
    }
    without_other_objects(&mut lookup, &mut out, rules)?;
    Ok(out)
}

/// Marks the provided rules whose text is the same and whose meaning is
/// not (`Item::Provided::names_other`): a rule with the same content as the
/// other side's rule that names an object the other side provides with
/// other content (or under a name a partner collection holds) matches what
/// that side's object says, not what the converted one says. A provided
/// rule with the same content below it in the converted listing of its
/// folder is marked too, because it would be evaluated above a rule that
/// was above it once that rule is created.
fn without_other_objects(lookup: &mut Lookup, out: &mut [Item], rules: Vec<usize>) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    let mut naming_other: BTreeMap<String, BTreeSet<OtherObject>> = BTreeMap::new();
    for item in out.iter() {
        if let Item::Provided {
            place,
            key,
            by_collection,
            same: false,
            named_by,
            ..
        } = item
        {
            // A copy a lower folder lists is the same object again.
            let object = OtherObject {
                collection: place.collection,
                name: key.object.name.clone().unwrap_or_default(),
                held_in: by_collection,
            };
            for referrer in named_by {
                let entry = naming_other.entry(referrer.clone()).or_default();
                entry.insert(object.clone());
            }
        }
    }
    // The first rule to mark per place, by its index in the converted
    // listing of the folder.
    let mut first: HashMap<(String, &'static str), usize> = HashMap::new();
    let mut at: Vec<(usize, String)> = Vec::with_capacity(rules.len());
    for index in &rules {
        let Item::Provided {
            place, key, same, ..
        } = &out[*index]
        else {
            at.push((0, String::new()));
            continue;
        };
        let name = key.object.name.as_deref().unwrap_or_default();
        let listing = lookup.mine.get(&place.folder, place.collection)?;
        let position = listing.and_then(|l| l.by_name.get(name)?.first().copied());
        let position = position.unwrap_or(0);
        let label = format!("{}/{}/{}", place.folder, place.collection, name);
        if *same && naming_other.contains_key(&label) {
            let entry = first
                .entry((place.folder.clone(), place.collection))
                .or_insert(usize::MAX);
            *entry = (*entry).min(position);
        }
        at.push((position, label));
    }
    for (index, (position, label)) in rules.into_iter().zip(at) {
        let Item::Provided {
            place,
            same,
            names_other,
            ..
        } = &mut out[index]
        else {
            continue;
        };
        let from = first.get(&(place.folder.clone(), place.collection));
        if *same && from.is_some_and(|from| position >= *from) {
            *same = false;
            let objects = naming_other.get(&label);
            *names_other = Some(objects.into_iter().flatten().cloned().collect());
        }
    }
    Ok(())
}

impl Lookup<'_> {
    /// The folder the other side lists for `folder`, or the nearest one
    /// above it by the converted side's parents, when the other side has it
    /// below the parent the converted side gives it.
    fn listed_folder(&self, folder: &str) -> Option<String> {
        let side = self.other.side;
        let has = |name: &str| -> Option<String> {
            let entries = side.manifest.folders.iter();
            let found = entries
                .into_iter()
                .find(|e| e.name == name || e.listed_as.as_deref() == Some(name));
            found.map(|e| e.name.clone())
        };
        let mut at = folder;
        let mut steps = 0;
        loop {
            if let Some(name) = has(at) {
                let wanted = self.parents.get(at).map(|p| config_name(&[side], p));
                let tenant = self.tree.as_ref().and_then(|t| t.parent(&name));
                let tenant = tenant.map(str::to_string);
                return match (wanted, tenant) {
                    (Some(wanted), Some(tenant)) if wanted != tenant => None,
                    _ => Some(name),
                };
            }
            match self.parents.get(at) {
                Some(parent) if steps <= self.parents.len() => {
                    (at, steps) = (parent.as_str(), steps + 1)
                }
                _ => return None,
            }
        }
    }

    /// The labels of the converted side's own objects that name the object
    /// of `key` from `place.folder` or a folder below it.
    fn named_by(&mut self, place: &Place, key: &Key) -> Result<Vec<String>> {
        if self.referrers.is_none() {
            let mut map: Referrers = HashMap::new();
            let side = self.mine.side;
            let folders: Vec<String> = side
                .manifest
                .folders
                .iter()
                .map(|f| f.name.clone())
                .collect();
            let held: Vec<&'static Collection> = client::all_collections()
                .filter(|c| side.manifest.may_hold(c.name))
                .collect();
            for folder in &folders {
                for c in &held {
                    let Some(listing) = self.mine.get(folder, c.name)? else {
                        continue;
                    };
                    for v in listing.items.iter() {
                        let own = ObjectKey::keyed(c.name, v, folder);
                        if own.folder != *folder || own.snippet.is_some() {
                            continue;
                        }
                        let label = format!(
                            "{}/{}/{}",
                            folder,
                            c.name,
                            own.name.as_deref().unwrap_or("(no name)")
                        );
                        for (reference, name) in crate::import::references(c.name, v) {
                            for to in reference.to {
                                map.entry((*to, name.to_string()))
                                    .or_default()
                                    .push((folder.clone(), label.clone()));
                            }
                        }
                    }
                }
            }
            self.referrers = Some(map);
        }
        let Some(name) = key.object.name.clone() else {
            return Ok(Vec::new());
        };
        let map = self.referrers.as_ref().expect("filled above");
        let found = map.get(&(place.collection, name)).map(Vec::as_slice);
        let mut labels: Vec<String> = found
            .unwrap_or_default()
            .iter()
            .filter(|(folder, _)| self.sees(folder, &place.folder))
            .map(|(_, label)| label.clone())
            .collect();
        labels.sort();
        labels.dedup();
        Ok(labels)
    }

    /// True when the converted folder `folder` is `above` or below it, by
    /// the parents the converted side defines.
    fn sees(&self, folder: &str, above: &str) -> bool {
        let mut at = folder;
        for _ in 0..=self.parents.len() {
            if at == above {
                return true;
            }
            match self.parents.get(at) {
                Some(parent) => at = parent,
                None => return false,
            }
        }
        false
    }
}

/// The object the other side lists under the name of `value` at `place`
/// that a folder above or a snippet defines, with its collection and
/// whether it is the same as `value` as a write sends it (see
/// `provided_above`).
fn provider(
    lookup: &mut Lookup,
    place: &Place,
    key: &Key,
    value: &Value,
) -> Result<Option<(Value, &'static str, bool)>> {
    lookup.also.clear();
    if place.scope != Scope::Folder || key.content.is_some() {
        return Ok(None);
    }
    let Some((_, c)) = client::collection_named(place.collection) else {
        return Ok(None);
    };
    if c.shape.server_named {
        return Ok(None);
    }
    // A settings object that is never written keeps its own note: no flag
    // could create it.
    let single = c.shape.identity == client::Identity::Single;
    if single && matches!(c.write.writes, client::Writes::Never(_)) {
        return Ok(None);
    }
    // An object that gets a fresh secret when it is created (a local
    // user) is written although its secret cannot be sent, so it is looked
    // up like any other.
    if c.holds_unsendable_secret(value) && c.secret.new_secret.is_none() {
        return Ok(None);
    }
    let Some(name) = key.object.name.as_deref() else {
        return Ok(None);
    };
    if c.is_ordered() {
        // The copy of a rule a converted folder above defines is that
        // folder's rule, and is looked up at its own place.
        if key.object.folder != place.folder || key.object.snippet.is_some() {
            return Ok(None);
        }
        return rule_provider(lookup, place, c, name, value);
    }
    let elsewhere = |collection: &str, listed: &str, v: &Value| {
        let found = ObjectKey::keyed(collection, v, listed);
        found.name.as_deref() == Some(name) && found != key.object
    };
    let own = lookup.mine.get(&place.folder, c.name)?;
    let overridden = own.as_ref().is_some_and(|l| {
        let at = l.by_name.get(name).map(Vec::as_slice).unwrap_or_default();
        at.iter()
            .any(|&i| elsewhere(c.name, &place.folder, &l.items[i]))
    });
    if overridden {
        return Ok(None);
    }
    let Some(folder) = lookup.listed_folder(&place.folder) else {
        return Ok(None);
    };
    if let Some(listing) = lookup.other.get(&folder, c.name)? {
        let at = listing
            .by_name
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut above = at
            .iter()
            .map(|&i| &listing.items[i])
            .filter(|v| elsewhere(c.name, &folder, v));
        if let Some(first) = above.next() {
            // A folder can list a settings object from more than one place
            // above it, and which one is in effect was never seen: the
            // converted object has the same content only when all of them
            // have it. The one shown differs when any does, and among
            // those (or among all, when none differs) one of a predefined
            // or read-only snippet comes first, so its warning is printed.
            let rest: Vec<&Value> = match single {
                true => above.collect(),
                false => Vec::new(),
            };
            let Some(ours) = written_form(c, value) else {
                return Ok(None);
            };
            let all: Vec<&Value> = std::iter::once(first).chain(rest).collect();
            let mut differs = Vec::with_capacity(all.len());
            for by in &all {
                let secret = c.holds_unsendable_secret(by);
                // A named object with a secret provides nothing: the
                // secret note of the write applies. A settings object with
                // one cannot be compared, so it counts as other content:
                // a create would take its place, secret included, and that
                // is never planned without a word (second review of item
                // 42). Its written form holds the placeholder.
                // When the converted object itself can be written (its
                // secret was read from the Panorama config), the object
                // above counts as other content, so that nothing is
                // created over it without a word (review of item 58).
                // The same holds for an object that gets a fresh secret
                // when it is created (a local user): no secret note stops
                // that create (end-of-round review).
                if secret
                    && !single
                    && c.holds_unsendable_secret(value)
                    && c.secret.new_secret.is_none()
                {
                    return Ok(None);
                }
                // An entry of a predefined catalog has no written form and
                // provides nothing.
                let Some(theirs) = written_form(c, by) else {
                    return Ok(None);
                };
                // A private key that only one side carries is no part of
                // the content: no listing holds it (as in `differ`).
                let listed = |v: &Value| {
                    let mut v = v.clone();
                    if let (Some(k), Some(fields)) = (c.secret.keyed, v.as_object_mut()) {
                        fields.remove(k.key);
                        fields.remove(k.passphrase);
                    }
                    v
                };
                differs.push(secret || listed(&theirs) != listed(&ours));
            }
            let same = !differs.contains(&true);
            let locked = |v: &Value| {
                let snippet = v["snippet"].as_str();
                snippet.is_some_and(|s| lookup.locked.contains(s))
            };
            let rank = |i: usize| (differs[i] == same, !locked(all[i]), i);
            let shown = (0..all.len()).min_by_key(|&i| rank(i)).expect("not empty");
            let by = all[shown].clone();
            let also: Vec<Value> = all
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != shown)
                .map(|(_, v)| (*v).clone())
                .collect();
            lookup.also = also;
            return Ok(Some((by, c.name, same)));
        }
    }
    let partners = client::SHARED_NAMES.iter().filter(|g| g.contains(&c.name));
    for partner in partners.flat_map(|g| g.iter()).filter(|p| **p != c.name) {
        let Some(listing) = lookup.other.get(&folder, partner)? else {
            continue;
        };
        let at = listing
            .by_name
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let found = at.iter().map(|&i| &listing.items[i]).find(|v| {
            let at = ObjectKey::keyed(partner, v, &folder);
            at.folder != place.folder || at.snippet.is_some()
        });
        if let Some(by) = found {
            return Ok(Some((by.clone(), partner, false)));
        }
    }
    Ok(None)
}

/// Keys the server gives a rule of a collection when a create leaves them
/// out (seen on the lab tenant, "Item 21 findings"), with the value it
/// gives. A provider's rule that has one of them where the converted rule
/// has nothing holds it from the server, not from its author.
const RULE_SERVER_DEFAULTS: &[(&str, &str, &str)] = &[
    ("security-rules", "policy_type", "\"Security\""),
    ("security-rules", "log_end", "true"),
    ("security-rules", "log_setting", "\"Cortex Data Lake\""),
    ("security-rules-post", "policy_type", "\"Security\""),
    ("security-rules-post", "log_end", "true"),
    ("security-rules-post", "log_setting", "\"Cortex Data Lake\""),
    (
        "authentication-rules",
        "authentication_enforcement",
        "\"default-no-captive-portal\"",
    ),
    (
        "authentication-rules-post",
        "authentication_enforcement",
        "\"default-no-captive-portal\"",
    ),
    ("pbf-rules", "source_user", "[\"any\"]"),
    ("pbf-rules-post", "source_user", "[\"any\"]"),
];

/// `theirs` without the keys of `RULE_SERVER_DEFAULTS` for `collection`
/// that hold the server's value and that `ours` does not have.
pub(super) fn without_server_defaults(collection: &str, theirs: &Value, ours: &Value) -> Value {
    let Value::Object(map) = theirs else {
        return theirs.clone();
    };
    let mut map = map.clone();
    for (c, k, v) in RULE_SERVER_DEFAULTS {
        if *c != collection || ours[*k] != Value::Null {
            continue;
        }
        let default = crate::json::parse(v).expect("a JSON literal");
        if map.get(*k) == Some(&default) {
            map.remove(*k);
        }
    }
    Value::Object(map)
}

/// The parent of each folder that the folder definitions of `side`
/// (`tenant/setup/folders.yaml`, or the setup listing of a tenant side)
/// name, by config name; empty when the side holds no definitions.
fn other_parents(side: &Snapshot) -> Result<BTreeMap<String, String>> {
    let Some(c) = scope::SETUP
        .collections
        .iter()
        .find(|c| c.identity.is_folders)
    else {
        return Ok(BTreeMap::new());
    };
    let Some(defined) = side.shared_tenant_listing(&scope::SETUP, c)? else {
        return Ok(BTreeMap::new());
    };
    let name_of = |item: &Value, key: &str| -> Option<String> {
        let listed = item.get(key)?.as_str()?;
        Some(config_name(&[side], listed))
    };
    Ok(defined
        .iter()
        .filter_map(|item| Some((name_of(item, "name")?, name_of(item, "parent")?)))
        .collect())
}

/// The rule of `name` that the other side already evaluates above the own
/// rules of the folder of `place`, with whether it is the same as `value`
/// as a write sends it: a rule of a snippet attached to the folder or to a
/// folder above it, or a rule of a folder above, whichever that side lists first.
/// For a snippet: a snippet holds one list of rules
/// per rulebase path, under the pre collection, and its marker sits in the
/// pre rulebase, so only a rule of a pre rulebase is looked up. A skipped
/// rule is evaluated where the snippet's marker is, above the folder's own
/// rules, so a rule counts only when every rule above it in the converted
/// listing of its folder is in that snippet too, with the same content and
/// in the same order: otherwise skipping it would change what matches first.
/// A snippet the other side did not read (a locked one, read without
/// predefined content) provides nothing.
fn rule_provider(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    name: &str,
    value: &Value,
) -> Result<Option<(Value, &'static str, bool)>> {
    if c.rulebase() != Some(client::Rulebase::Pre) {
        return Ok(None);
    }
    let of_snippet = snippet_rule(lookup, place, c, name, value)?;
    let above = above_rule(lookup, place, c, name, value)?;
    // When a snippet and a folder above both hold a rule of the name, the
    // one the other side lists first is the one it evaluates first.
    let folder_first = match (&of_snippet, &above) {
        (Some(s), Some(a)) => {
            marker_index(lookup, place, c, &s.snippet)?.is_some_and(|marker| a.index < marker)
        }
        (None, Some(_)) => true,
        _ => false,
    };
    let (by, same) = match (folder_first, of_snippet, above) {
        (true, _, Some(a)) => (a.by, a.same),
        (false, Some(s), _) => (s.by, s.same),
        _ => return Ok(None),
    };
    // A rule of this name with other content is said whatever is above it:
    // it is never created without a word under a rule of its name.
    if !same {
        return Ok(Some((by, c.name, false)));
    }
    let key = (place.folder.clone(), c.name, folder_first);
    if !lookup.prefixes.contains_key(&key) {
        let names = provided_prefix(lookup, place, c, folder_first)?;
        lookup.prefixes.insert(key.clone(), names);
    }
    match lookup.prefixes[&key].contains(name) {
        true => Ok(Some((by, c.name, true))),
        false => Ok(None),
    }
}

/// The names of the rules at the top of the converted listing of the folder
/// of `place` that the other side already evaluates in that order, with the
/// same content: all in one snippet, or (`above`) all in the folders above.
/// The other side's pre listing of a folder holds the rules of the folders
/// above it first, in the order they are evaluated, and then the folder's
/// own, so a rule of a folder above is evaluated above every rule the
/// folder itself defines, as a snippet's rule is at the snippet's marker.
/// A rule below one that is not provided this way would be evaluated above
/// a rule that was above it, so the run ends at the first such rule; a run
/// is never a mix of snippet rules and rules of folders above. It is
/// computed once for a folder and collection (item 47 bug review: per rule
/// it was quadratic).
fn provided_prefix(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    above: bool,
) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let Some(own) = lookup.mine.get(&place.folder, c.name)? else {
        return Ok(names);
    };
    let mut last: Option<usize> = None;
    let mut snippet: Option<String> = None;
    for v in own.items.iter() {
        let Some(name) = v["name"].as_str() else {
            break;
        };
        let index = match above {
            true => match above_rule(lookup, place, c, name, v)? {
                Some(m) if m.same => m.index,
                _ => break,
            },
            false => match snippet_rule(lookup, place, c, name, v)? {
                Some(m) if m.same && snippet.as_ref().is_none_or(|s| *s == m.snippet) => {
                    snippet = Some(m.snippet);
                    m.index
                }
                _ => break,
            },
        };
        if last.is_some_and(|l| index <= l) {
            break;
        }
        last = Some(index);
        names.insert(name.to_string());
    }
    Ok(names)
}

/// Where the other side's listing for the folder of `place` holds the
/// marker of `snippet`, which is where it evaluates that snippet's rules.
fn marker_index(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    snippet: &str,
) -> Result<Option<usize>> {
    let Some(folder) = lookup.listed_folder(&place.folder) else {
        return Ok(None);
    };
    let Some(listing) = lookup.other.get(&folder, c.name)? else {
        return Ok(None);
    };
    let side = lookup.other.side;
    let at = listing.by_name.get(snippet).map(Vec::as_slice);
    let found = at
        .unwrap_or_default()
        .iter()
        .find(|&&i| side.manifest.is_marker(&listing.items[i], &folder));
    Ok(found.copied())
}

/// A rule of a folder above that `rule_provider` found in the
/// other side's listing: its place in that listing, the rule, and whether
/// it has the converted rule's content.
struct AboveRule {
    index: usize,
    by: Value,
    same: bool,
}

/// The rule of `name` that the other side lists for the folder of `place`
/// and that a folder above defines. A snippet marker, a rule without the
/// content every rule of its rulebase carries (a marker of a side without
/// snippet data, or a stub), and the folder's own rule are no such rule.
fn above_rule(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    name: &str,
    value: &Value,
) -> Result<Option<AboveRule>> {
    let Some(folder) = lookup.listed_folder(&place.folder) else {
        return Ok(None);
    };
    let Some(listing) = lookup.other.get(&folder, c.name)? else {
        return Ok(None);
    };
    let side = lookup.other.side;
    let at = listing.by_name.get(name).map(Vec::as_slice);
    for &index in at.unwrap_or_default() {
        let by = &listing.items[index];
        let marker = side.manifest.is_marker(by, &folder);
        let stub = c.shape.content_key.is_some_and(|key| by.get(key).is_none());
        if marker || stub || by.get("snippet").is_some() {
            continue;
        }
        // In the listing of the folder itself, its own rule is the same
        // rule and not one above it.
        let from = by["folder"].as_str().unwrap_or(folder.as_str());
        if folder == place.folder && from == place.folder {
            continue;
        }
        if c.holds_unsendable_secret(by) {
            return Ok(None);
        }
        let (Some(theirs), Some(ours)) = (written_form(c, by), written_form(c, value)) else {
            return Ok(None);
        };
        let theirs = without_server_defaults(c.name, &theirs, &ours);
        return Ok(Some(AboveRule {
            index,
            by: by.clone(),
            same: theirs == ours,
        }));
    }
    Ok(None)
}

/// A rule of a snippet that `rule_provider` found: the snippet, the rule's
/// place in the snippet's list, the rule (with its snippet), and whether it
/// has the converted rule's content.
struct SnippetRule {
    snippet: String,
    index: usize,
    by: Value,
    same: bool,
}

/// The first rule of `name` in the snippets the other side attaches to the
/// folder of `place` or to a folder above it, nearest folder first.
fn snippet_rule(
    lookup: &mut Lookup,
    place: &Place,
    c: &'static Collection,
    name: &str,
    value: &Value,
) -> Result<Option<SnippetRule>> {
    let Some(of_snippet) = c.snippet_collection() else {
        return Ok(None);
    };
    let Some(folder) = lookup.listed_folder(&place.folder) else {
        return Ok(None);
    };
    let side = lookup.other.side;
    let Some(snippets) = side.manifest.snippets.as_ref() else {
        return Ok(None);
    };
    // The other side's tree can know only the folders that side read (an
    // import pull limited to the snapshot's folders), so the line goes on
    // with that side's folder definitions and then with the parents the
    // converted side defines.
    let defined = other_parents(side)?;
    let mut line = vec![folder.clone()];
    for _ in 0..=(defined.len() + lookup.parents.len()) {
        let at = line.last().expect("never empty").clone();
        let from_tree = lookup
            .tree
            .as_ref()
            .and_then(|t| t.parent(&at).map(str::to_string));
        let parent = from_tree
            .or_else(|| defined.get(&at).cloned())
            .or_else(|| lookup.parents.get(&at).map(|p| config_name(&[side], p)));
        match parent {
            Some(parent) if !parent.is_empty() && !line.contains(&parent) => line.push(parent),
            _ => break,
        }
    }
    for at in &line {
        for snippet in snippets.attached.get(at).into_iter().flatten() {
            let Some(rules) = side.shared_snippet_listing(snippet, of_snippet.name)? else {
                continue;
            };
            let Some(index) = rules.iter().position(|v| v["name"].as_str() == Some(name)) else {
                continue;
            };
            let by = &rules[index];
            if c.holds_unsendable_secret(by) {
                return Ok(None);
            }
            let (Some(theirs), Some(ours)) = (written_form(c, by), written_form(c, value)) else {
                return Ok(None);
            };
            let theirs = without_server_defaults(c.name, &theirs, &ours);
            let mut by = by.clone();
            if by["snippet"] == Value::Null {
                if let Value::Object(map) = &mut by {
                    map.insert("snippet".to_string(), Value::String(snippet.clone()));
                }
            }
            return Ok(Some(SnippetRule {
                snippet: snippet.clone(),
                index,
                by,
                same: theirs == ours,
            }));
        }
    }
    Ok(None)
}

/// The keys an import leaves out of every write body.
pub const NOT_WRITTEN: &[&str] = &["override_loc", "override_type", "override"];

/// The key of `NOT_WRITTEN` that the server sets to `true` on an object a
/// folder above also defines. It says nothing that the other two keys and
/// the listing of the folder above do not say, so a comparison takes it
/// for no difference.
pub const OVERRIDE_MARK: &str = "override";

/// An object as a write sends it, without the container it names: the
/// canonical form without `folder`, `snippet`, and the keys no write
/// carries. Two objects of one collection with the same form give the same
/// object wherever they are defined. `None` for an item `canonicalize`
/// leaves out (an entry of a predefined catalog), which no write sends.
pub fn written_form(c: &Collection, value: &Value) -> Option<Value> {
    let mut body = snapshot::canonicalize_keeping(vec![value.clone()], c, true).pop()?;
    if let Some(fields) = body.as_object_mut() {
        for key in NOT_WRITTEN.iter().chain(&["folder", "snippet"]) {
            fields.remove(*key);
        }
    }
    c.drop_unsent(&mut body);
    Some(body)
}
