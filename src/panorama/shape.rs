use super::*;

/// The type of one field of a shape.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Ty {
    /// `s`: the element's text.
    Str,
    /// `s<a|b>`: the element's text when it is one of these values (the
    /// enum of the spec). An empty element is left out without a line.
    Enum(Vec<String>),
    /// `p`: a secret; the snapshot holds `snapshot::SECRET_PLACEHOLDER`.
    Secret,
    /// `b`: `yes` or `no`, as a boolean.
    Bool,
    /// `i`: a non-negative integer.
    Int,
    /// `n`: a decimal number, kept as written.
    Number,
    /// `t`: `yes` or `no`, as the text `true` or `false`.
    BoolText,
    /// `e`: the element's presence, as an empty object (`<allow/>`).
    Empty,
    /// `[s]`: the text of each `member` child.
    Strings,
    /// `[i]`: each `member` child as an integer.
    Ints,
    /// `{...}`: an object with these fields.
    Object(Vec<Field>),
    /// `[{...}]`: each `entry` child as an object with its `name`; with
    /// `[#{...}]` the name is an integer (a sequence number).
    Entries(Vec<Field>, bool),
    /// `@color`: a tag color code (`color13`) as its SCM name (`Lime`).
    Color,
    /// `@override`: a service timeout override; `no` leaves the field out.
    Override,
    /// `!`: an element `refusal` checks or another mapping converts; it is
    /// not written and not reported.
    Checked,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Field {
    /// The SCM key.
    pub(super) key: String,
    /// The Panorama element name.
    pub(super) xml: String,
    pub(super) ty: Ty,
}

/// Parses a shape: fields separated by whitespace, each `key:type` or
/// `key=xml-name:type`. Without `=xml-name` the element name is the key with
/// `_` written as `-`. Types are `s`, `s<a|b>`, `p`, `b`, `i`, `n`, `t`,
/// `e`, `[s]`, `[i]`, `{fields}`, `[{fields}]`, `[#{fields}]`, `@color`,
/// `@override`, and `!` (see `Ty`). Panics
/// on a malformed shape; a test parses every one of `MAPPINGS`.
pub(super) fn parse_fields(shape: &str) -> Vec<Field> {
    let chars: Vec<char> = shape.chars().collect();
    let mut at = 0;
    let fields = fields_at(&chars, &mut at);
    assert!(at == chars.len(), "unbalanced `}}` in a shape at {at}");
    fields
}

pub(super) fn fields_at(chars: &[char], at: &mut usize) -> Vec<Field> {
    let mut fields = Vec::new();
    loop {
        while chars.get(*at).is_some_and(|c| c.is_whitespace()) {
            *at += 1;
        }
        match chars.get(*at) {
            None | Some('}') => return fields,
            _ => {}
        }
        let start = *at;
        while chars.get(*at).is_some_and(|c| *c != ':') {
            *at += 1;
        }
        let name: String = chars[start..*at].iter().collect();
        *at += 1;
        let (key, xml) = match name.split_once('=') {
            Some((key, xml)) => (key.to_string(), xml.to_string()),
            None => (name.clone(), name.replace('_', "-")),
        };
        let ty = ty_at(chars, at);
        assert!(
            !fields.iter().any(|f: &Field| f.xml == xml),
            "element {xml} twice in one shape"
        );
        fields.push(Field { key, xml, ty });
    }
}

pub(super) fn ty_at(chars: &[char], at: &mut usize) -> Ty {
    let rest: String = chars[*at..].iter().take(9).collect();
    let simple = [
        ("[s]", Ty::Strings),
        ("[i]", Ty::Ints),
        ("@color", Ty::Color),
        ("@override", Ty::Override),
        ("s", Ty::Str),
        ("p", Ty::Secret),
        ("b", Ty::Bool),
        ("i", Ty::Int),
        ("n", Ty::Number),
        ("t", Ty::BoolText),
        ("e", Ty::Empty),
        ("!", Ty::Checked),
    ];
    if rest.starts_with("s<") {
        *at += 2;
        let start = *at;
        while chars.get(*at).is_some_and(|c| *c != '>') {
            *at += 1;
        }
        assert!(chars.get(*at) == Some(&'>'), "unclosed `<` in a shape");
        let values: String = chars[start..*at].iter().collect();
        *at += 1;
        return Ty::Enum(values.split('|').map(str::to_string).collect());
    }
    for (token, ty) in simple {
        if rest.starts_with(token) {
            *at += token.chars().count();
            return ty;
        }
    }
    let (open, entries, numbered) = match () {
        _ if rest.starts_with("[#{") => (3, true, true),
        _ if rest.starts_with("[{") => (2, true, false),
        _ if rest.starts_with('{') => (1, false, false),
        _ => panic!("unknown type in a shape at {}", *at),
    };
    *at += open;
    let fields = fields_at(chars, at);
    assert!(chars.get(*at) == Some(&'}'), "unclosed `{{` in a shape");
    *at += 1;
    if entries {
        assert!(chars.get(*at) == Some(&']'), "`[{{` closed without `]`");
        *at += 1;
        Ty::Entries(fields, numbered)
    } else {
        Ty::Object(fields)
    }
}

/// Converts the elements below one container (or one template root) into
/// items by collection. `folder` is what each item's `folder` says, and
/// `from` names the container in report lines.
pub(super) struct Walker<'a> {
    pub(super) folder: &'a str,
    pub(super) from: &'a str,
    /// Items by collection, each with the index in `MAPPINGS` of the
    /// mapping that gave it.
    pub(super) items: BTreeMap<&'static str, Vec<(usize, Value)>>,
    pub(super) singles: BTreeMap<&'static str, json::Map>,
    /// The names of the rules converted so far, by collection, over every
    /// `rules` list of a rulebase.
    pub(super) rule_names: BTreeMap<&'static str, BTreeSet<String>>,
}

impl<'a> Walker<'a> {
    pub(super) fn new(folder: &'a str, from: &'a str) -> Walker<'a> {
        Walker {
            folder,
            from,
            items: BTreeMap::new(),
            singles: BTreeMap::new(),
            rule_names: BTreeMap::new(),
        }
    }

    /// The items, with the settings objects of `Kind::Single` mappings.
    /// Items of one collection and key are merged (`merge_items`).
    pub(super) fn finish(mut self) -> BTreeMap<&'static str, Vec<Value>> {
        for (collection, mut object) in std::mem::take(&mut self.singles) {
            object.insert("folder".into(), self.folder.into());
            let list = self.items.entry(collection).or_default();
            list.push((usize::MAX, Value::Object(object)));
        }
        let items = std::mem::take(&mut self.items);
        items
            .into_iter()
            .map(|(collection, list)| (collection, merge_items(list)))
            .collect()
    }

    /// Walks the children of `element`, which sits at `path`. `parent` is
    /// the name of the entry the last `*` of the path matched. In a `quiet`
    /// walk (below an entry another mapping converted) an element that no
    /// mapping names is skipped instead of reported.
    pub(super) fn walk(
        &mut self,
        element: &Element,
        path: &[&str],
        parent: Option<&str>,
        quiet: bool,
        report: &mut Report,
    ) {
        for child in &element.children {
            let mut at: Vec<&str> = path.to_vec();
            at.push(child.name.as_str());
            self.visit(child, &at, parent, quiet, report);
        }
    }

    pub(super) fn visit(
        &mut self,
        child: &Element,
        at: &[&str],
        parent: Option<&str>,
        quiet: bool,
        report: &mut Report,
    ) {
        if !quiet {
            count_attributes(child, report);
        }
        let group: Vec<(usize, &Mapping)> = MAPPINGS
            .iter()
            .enumerate()
            .filter(|(_, m)| m.path == at)
            .collect();
        if let Some((_, first)) = group.first() {
            match first.kind {
                Kind::Entries => {
                    for (i, m) in &group {
                        let rule = crate::client::collection_named(m.collection)
                            .is_some_and(|(_, c)| c.rulebase().is_some());
                        let mut fresh = BTreeSet::new();
                        let names = match rule {
                            true => self.rule_names.entry(m.collection).or_default(),
                            false => &mut fresh,
                        };
                        let converted =
                            convert_entries(child, m, self.folder, parent, names, report);
                        let list = self.items.entry(m.collection).or_default();
                        list.extend(converted.into_iter().map(|v| (*i, v)));
                    }
                    let mut below: Vec<&str> = at.to_vec();
                    below.push("*");
                    if MAPPINGS.iter().any(|m| m.path.starts_with(&below)) {
                        for entry in child.children.iter().filter(|e| e.name == "entry") {
                            let name = entry.attr("name");
                            self.walk(entry, &below, name, true, report);
                        }
                    }
                }
                Kind::Single(_) => {
                    let group: Vec<&Mapping> = group.iter().map(|(_, m)| *m).collect();
                    self.single(child, at, &group, parent, report)
                }
            }
            return;
        }
        if at.len() == 1 && FOLDER_ELEMENTS.contains(&at[0]) {
            return;
        }
        if MAPPINGS.iter().any(|m| m.path.starts_with(at)) {
            self.walk(child, at, parent, quiet, report);
            return;
        }
        if quiet {
            return;
        }
        // An empty element holds nothing that could be lost.
        let held = match (child.children.len(), child.text.trim().is_empty()) {
            (0, true) => return,
            (0, false) => "a value".to_string(),
            (n, _) => format!("{n} item(s)"),
        };
        let why = match NOT_CONVERTED.iter().find(|(p, _)| *p == at) {
            Some((_, why)) => format!("because {why}"),
            None => "scmuggler has no conversion for this element".to_string(),
        };
        report.not_converted.push(format!(
            "{} {}: {held}, {why}",
            printable(self.from),
            printable(&at.join("/"))
        ));
    }

    /// The children of `e` become fields of the settings objects of the
    /// mappings in `group`; a child that another mapping's path goes through
    /// is visited instead, and one no shape names is left out.
    pub(super) fn single(
        &mut self,
        e: &Element,
        at: &[&str],
        group: &[&Mapping],
        parent: Option<&str>,
        report: &mut Report,
    ) {
        let parsed: Vec<(&Mapping, Vec<Field>)> =
            group.iter().map(|m| (*m, parse_fields(m.shape))).collect();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for child in &e.children {
            let mut sub: Vec<&str> = at.to_vec();
            sub.push(child.name.as_str());
            if MAPPINGS.iter().any(|m| m.path.starts_with(&sub)) {
                self.visit(child, &sub, parent, true, report);
                continue;
            }
            count_attributes(child, report);
            let path = sub.join("/");
            let found = parsed.iter().find_map(|(m, fields)| {
                let field = fields.iter().find(|f| f.xml == child.name)?;
                Some((*m, field))
            });
            let mut ctx = Ctx {
                trouble: Vec::new(),
                collection: group[0].collection,
                report,
            };
            let Some((m, field)) = found else {
                ctx.left_out(path);
                continue;
            };
            ctx.collection = m.collection;
            if !seen.insert(&child.name) {
                ctx.bad(path);
                continue;
            }
            let Some(v) = ctx.value(child, &field.ty, &path) else {
                continue;
            };
            let Kind::Single(into) = m.kind else {
                continue;
            };
            let mut object = self.singles.entry(m.collection).or_default();
            for part in into.split('.').filter(|p| !p.is_empty()) {
                let slot = object
                    .entry(part.to_string())
                    .or_insert_with(|| Value::Object(json::Map::new()));
                let Value::Object(inner) = slot else {
                    unreachable!("a settings path holds only objects")
                };
                object = inner;
            }
            object.entry(field.key.clone()).or_insert(v);
        }
    }
}

/// Merges the items of one collection that share a key (`item_key`: the
/// name, the threat id, or none for a settings object) into one, in the
/// order of their mappings in `MAPPINGS` and then of the document, the
/// earlier value winning a field both set. A WildFire analysis profile's
/// mapping comes before the antivirus profile's, so the WildFire profile
/// wins a field both profiles set.
pub(super) fn merge_items(mut list: Vec<(usize, Value)>) -> Vec<Value> {
    list.sort_by_key(|(i, _)| *i);
    let mut out: Vec<Value> = Vec::with_capacity(list.len());
    let mut index: HashMap<String, usize> = HashMap::new();
    for (_, item) in list {
        match index.entry(item_key(&item)) {
            std::collections::hash_map::Entry::Occupied(at) => {
                deep_merge(&mut out[*at.get()], &item)
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(out.len());
                out.push(item);
            }
        }
    }
    out
}

/// Adds what `other` has and `base` lacks, at every depth of nested objects.
pub(super) fn deep_merge(base: &mut Value, other: &Value) {
    let (Value::Object(base), Value::Object(other)) = (base, other) else {
        return;
    };
    for (k, v) in other {
        match base.get_mut(k) {
            Some(b) => deep_merge(b, v),
            None => {
                base.insert(k.clone(), v.clone());
            }
        }
    }
}

pub(super) fn count_attributes(e: &Element, report: &mut Report) {
    for (name, _) in &e.attrs {
        if !(e.name == "entry" && name == "name") {
            *report.attributes.entry(name.clone()).or_default() += 1;
        }
    }
}

/// The items of one mapped element: one per `entry` with a name (with
/// `within`, one per entry that has that child).
pub(super) fn convert_entries(
    list: &Element,
    m: &Mapping,
    folder: &str,
    parent: Option<&str>,
    names: &mut BTreeSet<String>,
    report: &mut Report,
) -> Vec<Value> {
    let fields = parse_fields(m.shape);
    let mut out: Vec<Value> = Vec::new();
    let primary = m.within.is_none();
    for entry in &list.children {
        if primary {
            count_attributes(entry, report);
        }
        let name = entry.attr("name").filter(|n| !n.is_empty());
        let Some(name) = name.filter(|_| entry.name == "entry") else {
            if primary {
                *report
                    .left_out
                    .entry((m.collection, format!("{} (not a named entry)", entry.name)))
                    .or_default() += 1;
            }
            continue;
        };
        // With `within`, the item is read from an element that holds only
        // that child, so the entry's other children are not left out twice.
        let only;
        let source = match m.within {
            Some(child) => match entry.child(child) {
                Some(c) => {
                    only = Element {
                        children: vec![c.clone()],
                        ..Element::default()
                    };
                    &only
                }
                None => continue,
            },
            None => entry,
        };
        if !names.insert(name.to_string()) {
            if primary {
                report.not_converted.push(format!(
                    "{} `{}` in folder `{}`: a second entry of this name",
                    m.collection,
                    printable(name),
                    printable(folder)
                ));
            }
            continue;
        }
        if primary {
            if let Some(why) = refusal(m.collection, entry, &fields) {
                report.not_converted.push(format!(
                    "{} `{}` in folder `{}`: {why}",
                    m.collection,
                    printable(name),
                    printable(folder)
                ));
                continue;
            }
        }
        let mut ctx = Ctx {
            collection: m.collection,
            report,
            trouble: Vec::new(),
        };
        let mut object = ctx.object(source, &fields, "");
        let trouble = ctx.trouble;
        if primary && is_rule_collection(m.collection) {
            if let Some(path) = unread_rule_field(&trouble, &fields) {
                report.not_converted.push(format!(
                    "{} `{}` in folder `{}`: its `{}` holds something scmuggler cannot read, and \
                     without it the rule would match other traffic or act otherwise",
                    m.collection,
                    printable(name),
                    printable(folder),
                    printable(&path)
                ));
                continue;
            }
        }
        drop_any_choices(&mut object, source, &fields);
        object.insert(m.name_key.into(), name.into());
        if let (Some(key), Some(p)) = (m.parent, parent) {
            object.insert(key.into(), p.into());
        }
        object.insert("folder".into(), folder.into());
        out.push(Value::Object(object));
    }
    out
}

pub(super) struct Ctx<'r> {
    pub(super) collection: &'static str,
    pub(super) report: &'r mut Report,
    /// Every path this item left out or could not read.
    pub(super) trouble: Vec<String>,
}

impl Ctx<'_> {
    pub(super) fn left_out(&mut self, path: String) {
        self.trouble.push(path.clone());
        *self
            .report
            .left_out
            .entry((self.collection, path))
            .or_default() += 1;
    }

    pub(super) fn bad(&mut self, path: String) {
        self.trouble.push(path.clone());
        *self
            .report
            .bad_values
            .entry((self.collection, path))
            .or_default() += 1;
    }

    pub(super) fn object(&mut self, e: &Element, fields: &[Field], path: &str) -> json::Map {
        let mut out = json::Map::new();
        if !e.text.trim().is_empty() {
            self.left_out(join(path, "(text)"));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for child in &e.children {
            count_attributes(child, self.report);
            let at = join(path, &child.name);
            let Some(field) = fields.iter().find(|f| f.xml == child.name) else {
                self.left_out(at);
                continue;
            };
            if !seen.insert(&child.name) {
                self.bad(at);
                continue;
            }
            if let Some(v) = self.value(child, &field.ty, &at) {
                out.insert(field.key.clone(), v);
            }
        }
        out
    }

    pub(super) fn value(&mut self, e: &Element, ty: &Ty, path: &str) -> Option<Value> {
        let text = e.text.as_str();
        let plain = e.children.is_empty();
        let v = match ty {
            Ty::Checked => {
                if e.name == "any" && !(plain && text.trim().is_empty()) {
                    self.bad(path.to_string());
                }
                return None;
            }
            Ty::Str if plain => Some(Value::from(text)),
            Ty::Enum(_) if plain && text.trim().is_empty() => return None,
            Ty::Enum(values) if plain => values
                .iter()
                .find(|v| *v == text.trim())
                .map(|v| Value::from(v.as_str())),
            // A secret under Panorama's default master key is read, and so
            // is a private key that is written out; any other stays hidden.
            Ty::Secret if plain => Some(Value::from(match crate::mkey::decrypt(text) {
                // A text that is empty or no UTF-8 was read all the same;
                // it is no secret a field can take.
                Some(bytes) => match String::from_utf8(bytes) {
                    Ok(secret) if !secret.is_empty() => snapshot::plain(&secret),
                    _ => snapshot::SECRET_PLACEHOLDER.to_string(),
                },
                None => match snapshot::key_block_in(text) {
                    Some(key) => snapshot::plain(key),
                    // Counted in `carry_keys`, on what the snapshot holds.
                    None => match text.trim().starts_with(snapshot::STORED_SECRET_PREFIX) {
                        true => UNREAD_SECRET.to_string(),
                        false => snapshot::SECRET_PLACEHOLDER.to_string(),
                    },
                },
            })),
            Ty::Bool if plain => match text.trim() {
                "yes" => Some(Value::Bool(true)),
                "no" => Some(Value::Bool(false)),
                _ => None,
            },
            Ty::Int if plain => integer(text),
            Ty::Number if plain => match json::parse(text.trim()) {
                Ok(v @ Value::Number(_)) => Some(v),
                _ => None,
            },
            Ty::BoolText if plain => match text.trim() {
                "yes" => Some(Value::from("true")),
                "no" => Some(Value::from("false")),
                _ => None,
            },
            Ty::Color if plain => COLORS
                .iter()
                .find(|(code, _)| *code == text.trim())
                .map(|(_, name)| Value::from(*name)),
            Ty::Empty => {
                for child in &e.children {
                    self.left_out(join(path, &child.name));
                }
                Some(Value::Object(json::Map::new()))
            }
            Ty::Strings | Ty::Ints => {
                // An empty member list in a rule (`<destination/>`,
                // `<from><zone/></from>`) may match more. `tag` matches
                // nothing, and Panorama writes `profile-setting/group` empty
                // for a rule without a profile group.
                let in_rule = e.children.is_empty() && is_rule_collection(self.collection);
                if in_rule && EMPTY_RULE_LISTS.contains(&path) && text.trim().is_empty() {
                    return None;
                }
                if !text.trim().is_empty() || in_rule {
                    self.bad(path.to_string());
                    return None;
                }
                let mut list = Vec::new();
                for m in &e.children {
                    count_attributes(m, self.report);
                    let item = match (m.name.as_str(), ty) {
                        ("member", Ty::Strings)
                            if m.children.is_empty() && !m.text.trim().is_empty() =>
                        {
                            Some(Value::from(m.text.as_str()))
                        }
                        ("member", Ty::Ints) if m.children.is_empty() => integer(&m.text),
                        _ => None,
                    };
                    match item {
                        Some(v) => list.push(v),
                        None => self.bad(join(path, &m.name)),
                    }
                }
                Some(Value::Array(list))
            }
            Ty::Object(fields) => {
                // Panorama's `<profile-setting><group/></profile-setting>`
                // would be an empty object, which SCM refuses. A rule field
                // whose children are only the empty lists skipped above is
                // no field. An empty interface mode (`layer3: {}`) stays.
                let object = self.object(e, fields, path);
                let only_skipped = is_rule_collection(self.collection)
                    && !e.children.is_empty()
                    && e.children.iter().all(|c| {
                        c.children.is_empty()
                            && c.text.trim().is_empty()
                            && EMPTY_RULE_LISTS.contains(&join(path, &c.name).as_str())
                    });
                // A bare `<profile-setting/>` is the same empty object. An
                // empty DoS `<protection/>` stays `{}`, which SCM takes.
                let bare_list_parent = is_rule_collection(self.collection)
                    && e.children.is_empty()
                    && e.text.trim().is_empty()
                    && EMPTY_RULE_LISTS
                        .iter()
                        .any(|l| l.strip_prefix(path).is_some_and(|r| r.starts_with('/')));
                if object.is_empty() && (only_skipped || bare_list_parent) {
                    return None;
                }
                Some(Value::Object(object))
            }
            Ty::Entries(fields, numbered) => {
                let mut list = Vec::new();
                for entry in &e.children {
                    count_attributes(entry, self.report);
                    let name = entry.attr("name").filter(|_| entry.name == "entry");
                    let name = match (name, numbered) {
                        (Some(n), true) => integer(n),
                        (Some(n), false) => Some(Value::from(n)),
                        (None, _) => None,
                    };
                    match name {
                        Some(name) => {
                            let mut o = self.object(entry, fields, path);
                            o.insert("name".into(), name);
                            list.push(Value::Object(o));
                        }
                        None => self.bad(join(path, &entry.name)),
                    }
                }
                Some(Value::Array(list))
            }
            Ty::Override => {
                let choice: Vec<&Element> = e.children.iter().collect();
                match choice.as_slice() {
                    [one] if one.name == "no" && one.children.is_empty() => return None,
                    [one] if one.name == "yes" => {
                        let fields =
                            parse_fields("timeout:i halfclose_timeout:i timewait_timeout:i");
                        Some(Value::Object(self.object(one, &fields, path)))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if v.is_none() {
            self.bad(path.to_string());
        }
        v
    }
}

pub(super) fn integer(text: &str) -> Option<Value> {
    text.trim().parse::<u64>().ok().map(Value::from)
}

pub(super) fn join(path: &str, name: &str) -> String {
    match path.is_empty() {
        true => name.to_string(),
        false => format!("{path}/{name}"),
    }
}
