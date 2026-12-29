use super::*;

impl TenantCollection {
    /// The ids `v` holds of objects of other collections (`id_links`), each
    /// with the collections it can belong to. A number counts by its text.
    pub fn linked_ids(&self, v: &Value) -> Vec<(&'static [&'static str], String)> {
        fn walk(v: &Value, key: &str, found: &mut Vec<String>) {
            match v {
                Value::Object(map) => {
                    for (k, child) in map {
                        if k == key {
                            collect(child, found);
                        } else {
                            walk(child, key, found);
                        }
                    }
                }
                Value::Array(members) => members.iter().for_each(|m| walk(m, key, found)),
                _ => {}
            }
        }
        fn collect(v: &Value, found: &mut Vec<String>) {
            match v {
                Value::String(s) => found.push(s.clone()),
                Value::Number(_) => found.push(v.to_string()),
                Value::Array(members) => members.iter().for_each(|m| collect(m, found)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        for link in self.links.id_links {
            let start = match link.under {
                "" => Some(v),
                key => v.get(key),
            };
            let mut found = Vec::new();
            if let Some(start) = start {
                walk(start, link.key, &mut found);
            }
            out.extend(found.into_iter().map(|id| (link.to, id)));
        }
        out
    }

    /// True when `v` holds an id under one of the `id_keys`, at any depth.
    /// A `null`, an empty string, and an empty array hold none.
    pub fn holds_ids(&self, v: &Value) -> bool {
        fn empty(v: &Value) -> bool {
            match v {
                Value::Null => true,
                Value::String(s) => s.is_empty(),
                Value::Array(members) => members.is_empty(),
                _ => false,
            }
        }
        fn walk(v: &Value, keys: &[&str]) -> bool {
            match v {
                Value::Object(map) => map.iter().any(|(k, child)| {
                    (keys.contains(&k.as_str()) && !empty(child)) || walk(child, keys)
                }),
                Value::Array(members) => members.iter().any(|m| walk(m, keys)),
                _ => false,
            }
        }
        (!self.links.id_keys.is_empty() && walk(v, self.links.id_keys))
            || !self.unresolved_ids(v).is_empty()
            || self.holds_number_id(v)
    }

    /// Whether a reference by number (`RefForm::Number`) still holds one:
    /// an export puts the name of the object there, so a number is an id of
    /// the source tenant that no listing had.
    fn holds_number_id(&self, v: &Value) -> bool {
        let number = |held: &Value| match held {
            Value::Array(members) => members.iter().any(|m| matches!(m, Value::Number(_))),
            held => matches!(held, Value::Number(_)),
        };
        let by_number = self.refs.iter().filter(|r| r.form == RefForm::Number);
        by_number.into_iter().any(|r| {
            let mut holders = Vec::new();
            each(v, &parts(r.path), &mut holders);
            holders
                .iter()
                .any(|holder| holder.get(r.id_key).is_some_and(number))
        })
    }

    /// The ids `v` still holds under a reference. `localize_with` leaves
    /// the listed id of an object that no listing has, and nothing in the
    /// snapshot says so but the value itself (`looks_listed`). Such an
    /// object is written only into the tenant it came from.
    pub fn unresolved_ids<'v>(&self, v: &'v Value) -> Vec<&'v str> {
        let mut found = Vec::new();
        for reference in self.refs.iter().filter(|r| r.swaps()) {
            let mut holders = Vec::new();
            each(v, &parts(reference.path), &mut holders);
            for holder in holders {
                let held = swap_values(reference.form, holder.get(reference.id_key));
                // The ids of Enterprise DLP are numbers of any length.
                let dlp =
                    |s: &str| reference.to.contains(':') && s.bytes().all(|b| b.is_ascii_digit());
                found.extend(held.into_iter().filter(|s| looks_listed(s) || dlp(s)));
            }
        }
        found
    }

    /// Turns a raw listing into one that holds names where the server put
    /// its own ids: a `parent_key` value that names no listed item goes
    /// (see `top_parent`), and each key of `id_names` is replaced by the
    /// name `name_of` gives for its collection and id. A null or empty id is
    /// removed, and an id `name_of` does not know is an error that gives
    /// the item index.
    #[cfg(test)]
    pub fn localize(
        &self,
        raw: &mut [Value],
        name_of: &dyn Fn(&str, &str) -> Option<String>,
    ) -> Result<(), String> {
        self.localize_with(raw, name_of, &|_, _| false)
    }

    /// `localize` for a listing whose references can name an object of more
    /// than one collection (`IdRef::or`). `has_name` answers whether a
    /// collection holds an object of a name: an id whose name two of the
    /// reference's collections hold stays as it is, because the name alone
    /// would not say which object is meant.
    pub fn localize_with(
        &self,
        raw: &mut [Value],
        name_of: &dyn Fn(&str, &str) -> Option<String>,
        has_name: &dyn Fn(&str, &str) -> bool,
    ) -> Result<(), String> {
        if let (true, Some(key)) = (self.content.top_parent, self.content.parent_key) {
            let names: std::collections::BTreeSet<String> = raw
                .iter()
                .filter_map(|v| self.name_of(v))
                .map(str::to_string)
                .collect();
            for item in raw.iter_mut() {
                let outside = item
                    .get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|p| !names.contains(p));
                if let (true, Some(fields)) = (outside, item.as_object_mut()) {
                    fields.remove(key);
                }
            }
        }
        for (i, item) in raw.iter_mut().enumerate() {
            let Some(fields) = item.as_object_mut() else {
                continue;
            };
            for rule in self.links.id_names {
                let id = match fields.remove(rule.key) {
                    Some(Value::String(id)) if !id.is_empty() => id,
                    Some(Value::Null | Value::String(_)) | None => continue,
                    Some(_) => {
                        return Err(format!("item {i} has a `{}` that is no string", rule.key))
                    }
                };
                let Some(name) = name_of(rule.from, &id) else {
                    return Err(format!(
                        "item {i} names an object of `{}` by an id its listing does not hold",
                        rule.from
                    ));
                };
                fields.insert(rule.into.to_string(), Value::from(name));
            }
            for path in self.secret.unlisted {
                let path = parts(path);
                if let Some((last, above)) = path.split_last() {
                    let hidden = Value::from(crate::snapshot::SECRET_PLACEHOLDER);
                    let holder = above.iter().try_fold(&mut *fields, |f, key| {
                        f.get_mut(*key).and_then(Value::as_object_mut)
                    });
                    if let Some(holder) = holder {
                        holder.entry(last.to_string()).or_insert(hidden);
                    }
                }
            }
            for (key, inner) in self.content.flatten {
                match fields.get_mut(*key) {
                    Some(Value::Array(members)) => {
                        for member in members.iter_mut() {
                            if let Some(value) = member.get_mut(inner).map(Value::take) {
                                *member = value;
                            }
                        }
                    }
                    Some(holder) => {
                        if let Some(value) = holder.get_mut(inner).map(Value::take) {
                            *holder = value;
                        }
                    }
                    None => {}
                }
            }
            for (flag, path) in self.secret.flags {
                let flag = take_at(fields, &parts(flag));
                if !matches!(flag, None | Some(Value::Null | Value::Bool(false))) {
                    let hidden = Value::from(crate::snapshot::SECRET_PLACEHOLDER);
                    put_at(fields, &parts(path), hidden);
                }
            }
            for (flags, path) in self.secret.flag_objects {
                let unset = |v: &Value| matches!(v, Value::Null | Value::Bool(false));
                let set = match take_at(fields, &parts(flags)) {
                    None => false,
                    Some(Value::Object(left)) => !left.values().all(unset),
                    Some(other) => !unset(&other),
                };
                if set {
                    let hidden = Value::from(crate::snapshot::SECRET_PLACEHOLDER);
                    put_at(fields, &parts(path), hidden);
                }
            }
        }
        if let Some(change) = self.content.from_listing {
            raw.iter_mut().for_each(change);
        }
        self.name_refs(raw, name_of, has_name)
    }

    /// The part of `localize_with` that turns the ids of the references
    /// into names. An id `name_of` does not know stays, so a second call
    /// with the names of one more collection changes only those.
    pub fn name_refs(
        &self,
        raw: &mut [Value],
        name_of: &dyn Fn(&str, &str) -> Option<String>,
        has_name: &dyn Fn(&str, &str) -> bool,
    ) -> Result<(), String> {
        for reference in self.refs.iter().filter(|r| r.swaps()) {
            for item in raw.iter_mut() {
                each_mut(item, &parts(reference.path), &mut |holder| {
                    swap_each(reference.form, true, holder, reference.id_key, &mut |id| {
                        let found = reference
                            .targets()
                            .find_map(|to| Some((to, name_of(to, id)?)));
                        let name = match found {
                            Some((to, name)) => {
                                // A name that itself looks told is told
                                // too, so that it reads back as itself.
                                let looks = !reference.or.is_empty()
                                    && reference.targets().any(|other| {
                                        name.strip_prefix(other)
                                            .is_some_and(|rest| rest.starts_with('/'))
                                    });
                                let twice = looks
                                    || reference
                                        .targets()
                                        .any(|other| other != to && has_name(other, &name));
                                match twice {
                                    true => format!("{to}/{name}"),
                                    false => name,
                                }
                            }
                            None => id.to_string(),
                        };
                        // A comma would split the name when it is read back.
                        match reference.form == RefForm::IdsWithCommas && name.contains(',') {
                            true => Err(format!(
                                "an item names an object of `{}` whose name holds a comma, \
                                 which a list of names with commas between cannot hold",
                                reference.to
                            )),
                            false => Ok(name),
                        }
                    })
                })?;
            }
        }
        Ok(())
    }

    /// The name of the object `v` belongs to (see `within`).
    pub fn parent_of<'v>(&self, v: &'v Value) -> Option<&'v str> {
        v.get(self.within?.key)?.as_str()
    }

    /// The names `v` holds of objects of other collections (see `names`),
    /// each with the field and the collection.
    pub fn named<'v>(&self, v: &'v Value) -> Vec<(&'static str, &'static str, &'v str)> {
        let mut found = Vec::new();
        for (field, to) in self.names {
            match v.get(field) {
                Some(Value::String(name)) => found.push((*field, *to, name.as_str())),
                Some(Value::Array(members)) => found.extend(
                    members
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|name| (*field, *to, name)),
                ),
                _ => {}
            }
        }
        found
    }

    /// The names `v` refers to, each with the reference that holds it.
    /// `v` without the names `gone` accepts in the top-level lists of
    /// names this collection's references hold (`RefForm::Id` with an empty
    /// path, the form of a view's lists). A list that loses its last name
    /// becomes `null`, the value a tenant was seen to take for an order
    /// with nothing in it. `None` when no list holds such a name.
    pub fn without_listed(
        &self,
        v: &Value,
        gone: &dyn Fn(&'static IdRef, &str) -> bool,
    ) -> Option<Value> {
        let mut out = v.clone();
        let mut changed = false;
        let fields = out.as_object_mut()?;
        for reference in self.refs {
            if reference.form != RefForm::Id || !reference.path.is_empty() {
                continue;
            }
            let Some(Value::Array(list)) = fields.get_mut(reference.id_key) else {
                continue;
            };
            let before = list.len();
            list.retain(|n| !n.as_str().is_some_and(|n| gone(reference, n)));
            if list.len() == before {
                continue;
            }
            changed = true;
            if list.is_empty() {
                fields.insert(reference.id_key.to_string(), Value::Null);
            }
        }
        changed.then_some(out)
    }

    pub fn referenced<'v>(&self, v: &'v Value) -> Vec<(&'static IdRef, &'v str)> {
        let mut out = Vec::new();
        for reference in self.refs {
            let mut found = Vec::new();
            each(v, &parts(reference.path), &mut found);
            for holder in found {
                if reference.swaps() {
                    let names = swap_values(reference.form, holder.get(reference.id_key));
                    out.extend(names.into_iter().map(|name| (reference, name)));
                } else if let Some(name) = holder.get(reference.name_key).and_then(Value::as_str) {
                    out.push((reference, name));
                }
            }
        }
        out
    }

    /// What one raw item says about the revision it is: `None` when it has
    /// no string name or no string id.
    pub fn listed(&self, raw: &Value) -> Option<Listed> {
        let name = self.key_of(raw)?;
        let id = match raw.get(self.id_key).and_then(Value::as_str) {
            Some(id) => id.to_string(),
            None if !self.uses_id() => String::new(),
            None => return None,
        };
        let revision = self
            .identity
            .revision_key
            .and_then(|k| raw.get(k))
            .and_then(Value::as_u64);
        // A raw item holds ids where a swapped reference will hold names.
        let names = self
            .referenced(raw)
            .into_iter()
            .filter(|(r, _)| !r.swaps())
            .map(|(r, n)| (r.to, n.to_string()))
            .collect();
        Some(Listed {
            name,
            id,
            revision,
            names,
        })
    }
}
