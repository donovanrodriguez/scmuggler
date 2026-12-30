use super::*;

impl TenantCollection {
    /// True when `item` of a listing is also read by id for its `detail`:
    /// the collection takes details, the item is of the kind that has an
    /// answer by id (`detail_when`), and it is not a locked one of a
    /// collection that reads only the others (`detail_unlocked`).
    pub fn reads_detail(&self, item: &Value) -> bool {
        if self.detail.keys.is_empty() || (self.detail.unlocked && self.is_locked(item)) {
            return false;
        }
        self.detail
            .when
            .is_none_or(|(key, value)| item.get(key).and_then(Value::as_str) == Some(value))
    }

    /// Adds to `item` the `detail` keys of `answer`, the answer by id of
    /// that item, where the listing left them out; a key the listing gave
    /// is kept, and every other key of the answer is dropped. An answer
    /// that is no object, that lacks the key it holds the object under
    /// (`detail_under`), or that holds none of the detail keys is an error:
    /// it is no answer by id this version knows, and taking it for an
    /// object without details would give a file that looks complete.
    pub fn merge_detail(&self, item: &mut Value, answer: Value) -> Result<(), String> {
        let found = match (self.detail.under, answer) {
            (Some(under), Value::Object(mut outer)) => match outer.remove(under) {
                Some(Value::Object(found)) => found,
                _ => return Err(format!("the answer has no object under `{under}`")),
            },
            (None, Value::Object(found)) => found,
            _ => return Err("the answer is no JSON object".to_string()),
        };
        if !self.detail.keys.iter().any(|key| found.contains_key(*key)) {
            let keys: Vec<String> = self.detail.keys.iter().map(|k| format!("`{k}`")).collect();
            return Err(format!("the answer holds none of {}", keys.join(", ")));
        }
        let Some(fields) = item.as_object_mut() else {
            return Ok(());
        };
        for (key, value) in found {
            if self.detail.keys.contains(&key.as_str()) {
                fields.entry(key).or_insert(value);
            }
        }
        Ok(())
    }

    /// What identifies an object of this collection: its name, followed by
    /// the values of `key_also` in parentheses when the collection has any
    /// (`name (cloud, security_rule)`). A missing value shows as `-`.
    pub fn key_of(&self, v: &Value) -> Option<String> {
        let key = self.key_without_copy(v)?;
        Some(match v.get(COPY).and_then(Value::as_u64) {
            Some(n) => format!("{key} (copy {n})"),
            None => key,
        })
    }

    /// Numbers the objects of a listing that have one name: the second and
    /// every later one gets `COPY`, in the order of their content, so that
    /// each has a key of its own. Copies that are kept as they are (locked
    /// ones, and equal ones of a collection that may list an object twice)
    /// get none.
    #[cfg(test)]
    pub fn number_copies(&self, raw: &mut [Value]) {
        self.number_copies_as(raw, None);
    }

    /// `number_copies`, with the content of each object read from `seen`
    /// (the same listing, item by item, in the form that holds no id of
    /// this tenant where a name can stand), so that the same objects get
    /// the same numbers in every tenant.
    pub fn number_copies_as(&self, raw: &mut [Value], seen: Option<&[Value]>) {
        let seen = seen.filter(|seen| seen.len() == raw.len());
        if self.identity.every_revision_listed || self.list.lookup {
            return;
        }
        let mut by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, item) in raw.iter().enumerate() {
            if let Some(key) = self.key_without_copy(item) {
                by_key.entry(key).or_default().push(i);
            }
        }
        let taken: BTreeSet<String> = by_key.keys().cloned().collect();
        let mut ranks: Option<Vec<usize>> = None;
        for (key, all) in by_key.iter().filter(|(_, copies)| copies.len() > 1) {
            // Shipped content keeps the plain name.
            let copies = all.iter().filter(|i| !self.is_locked(&raw[**i]));
            let copies: Vec<usize> = copies.copied().collect();
            let plain = usize::from(copies.len() == all.len());
            let id = |v: &Value| v.get(self.id_key).map(Value::to_string);
            let mut order: Vec<(String, usize, Option<String>, usize)> = copies
                .iter()
                .map(|i| {
                    let shown = seen.map_or(&raw[*i], |seen| &seen[*i]);
                    let text = self.canonical_one(shown.clone()).to_string();
                    (text, 0, id(&raw[*i]), *i)
                })
                .collect();
            order.sort();
            // Copies of one text may still differ in which object of the
            // collection each of them names, which `seen` does not show.
            let tied = order.windows(2).any(|pair| pair[0].0 == pair[1].0);
            if let Some(seen) = seen.filter(|_| tied) {
                let ranks = ranks.get_or_insert_with(|| self.ranks_by_own_names(raw, seen));
                order.iter_mut().for_each(|copy| copy.1 = ranks[copy.3]);
                order.sort();
            }
            if self.identity.same_name_twice {
                order.dedup_by(|a, b| a.0 == b.0);
            }
            // An object really named `x (copy 2)` keeps that key.
            let mut free = (2u64..).filter(|n| !taken.contains(&format!("{key} (copy {n})")));
            for (_, _, _, i) in order.iter().skip(plain) {
                if let (Some(fields), Some(n)) = (raw[*i].as_object_mut(), free.next()) {
                    fields.insert(COPY.to_string(), Value::from(n));
                }
            }
        }
    }

    /// A rank for each object of `raw` that tells apart objects of one name
    /// and one text in `seen` by what they name of their own collection:
    /// `seen` is `raw` with the name in the place of every such id, so the
    /// two differ exactly there. An object that names itself is told from
    /// one that names another, and then, round by round until nothing new
    /// is told, objects are told apart by the ranks of what they name. No
    /// id decides a rank, so the same objects get the same ranks in every
    /// tenant, and the order of the ranks keeps the order of the texts.
    /// Objects that are still tied are alike in every such respect.
    fn ranks_by_own_names(&self, raw: &[Value], seen: &[Value]) -> Vec<usize> {
        let plain = |v: &Value| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        };
        let mut by_id: BTreeMap<String, usize> = BTreeMap::new();
        for (i, item) in raw.iter().enumerate() {
            if let Some(id) = item.get(self.id_key).and_then(plain) {
                by_id.entry(id).or_insert(i);
            }
        }
        let named: Vec<Vec<Option<usize>>> = raw
            .iter()
            .zip(seen)
            .map(|(with_ids, with_names)| {
                let mut ids = Vec::new();
                swapped(with_ids, with_names, &mut ids);
                ids.iter().map(|id| by_id.get(id).copied()).collect()
            })
            .collect();
        fn dense<T: Ord>(of: &[T]) -> Vec<usize> {
            let distinct: BTreeSet<&T> = of.iter().collect();
            let place: BTreeMap<&T, usize> = distinct.into_iter().zip(0..).collect();
            of.iter().map(|one| place[one]).collect()
        }
        let texts: Vec<(Option<String>, String)> = raw
            .iter()
            .zip(seen)
            .map(|(item, shown)| {
                let text = self.canonical_one(shown.clone()).to_string();
                (self.key_without_copy(item), text)
            })
            .collect();
        let mut ranks = dense(&texts);
        // Each round that tells more splits at least one group, so there
        // are fewer rounds than objects.
        for _ in 0..raw.len() {
            // 0 for the object itself, 1 for an object that is not listed.
            let told: Vec<(usize, Vec<usize>)> = (0..raw.len())
                .map(|i| {
                    let of = |to: &Option<usize>| match to {
                        Some(to) if *to == i => 0,
                        Some(to) => ranks[*to] + 2,
                        None => 1,
                    };
                    (ranks[i], named[i].iter().map(of).collect())
                })
                .collect();
            let next = dense(&told);
            let groups = |ranks: &[usize]| ranks.iter().max().copied();
            let settled = groups(&next) == groups(&ranks);
            ranks = next;
            if settled {
                break;
            }
        }
        ranks
    }

    fn key_without_copy(&self, v: &Value) -> Option<String> {
        let name = self.name_of(v)?;
        if self.key_also.is_empty() {
            return Some(name.to_string());
        }
        let parts: Vec<String> = self
            .key_also
            .iter()
            .map(|k| {
                // A raw item holds the id a snapshot has a name for.
                let raw = self.links.id_names.iter().find(|n| n.into == *k);
                let value = v.get(k).or_else(|| v.get(raw?.key))?;
                let flat = self.content.flatten.iter().find(|(path, _)| path == k);
                match (flat, value) {
                    (Some((_, field)), Value::Object(held)) => held.get(*field),
                    _ => Some(value),
                }
            })
            .map(|value| match value {
                Some(Value::String(s)) => s.clone(),
                None | Some(Value::Null) => "-".to_string(),
                Some(other) => other.to_string(),
            })
            .collect();
        Some(format!("{name} ({})", parts.join(", ")))
    }

    /// The keys of `key_of`, for a message.
    pub fn key_names(&self) -> String {
        let all: Vec<String> = std::iter::once(self.name_key)
            .chain(self.key_also.iter().copied())
            .map(|k| format!("`{k}`"))
            .collect();
        match all.as_slice() {
            [one] => one.clone(),
            [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
            [] => String::new(),
        }
    }

    /// The object's name, when it has a string one.
    pub fn name_of<'v>(&self, v: &'v Value) -> Option<&'v str> {
        let mut at = v;
        for key in self.name_key.split('.') {
            at = at.as_object()?.get(key)?;
        }
        at.as_str()
    }

    /// The raw items a snapshot is built from. For a collection that lists
    /// every revision, that is the highest revision of each name; an item
    /// without an integer revision, or two items with one name and one
    /// revision, is an error, because nothing says which one is current.
    /// For any other collection two items with one name are an error. The
    /// message gives the item index and never the name.
    pub fn current(&self, mut raw: Vec<Value>) -> Result<Vec<Value>, String> {
        if let Some(archived) = self.list.archived {
            raw.retain(|v| !archived(v));
        }
        let mut best: BTreeMap<String, (Option<u64>, usize)> = BTreeMap::new();
        // Copies of one key that are all kept: locked ones with other content.
        let mut kept: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, item) in raw.iter().enumerate() {
            let Some(name) = self.key_of(item) else {
                continue;
            };
            let revision = self
                .identity
                .revision_key
                .and_then(|k| item.get(k))
                .and_then(Value::as_u64);
            if self.identity.every_revision_listed && revision.is_none() {
                return Err(format!("item {i} has no integer revision"));
            }
            let copies = kept.get(&name).map(Vec::as_slice).unwrap_or_default();
            match best.get(&name) {
                None => {
                    best.insert(name.clone(), (revision, i));
                    kept.insert(name, vec![i]);
                }
                Some(_)
                    if self.identity.same_name_twice
                        && copies.iter().any(|at| self.same_object(&raw[*at], item)) => {}
                Some(_)
                    if !self.identity.every_revision_listed
                        && self.is_locked(item)
                        && copies.iter().all(|at| self.is_locked(&raw[*at])) =>
                {
                    kept.entry(name).or_default().push(i);
                }
                Some(_) if !self.identity.every_revision_listed => {
                    return Err(format!("item {i} has the name of an earlier item"));
                }
                Some((earlier, _)) if *earlier == revision => {
                    return Err(format!(
                        "item {i} has the name and the revision of an earlier item"
                    ));
                }
                Some((earlier, _)) if *earlier < revision => {
                    best.insert(name.clone(), (revision, i));
                    kept.insert(name, vec![i]);
                }
                Some(_) => {}
            }
        }
        let keep: Vec<bool> = raw
            .iter()
            .enumerate()
            .map(|(i, item)| match self.key_of(item) {
                Some(name) => kept.get(&name).is_some_and(|at| at.contains(&i)),
                None => true,
            })
            .collect();
        let mut keep = keep.into_iter();
        Ok(raw
            .into_iter()
            .filter(|_| keep.next().unwrap_or(false))
            .collect())
    }

    /// True when two raw items have the same canonical form.
    fn same_object(&self, a: &Value, b: &Value) -> bool {
        self.canonical_one(a.clone()) == self.canonical_one(b.clone())
    }

    /// Canonical form of the current items: without the keys the server
    /// assigns (`strip` at the top level, the id and revision of each
    /// reference), sorted by name and then by the item's JSON text.
    pub fn canonicalize(&self, items: Vec<Value>) -> Vec<Value> {
        self.canonicalize_keeping(items, false)
    }

    /// As `canonicalize`; with `keep_secrets` the values at the `secrets`
    /// paths stay as the API listed them.
    pub fn canonicalize_keeping(&self, mut items: Vec<Value>, keep_secrets: bool) -> Vec<Value> {
        if let Some(archived) = self.list.archived {
            items.retain(|v| !archived(v));
        }
        let mut items: Vec<Value> = items
            .into_iter()
            .map(|v| self.canonical_one_keeping(v, keep_secrets))
            .collect();
        items.sort_by_cached_key(|v| (self.key_of(v).unwrap_or_default(), v.to_string()));
        items
    }

    /// The canonical form of one item, also of one `archived` leaves out
    /// of a listing.
    pub fn canonical_one(&self, item: Value) -> Value {
        self.canonical_one_keeping(item, false)
    }

    /// `item` with the placeholder at every `secrets` path, as a side
    /// that does not compare tenant-level secrets hands it out.
    pub fn without_secrets(&self, mut item: Value) -> Value {
        crate::snapshot::hide_secret_values(&mut item, self.secret.paths);
        self.each_secret_url(&mut item, &mut |url| {
            crate::snapshot::plain_text(&Value::from(url))
                .map(|_| crate::snapshot::SECRET_PLACEHOLDER.to_string())
        });
        item
    }

    /// Calls `f` with every text at a `secret_urls` path of `v`, and puts
    /// what it returns in its place.
    pub fn each_secret_url(&self, v: &mut Value, f: &mut dyn FnMut(&str) -> Option<String>) {
        for path in self.secret.urls {
            let path = parts(path);
            if let Some((last, above)) = path.split_last() {
                let _ = each_mut(v, above, &mut |holder| {
                    // A request holds some of them one level deeper, as
                    // `{url}` (`browser::application_request`).
                    let mut deeper = |v: &mut Value| {
                        if let Some(Value::String(url)) = v.get_mut("url") {
                            if let Some(now) = f(url) {
                                *url = now;
                            }
                        }
                    };
                    match holder.get_mut(*last) {
                        Some(Value::Array(members)) => members.iter_mut().for_each(deeper),
                        Some(v) => deeper(v),
                        None => {}
                    }
                    swap_each(RefForm::Id, true, holder, last, &mut |url| {
                        Ok(f(url).unwrap_or_else(|| url.to_string()))
                    })
                });
            }
        }
    }

    /// As `canonical_one`, with the secrets a write can carry (texts in
    /// the plain form) in place.
    pub fn sendable_one(&self, item: Value) -> Value {
        let mut body = self.canonical_one_keeping(item, true);
        crate::snapshot::each_secret_mut(&mut body, self.secret.paths, &[], &mut |_, value| {
            match crate::snapshot::plain_text(value) {
                Some(_) => None,
                None => Some(Value::from(crate::snapshot::SECRET_PLACEHOLDER)),
            }
        });
        body
    }

    /// `item` as an import hands it out when both sides hold the secrets
    /// the API listed (`snapshot::listed_form`).
    pub fn with_listed_secrets(&self, mut item: Value) -> Value {
        crate::snapshot::listed_form(&mut item, self.secret.paths);
        item
    }

    /// As `canonical_one`; with `keep_secrets` the values at the `secrets`
    /// paths stay.
    pub fn canonical_one_keeping(&self, mut item: Value, keep_secrets: bool) -> Value {
        {
            let item = &mut item;
            if let Some(fields) = item.as_object_mut() {
                for key in self.strip.iter().filter(|key| !key.contains('.')) {
                    fields.remove(*key);
                }
                if let Some(keep) = self.keep {
                    fields.retain(|key, _| keep.contains(&key.as_str()) || key == COPY);
                }
                if let Some(by) = self.content.keep_by {
                    let fewer = fields
                        .get(by.key)
                        .and_then(Value::as_str)
                        .is_some_and(|found| by.values.contains(&found));
                    if fewer {
                        fields.retain(|key, _| by.keep.contains(&key.as_str()));
                    }
                }
            }
            for path in self.strip.iter().filter(|key| key.contains('.')) {
                remove_at(item, &parts(path));
            }
            if let Some(fields) = item.as_object_mut() {
                for (key, inner) in self.content.keep_in {
                    if let Some(Value::Object(held)) = fields.get_mut(*key) {
                        held.retain(|name, _| inner.contains(&name.as_str()));
                    }
                }
            }
            match keep_secrets {
                true => crate::snapshot::hide_secret_values(item, self.secret.never_kept),
                false => crate::snapshot::hide_secret_values(item, self.secret.paths),
            }
            for path in self.secret.urls {
                let path = parts(path);
                if let Some((last, above)) = path.split_last() {
                    let _ = each_mut(item, above, &mut |holder| {
                        swap_each(RefForm::Id, true, holder, last, &mut |url| {
                            // Kept like every secret the API lists as text:
                            // in the plain form, which a print masks and a
                            // request holds as the text.
                            Ok(match (is_secret_url(url), keep_secrets) {
                                (true, false) => crate::snapshot::SECRET_PLACEHOLDER.to_string(),
                                (true, true) => crate::snapshot::plain(url),
                                (false, _) => url.to_string(),
                            })
                        })
                    });
                }
            }
            for path in self.content.sets {
                let path = parts(path);
                if let Some((last, above)) = path.split_last() {
                    let _ = each_mut(item, above, &mut |holder| {
                        if let Some(Value::Array(members)) = holder.get_mut(*last) {
                            members.sort_by_cached_key(Value::to_string);
                        }
                        Ok(())
                    });
                }
            }
            for reference in self.refs.iter().filter(|r| !r.swaps()) {
                let _ = each_mut(item, &parts(reference.path), &mut |holder| {
                    holder.remove(reference.id_key);
                    if let Some(key) = reference.revision_key {
                        holder.remove(key);
                    }
                    Ok(())
                });
            }
        }
        item
    }
}

/// The ids `with_ids` holds where `with_names`, the same value with names
/// in the place of some ids, holds something else, in the order of the
/// values. A text of several ids with commas between gives each of them.
fn swapped(with_ids: &Value, with_names: &Value, found: &mut Vec<String>) {
    match (with_ids, with_names) {
        (Value::Object(ids), Value::Object(names)) => {
            for (key, id) in ids {
                if let Some(name) = names.get(key) {
                    swapped(id, name, found);
                }
            }
        }
        (Value::Array(ids), Value::Array(names)) if ids.len() == names.len() => {
            for (id, name) in ids.iter().zip(names) {
                swapped(id, name, found);
            }
        }
        (id, name) if id == name => {}
        (Value::String(ids), Value::String(names)) => {
            let parts =
                |s: &str| -> Vec<String> { s.split(',').map(|p| p.trim().to_string()).collect() };
            let (ids, names) = (parts(ids), parts(names));
            match ids.len() == names.len() {
                true => {
                    let differ = ids.into_iter().zip(names).filter(|(id, name)| id != name);
                    found.extend(differ.map(|(id, _)| id));
                }
                false => found.push(ids.join(",")),
            }
        }
        (Value::Number(id), _) => found.push(id.to_string()),
        _ => {}
    }
}
