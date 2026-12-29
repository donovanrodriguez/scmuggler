use super::*;

/// True when a request at `at` names its object by its id.
fn by_id(at: At) -> bool {
    match at {
        At::IdInPath | At::IdInQuery(_) => true,
        At::Body(parts) => parts
            .iter()
            .any(|(_, p)| matches!(p, Part::Id | Part::IdList)),
        At::NameInPath | At::NameInQuery(_) | At::Path => false,
    }
}

impl TenantCollection {
    /// The keys a write sends of `v`: `update_sends` for an update when it
    /// is set, and `sends` otherwise (see `sent`).
    ///
    /// For a collection with `top_parent`, an update of an object without a
    /// parent sends the parent as `null`: the object sits at the top, and an
    /// update that left the key out would leave it where the tenant has it.
    /// The spec reads a `null` parent as the top.
    pub fn sent_for(&self, update: bool, v: &Value) -> Value {
        let mut sent = match (update, self.body.update_sends) {
            (true, Some(keys)) => keep_keys(v, keys),
            _ => self.sent(v),
        };
        if let (true, true, Some(key), Value::Object(fields)) = (
            update,
            self.content.top_parent,
            self.content.parent_key,
            &mut sent,
        ) {
            let sends = self.body.update_sends.or(self.sends);
            if sends.is_some_and(|keys| keys.contains(&key)) && v.get(key).is_none() {
                fields.insert(key.to_string(), Value::Null);
            }
        }
        sent
    }

    /// True when a write names its object by the server id.
    pub fn uses_id(&self) -> bool {
        (self.allow.changes && self.update_names_id())
            || (self.allow.deletes && self.delete_names_id())
    }

    /// True when an update names its object by its id, so that two objects
    /// of one name and content need a request each.
    pub fn update_names_id(&self) -> bool {
        by_id(self.request.update_at)
            || self.request.etag.is_some()
            || self.request.body_etag.is_some()
    }

    /// The same for a delete.
    pub fn delete_names_id(&self) -> bool {
        by_id(self.request.delete_at)
    }

    /// True when `id` can be sent for an object of this collection. A
    /// collection that names its objects by name needs no id.
    pub fn usable_id(&self, id: &str) -> bool {
        if !self.uses_id() {
            return true;
        }
        match self.identity.id_shape {
            IdShape::Uuid => crate::client::is_uuid(id),
            IdShape::Token => is_token(id),
        }
    }

    /// True when an update or a delete names its object by its name, so that
    /// it cannot say which of two objects of that name it means.
    pub fn addressed_by_name(&self) -> bool {
        [self.request.update_at, self.request.delete_at]
            .iter()
            .any(|at| match at {
                At::NameInPath | At::NameInQuery(_) => true,
                At::Body(parts) => {
                    let by_name = |p| matches!(p, Part::Name | Part::NameList);
                    parts.iter().any(|(_, p)| by_name(*p))
                }
                At::Path | At::IdInPath | At::IdInQuery(_) => false,
            })
    }

    /// True when `name` can name an object in a request. A name that
    /// becomes a path segment must not be `.` or `..`, which collapse the
    /// path, and a name a request carries must not be empty or only
    /// whitespace.
    pub fn name_ok(&self, name: &str) -> bool {
        let in_path = [self.request.update_at, self.request.delete_at].contains(&At::NameInPath);
        let named = |at: At| match at {
            At::NameInPath | At::NameInQuery(_) => true,
            At::Body(parts) => parts
                .iter()
                .any(|(_, p)| matches!(p, Part::Name | Part::NameList)),
            At::Path | At::IdInPath | At::IdInQuery(_) => false,
        };
        let usable = !name.trim().is_empty();
        match in_path {
            true => usable && is_path_name(name),
            false if named(self.request.update_at) || named(self.request.delete_at) => usable,
            false => true,
        }
    }

    /// Calls `f` for each file `v` names (`assets`) with its place (the
    /// keys from the object down, a list member by its name), and puts
    /// what `f` gives in its place. A `null` and an empty text name none.
    pub fn each_asset_mut(
        &self,
        v: &mut Value,
        f: &mut dyn FnMut(&str, &'static Asset, &Value) -> Option<Value>,
    ) {
        fn walk(
            v: &mut Value,
            at: &mut String,
            assets: &'static [Asset],
            f: &mut dyn FnMut(&str, &'static Asset, &Value) -> Option<Value>,
        ) {
            let len = at.len();
            match v {
                Value::Object(map) => {
                    for (key, child) in map.iter_mut() {
                        if len > 0 {
                            at.push('.');
                        }
                        at.push_str(key);
                        let named = !matches!(child, Value::Null) && child.as_str() != Some("");
                        match assets.iter().find(|a| a.key == key).filter(|_| named) {
                            Some(asset) => {
                                if let Some(new) = f(at, asset, child) {
                                    *child = new;
                                }
                            }
                            None => walk(child, at, assets, f),
                        }
                        at.truncate(len);
                    }
                }
                Value::Array(members) => {
                    // A member goes by its name where it alone has it
                    // (`[=name]`), so that a place stays with its member
                    // when the list changes, and by its index otherwise
                    // (`[0]`), which no name can look like.
                    let named = |m: &Value| {
                        let keys = ["name", "displayName", "url"];
                        keys.iter()
                            .find_map(|k| m.get(k)?.as_str().map(str::to_string))
                    };
                    let names: Vec<Option<String>> = members.iter().map(named).collect();
                    for (i, member) in members.iter_mut().enumerate() {
                        let alone =
                            |n: &&String| names.iter().flatten().filter(|o| o == n).count() == 1;
                        match names[i].as_ref().filter(alone) {
                            Some(name) => at.push_str(&format!("[={name}]")),
                            None => at.push_str(&format!("[{i}]")),
                        }
                        walk(member, at, assets, f);
                        at.truncate(len);
                    }
                }
                _ => {}
            }
        }
        if !self.request.assets.is_empty() {
            walk(v, &mut String::new(), self.request.assets, f);
        }
    }

    /// The files `v` names by an id, each with its place.
    pub fn assets_of(&self, v: &Value) -> Vec<(String, &'static Asset, String)> {
        let mut found = Vec::new();
        self.each_asset_mut(&mut v.clone(), &mut |place, asset, id| {
            if let Some(id) = id.as_str() {
                found.push((place.to_string(), asset, id.to_string()));
            }
            None
        });
        found
    }

    /// True when `v` holds something that is no text where it names a file.
    /// Only the planner puts a path there, for a file the user named.
    pub fn holds_no_id_at_a_file(&self, v: &Value) -> bool {
        let mut odd = false;
        self.each_asset_mut(&mut v.clone(), &mut |_, _, id| {
            odd |= id.as_str().is_none();
            None
        });
        odd
    }

    /// `v` without the ids of the files it names.
    pub fn without_assets(&self, v: &Value) -> Value {
        let mut rest = v.clone();
        self.each_asset_mut(&mut rest, &mut |_, _, _| Some(Value::Null));
        rest
    }

    /// Puts back into `body` what a snapshot leaves out inside the keys an
    /// update sends (`strip` paths with a `.`: a name of a device inside an
    /// object), from the object as the tenant has it.
    pub fn carry_stripped(&self, stored: &Value, body: &mut Value) {
        for path in self.strip.iter().filter(|p| p.contains('.')) {
            carry_at(stored, body, &parts(path));
        }
    }

    /// The text of the file an upload of `v` carries, or why there is
    /// none: an upload replaces what the tenant has, so a list that was
    /// read in part, or that is not there, is never sent.
    pub fn upload_text(&self, v: &Value) -> Result<Option<String>, String> {
        let Some(upload) = self.request.upload.filter(|u| u.training.is_none()) else {
            return Ok(None);
        };
        if let Some(pages) = self.detail.pages {
            let list = v.get(pages.key);
            let read = list
                .and_then(|l| l.get(pages.items)?.as_array())
                .map(Vec::len);
            let total = list.and_then(|l| l.get(pages.total)?.as_u64());
            if let (Some(read), Some(total)) = (read, total) {
                if (read as u64) < total {
                    return Err(format!(
                        "it holds {read} of the {total} entries of `{}`, and an upload replaces \
                         the whole list",
                        pages.key
                    ));
                }
            }
        }
        upload.text(v).map(Some)
    }

    /// `v` with only the keys a write sends (see `sends`).
    pub fn sent(&self, v: &Value) -> Value {
        match self.sends {
            Some(keys) => keep_keys(v, keys),
            None => {
                let mut sent = v.clone();
                if let Some(fields) = sent.as_object_mut() {
                    fields.remove(COPY);
                }
                sent
            }
        }
    }

    /// The body of a create or update: the canonical object with the id and
    /// revision of every reference filled in from `known`, which answers for
    /// a collection name and an object name. A reference to a name `known`
    /// does not have is an error, because the API drops a reference that
    /// comes without an id (seen live). Messages never quote the object.
    pub fn write_body(
        &self,
        object: &Value,
        known: &dyn Fn(&str, &str) -> Option<Known>,
    ) -> Result<Value, String> {
        if object.as_object().is_none() {
            return Err("the object to write must be a JSON object".to_string());
        }
        // A request that takes no name (a site's settings, a data
        // filtering profile) is built without one.
        let unnamed = self
            .sends
            .is_some_and(|keys| !keys.contains(&self.name_key));
        if !unnamed && self.name_of(object).is_none_or(str::is_empty) {
            return Err(format!("the object has no `{}`", self.name_key));
        }
        // A secret goes out when scmuggler made it for a new object, when
        // the user gave it in the file of missing secrets, or when the API
        // listed it as text (the last two are in the plain form). Any
        // other text at a secret path is the placeholder.
        let made = self
            .secret
            .new
            .and_then(|new| new.made(object).cloned().map(|secret| (new, secret)));
        let mut body = self.sendable_one(object.clone());
        if let Some((new, secret)) = made {
            new.set(&mut body, secret);
        }
        self.fill_refs(body, known)
    }

    /// `body` with the id and revision of every reference filled in from
    /// `known`, as for `write_body`; the body of an update, which may hold
    /// no name, is sent this way.
    pub fn fill_refs(
        &self,
        mut body: Value,
        known: &dyn Fn(&str, &str) -> Option<Known>,
    ) -> Result<Value, String> {
        if body.as_object().is_none() {
            return Err("the object to write must be a JSON object".to_string());
        }
        for reference in self.refs {
            let unknown = || {
                format!(
                    "a reference under `{}` names an object of `{}` whose id in the tenant is \
                     not known",
                    reference.path, reference.to
                )
            };
            if reference.swaps() {
                each_mut(&mut body, &parts(reference.path), &mut |holder| {
                    swap_each(
                        reference.form,
                        false,
                        holder,
                        reference.id_key,
                        &mut |name| {
                            // Two collections that give one id for the name
                            // mean one object (a caller that only checks the
                            // shape of a body answers every question alike).
                            let mut found: Vec<String> = reference
                                .points(name)
                                .into_iter()
                                .filter_map(|(to, name)| known(to, name))
                                .map(|(id, _)| id)
                                .collect();
                            found.dedup();
                            match found.as_slice() {
                                [id] => Ok(id.clone()),
                                // An id no listing had, which the planner lets
                                // only into the tenant it came from.
                                [] if looks_listed(name) => Ok(name.to_string()),
                                [] => Err(unknown()),
                                _ => Err(format!(
                                    "a reference under `{}` names an object by a name that more \
                                 than one of the collections it can be in holds",
                                    reference.path
                                )),
                            }
                        },
                    )
                })?;
                continue;
            }
            each_mut(&mut body, &parts(reference.path), &mut |holder| {
                let Some(name) = holder.get(reference.name_key).and_then(Value::as_str) else {
                    return Err(format!(
                        "a reference under `{}` has no `{}`",
                        reference.path, reference.name_key
                    ));
                };
                let Some((id, revision)) = known(reference.to, name) else {
                    return Err(unknown());
                };
                if reference.form == RefForm::SendId {
                    holder.remove(reference.name_key);
                }
                holder.insert(reference.id_key.to_string(), Value::from(id));
                if let (Some(key), Some(revision)) = (reference.revision_key, revision) {
                    holder.insert(key.to_string(), Value::from(revision));
                }
                Ok(())
            })?;
        }
        if let Some(change) = self.request.to_request {
            change(&mut body);
        }
        // A key the request names differently goes under that name.
        for (path, name) in self.body.send_as {
            let path = parts(path);
            if let Some((last, above)) = path.split_last() {
                each_mut(&mut body, above, &mut |holder| {
                    if let Some(value) = holder.remove(*last) {
                        holder.insert(name.to_string(), value);
                    }
                    Ok(())
                })?;
            }
        }
        Ok(body)
    }

    /// The keys of `send_as` that `body` holds: the path of each and the
    /// name a request has for it.
    pub fn renamed_in(&self, body: &Value) -> Vec<(&'static str, &'static str)> {
        let held = |path: &str| {
            let path = parts(path);
            let Some((last, above)) = path.split_last() else {
                return false;
            };
            let mut holders = Vec::new();
            each(body, above, &mut holders);
            holders.iter().any(|holder| holder.get(last).is_some())
        };
        let renamed = self.body.send_as.iter().filter(|(path, _)| held(path));
        renamed.copied().collect()
    }

    /// The paths of `update_fixed` at which `a` and `b` differ.
    pub fn fixed_differences(&self, a: &Value, b: &Value) -> Vec<&'static str> {
        let at = |v: &Value, path: &str| -> Vec<Value> {
            let path = parts(path);
            let Some((last, above)) = path.split_last() else {
                return Vec::new();
            };
            let mut holders = Vec::new();
            each(v, above, &mut holders);
            let found = holders.iter().map(|h| h.get(last).cloned());
            found.map(|v| v.unwrap_or(Value::Null)).collect()
        };
        self.body
            .update_fixed
            .iter()
            .copied()
            .filter(|path| at(a, path) != at(b, path))
            .collect()
    }
}
