use super::*;

impl TenantCollection {
    /// True when `v` belongs to this collection (see `only`).
    pub fn holds(&self, v: &Value) -> bool {
        self.list.only.is_none_or(|config| config(v))
    }

    /// True when `v` is never written (see `locked`).
    pub fn is_locked(&self, v: &Value) -> bool {
        let text = |key: &str| v.get(key).and_then(Value::as_str);
        self.locked.iter().any(|lock| match lock {
            Lock::In(key, values) => text(key).is_some_and(|found| values.contains(&found)),
            Lock::Other(key, values) => {
                v.get(key).is_some() && !text(key).is_some_and(|found| values.contains(&found))
            }
            Lock::Empty(key) => text(key).is_none_or(str::is_empty),
            Lock::Flag(key) => !matches!(v.get(key), None | Some(Value::Null | Value::Bool(false))),
        })
    }

    /// True when `v` is content SCM ships with, which a snapshot leaves
    /// out by default: an item the `locked` rules lock, or an item of a
    /// collection below a parent (`within`) whose parent is locked
    /// (`locked_parents`, from `locked_names` of the parent's listing; the
    /// rules of a default-rule policy set). The folder definitions are
    /// never such content: the locked folders are the tree every other
    /// folder hangs from.
    pub fn ships(&self, v: &Value, locked_parents: &BTreeSet<String>) -> bool {
        if self.identity.is_folders {
            return false;
        }
        let parent = self.within.and_then(|within| v.get(within.key)?.as_str());
        self.is_locked(v) || parent.is_some_and(|name| locked_parents.contains(name))
    }

    /// The names of the locked items of `items`, as an item of a collection
    /// below this one names its parent.
    pub fn locked_names(&self, items: &[Value]) -> BTreeSet<String> {
        let locked = items.iter().filter(|v| self.is_locked(v));
        locked
            .filter_map(|v| self.name_of(v).map(str::to_string))
            .collect()
    }

    /// True when a write may not carry `v` for a secret in it. A secret
    /// in the plain form (a value the user gave in the file of missing
    /// secrets) at a secret path is one a write carries. For an object
    /// that uses the secret scmuggler can make anew (`new_secret`), a
    /// `null` at a secret path is no secret (the API lists `null` there
    /// and an update takes it back, seen live for the pre-shared key),
    /// and the made secret itself is allowed in a create and in nothing
    /// else. For an object of such a collection that does not use that
    /// secret any other value at a secret path counts, a `null` too.
    pub fn secret_blocks(&self, v: &Value, create: bool) -> bool {
        let uses_new = self.secret.new.filter(|new| new.applies(v));
        let mut rest = v.clone();
        if let Some(new) = uses_new.filter(|new| new.made(v).is_some()) {
            if !create {
                return true;
            }
            new.set(&mut rest, Value::Null);
        }
        // The planner says what a `null` means for the other collections.
        let null_is_none = uses_new.is_some() || self.secret.new.is_none();
        self.secret_in_url(&rest)
            || crate::snapshot::has_secret_value_where(&rest, self.secret.paths, &|at| {
                !crate::snapshot::sendable_as_listed(at, null_is_none)
            })
    }

    /// True when the file of missing secrets may give the secret at
    /// `path` (as `each_secret_mut` writes it).
    pub fn may_be_given(&self, path: &str) -> bool {
        // A place names a list member as `[name]` or `[index]`, which a
        // registry path does not hold.
        let mut field = String::new();
        let mut depth = 0usize;
        for c in path.chars() {
            match c {
                '[' => depth += 1,
                ']' => depth = depth.saturating_sub(1),
                c if depth == 0 => field.push(c),
                _ => {}
            }
        }
        !self
            .secret
            .never_kept
            .iter()
            .chain(self.secret.not_given)
            .any(|kept_out| *kept_out == field || *kept_out == path)
    }

    /// As `has_secret_but_plain` for a new object: a `null` at a secret
    /// path is a secret the object does not use (the API lists `null`
    /// there), which a create may carry.
    pub fn new_object_lacks_secret(&self, v: &Value) -> bool {
        self.secret_in_url(v)
            || crate::snapshot::has_secret_value_where(v, self.secret.paths, &|at| {
                !crate::snapshot::sendable_as_listed(at, true)
            })
    }

    /// As `has_secret`, without counting a secret in the plain form.
    pub fn has_secret_but_plain(&self, v: &Value) -> bool {
        self.secret_in_url(v)
            || crate::snapshot::has_secret_value_where(v, self.secret.paths, &|at| {
                !crate::snapshot::sendable_as_listed(at, false)
            })
    }

    fn secret_in_url(&self, v: &Value) -> bool {
        self.secret.urls.iter().any(|path| {
            let path = parts(path);
            let Some((last, above)) = path.split_last() else {
                return false;
            };
            let mut holders = Vec::new();
            each(v, above, &mut holders);
            holders.iter().any(|holder| {
                swap_values(RefForm::Id, holder.get(last))
                    .iter()
                    .any(|url| *url == crate::snapshot::SECRET_PLACEHOLDER || is_secret_url(url))
            })
        })
    }

    /// True when `v` has a value at one of the `secrets` paths.
    pub fn has_secret(&self, v: &Value) -> bool {
        self.secret_in_url(v) || crate::snapshot::has_any_secret_value(v, self.secret.paths)
    }

    /// The values of `v` at the `grants` paths that start as they say,
    /// sorted and without repeats.
    pub fn granted(&self, v: &Value) -> Vec<String> {
        let mut out = Vec::new();
        for (path, start) in self.notes.grants {
            let mut found = Vec::new();
            let path = parts(path);
            let (last, above) = path.split_last().expect("a grant path is not empty");
            each(v, above, &mut found);
            for holder in found {
                let values = match holder.get(last) {
                    Some(Value::Array(members)) => members.iter().collect(),
                    Some(other) => vec![other],
                    None => Vec::new(),
                };
                out.extend(
                    values
                        .into_iter()
                        .filter_map(Value::as_str)
                        .filter(|s| s.starts_with(start))
                        .map(str::to_string),
                );
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Marks the items of a raw listing that belong to another tenant
    /// service group than `tsg` (see `tenant_key`): they get
    /// `INHERITED_FROM` with that group's id, which locks them.
    pub fn own_tenant(&self, raw: &mut [Value], tsg: &str) {
        let Some(key) = self.identity.tenant_key else {
            return;
        };
        for item in raw.iter_mut() {
            let owner = match item.get(key) {
                Some(Value::String(owner)) => owner.clone(),
                Some(number @ Value::Number(_)) => number.to_string(),
                _ => continue,
            };
            if let (true, Some(fields)) = (owner != tsg, item.as_object_mut()) {
                fields.insert(INHERITED_FROM.to_string(), Value::from(owner));
            }
        }
    }

    /// True for an object that is never deleted because every place has
    /// one (`standing`).
    pub fn stands(&self, v: &Value) -> bool {
        self.plan
            .standing
            .is_some_and(|key| v.get(key) == Some(&Value::Bool(true)))
    }

    /// True when a key that is there to stay out of snapshots holds
    /// something else than the placeholder (typed by hand).
    pub fn holds_never_kept(&self, v: &Value) -> bool {
        crate::snapshot::has_secret_value_where(v, self.secret.never_kept, &|at| {
            !matches!(at, Value::Null) && at.as_str() != Some(crate::snapshot::SECRET_PLACEHOLDER)
        })
    }

    /// True when `v` is never written because of what it holds (see
    /// `member_lock`). `field_of` gives the value an object of a collection
    /// has under a field, by the object's name.
    pub fn locked_by_members(
        &self,
        v: &Value,
        field_of: &dyn Fn(&str, &str, &str) -> Option<String>,
    ) -> bool {
        let Some(lock) = self.links.member_lock else {
            return false;
        };
        let members = swap_values(RefForm::Id, v.get(lock.key));
        !members.is_empty()
            && members.iter().all(|name| {
                field_of(lock.of, name, lock.field)
                    .is_none_or(|found| !lock.open.contains(&found.as_str()))
            })
    }
}
