use super::*;

pub(super) fn each<'v>(v: &'v Value, parts: &[&str], found: &mut Vec<&'v Value>) {
    match v {
        Value::Array(members) => {
            for m in members {
                each(m, parts, found);
            }
        }
        // `**` stands for every object below, at any depth.
        Value::Object(map) if parts.first() == Some(&"**") => {
            each(v, &parts[1..], found);
            map.values().for_each(|child| each(child, parts, found));
        }
        Value::Object(map) => match parts.split_first() {
            None => found.push(v),
            Some((key, rest)) => {
                if let Some(child) = map.get(*key) {
                    each(child, rest, found);
                }
            }
        },
        _ => {}
    }
}

pub(super) fn each_mut(
    v: &mut Value,
    parts: &[&str],
    change: &mut dyn FnMut(&mut json::Map) -> Result<(), String>,
) -> Result<(), String> {
    match v {
        Value::Array(members) => members
            .iter_mut()
            .try_for_each(|m| each_mut(m, parts, change)),
        Value::Object(_) if parts.first() == Some(&"**") => {
            each_mut(v, &parts[1..], change)?;
            match v.as_object_mut() {
                Some(map) => map
                    .values_mut()
                    .try_for_each(|child| each_mut(child, parts, change)),
                None => Ok(()),
            }
        }
        Value::Object(map) => match parts.split_first() {
            None => change(map),
            Some((key, rest)) => match map.get_mut(*key) {
                Some(child) => each_mut(child, rest, change),
                None => Ok(()),
            },
        },
        _ => Ok(()),
    }
}

pub(super) fn parts(path: &str) -> Vec<&str> {
    path.split('.').filter(|part| !part.is_empty()).collect()
}

/// The texts at `path` of `v`, an array on the way adding no part.
pub fn texts_at<'v>(v: &'v Value, path: &str) -> Vec<&'v str> {
    let path = parts(path);
    let Some((last, above)) = path.split_last() else {
        return Vec::new();
    };
    let mut holders = Vec::new();
    each(v, above, &mut holders);
    let held = holders.iter().filter_map(|h| h.get(last)?.as_str());
    held.collect()
}

/// Sets the value at `path` below `fields`, making the objects on the way.
pub(super) fn put_at(fields: &mut json::Map, path: &[&str], value: Value) {
    match path {
        [] => {}
        [last] => {
            fields.insert(last.to_string(), value);
        }
        [first, rest @ ..] => {
            let child = fields
                .entry(first.to_string())
                .or_insert_with(|| Value::Object(json::Map::new()));
            if let Some(child) = child.as_object_mut() {
                put_at(child, rest, value);
            }
        }
    }
}

/// Removes and returns the value at `path` below `fields`.
pub(super) fn take_at(fields: &mut json::Map, path: &[&str]) -> Option<Value> {
    match path {
        [] => None,
        [last] => fields.remove(*last),
        [first, rest @ ..] => take_at(fields.get_mut(*first)?.as_object_mut()?, rest),
    }
}

/// True for a text that has the form of a server id: twelve or more digits
/// (Prisma SD-WAN), 24 hex digits (Enterprise DLP), or a UUID. No name was
/// seen to have one of these forms.
pub fn looks_listed(s: &str) -> bool {
    (s.len() >= 12 && s.bytes().all(|b| b.is_ascii_digit()))
        || (s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        || crate::client::is_uuid(s)
}

/// Puts what `path` names in `from` and `to` lacks back into `to`. A
/// member of an array gets it from the member of `from` that is equal to it
/// without that value; one without such a partner stays as it is.
pub(super) fn carry_at(from: &Value, to: &mut Value, path: &[&str]) {
    match (from, to, path) {
        (Value::Array(old), Value::Array(new), _) => {
            for member in new.iter_mut() {
                let partner = old.iter().find(|o| {
                    let mut bare = (*o).clone();
                    remove_at(&mut bare, path);
                    bare == *member
                });
                if let Some(partner) = partner {
                    carry_at(partner, member, path);
                }
            }
        }
        (Value::Object(old), Value::Object(new), [last]) => {
            if let (Some(value), false) = (old.get(*last), new.contains_key(*last)) {
                new.insert(last.to_string(), value.clone());
            }
        }
        (Value::Object(old), Value::Object(new), [first, rest @ ..]) => {
            if let (Some(old), Some(new)) = (old.get(*first), new.get_mut(*first)) {
                carry_at(old, new, rest);
            }
        }
        _ => {}
    }
}

/// Removes what `path` names below `v`; an array on the way adds no part.
pub(super) fn remove_at(v: &mut Value, path: &[&str]) {
    if path.first() == Some(&"**") {
        remove_at(v, &path[1..]);
        match v {
            Value::Object(fields) => fields.values_mut().for_each(|c| remove_at(c, path)),
            Value::Array(members) => members.iter_mut().for_each(|m| remove_at(m, path)),
            _ => {}
        }
        return;
    }
    match (v, path) {
        (Value::Array(members), _) => members.iter_mut().for_each(|m| remove_at(m, path)),
        (Value::Object(fields), [last]) => {
            fields.remove(*last);
        }
        (Value::Object(fields), [first, rest @ ..]) => {
            if let Some(child) = fields.get_mut(*first) {
                remove_at(child, rest);
            }
        }
        _ => {}
    }
}

/// `v` with only the top-level keys in `keys`.
pub(super) fn keep_keys(v: &Value, keys: &[&str]) -> Value {
    match v.as_object() {
        Some(fields) => Value::Object(
            fields
                .iter()
                .filter(|(k, _)| keys.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        None => v.clone(),
    }
}

/// True for a name that may be a path segment: not `.` or `..`, which a
/// URL parser takes as a step in the path.
pub fn is_path_name(name: &str) -> bool {
    !matches!(name.trim(), "." | "..")
}

/// True for an id of the `IdShape::Token` form.
pub fn is_token(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
