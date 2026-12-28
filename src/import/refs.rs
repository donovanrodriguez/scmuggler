use super::*;

/// `tag` names tags in every collection that has such an array of strings.
pub(super) static TAG: Reference = Reference {
    field: "tag",
    to: &["tags"],
    peer: false,
    deferrable: false,
    unchecked: false,
    words: &[],
};

/// A string value that starts with `$` is the name of a variable (seen
/// live: an address with `fqdn: $name` is accepted when the variable
/// exists, refused as an invalid reference when it does not, and the delete
/// of a variable in use is refused). Any field of any object can hold one.
pub(super) static VARIABLE: Reference = Reference {
    field: "a value that starts with `$`",
    to: &["variables"],
    peer: false,
    deferrable: false,
    unchecked: false,
    words: &[],
};

/// The collection whose objects `VARIABLE` names.
pub(super) const VARIABLES: &str = "variables";

/// Every string in `value` that can be the name of a variable. The top
/// level `name`, `folder`, and `snippet` of an object say what and where
/// it is and are left out.
pub(super) fn variables_in<'v>(value: &'v Value, top: bool, found: &mut Vec<&'v str>) {
    match value {
        Value::String(s) if s.len() > 1 && s.starts_with('$') => found.push(s),
        Value::Array(members) => {
            for member in members {
                variables_in(member, false, found);
            }
        }
        Value::Object(fields) => {
            let own = |key: &str| top && matches!(key, "name" | "folder" | "snippet");
            for (_, child) in fields.iter().filter(|(key, _)| !own(key)) {
                variables_in(child, false, found);
            }
        }
        _ => {}
    }
}

/// The strings at `path` in `value`: the keys from the object down, joined
/// with `.`, where an array on the way adds no part. The value there is a
/// string or an array of strings; anything else gives nothing.
pub(super) fn strings_at<'v>(value: &'v Value, path: &str, found: &mut Vec<&'v str>) {
    let (key, rest) = match path.split_once('.') {
        Some((key, rest)) => (key, Some(rest)),
        None => (path, None),
    };
    match value {
        Value::Array(members) => {
            for member in members {
                strings_at(member, path, found);
            }
        }
        Value::Object(_) => match (value.get(key), rest) {
            (Some(Value::String(s)), None) => found.push(s),
            (Some(Value::Array(members)), None) => {
                found.extend(members.iter().filter_map(Value::as_str));
            }
            (Some(child), Some(rest)) => strings_at(child, rest, found),
            _ => {}
        },
        _ => {}
    }
}

/// The names `value`, an object of `collection`, refers to, each with the
/// reference that holds it: the collection's own `refs` and `tag`.
pub(crate) fn references<'v>(
    collection: &str,
    value: &'v Value,
) -> Vec<(&'static Reference, &'v str)> {
    let own: &'static [Reference] = match client::collection_named(collection) {
        Some((_, c)) => c.refs,
        None => &[],
    };
    let mut found = Vec::new();
    for reference in own.iter().chain([&TAG]) {
        let mut names = Vec::new();
        strings_at(value, reference.field, &mut names);
        found.extend(names.into_iter().map(|name| (reference, name)));
    }
    // What a variable's own value names is not known, so it is not followed.
    if collection != VARIABLES {
        let mut names = Vec::new();
        variables_in(value, true, &mut names);
        names.sort_unstable();
        names.dedup();
        found.extend(names.into_iter().map(|name| (&VARIABLE, name)));
    }
    found
}

/// Takes out of `value` the entries at `path` that name one of `names`.
/// An entry is the innermost array member on the path (the static route
/// that holds a next hop), a member of the array of names the path ends in,
/// or, on a path without an array, the field itself. A key whose array
/// loses its last member is removed with it.
pub(super) fn without_entries(value: &mut Value, path: &str, names: &BTreeSet<&str>) {
    // True when `value` is, or is inside, the entry to take out and no
    // array on the way has taken it out yet.
    fn walk(value: &mut Value, path: &str, names: &BTreeSet<&str>) -> bool {
        let (key, rest) = match path.split_once('.') {
            Some((key, rest)) => (key, Some(rest)),
            None => (path, None),
        };
        let Some(fields) = value.as_object_mut() else {
            return false;
        };
        let emptied = match (fields.get_mut(key), rest) {
            (Some(Value::String(s)), None) => return names.contains(s.as_str()),
            (Some(Value::Array(members)), rest) => {
                let before = members.len();
                match rest {
                    None => members.retain(|m| !m.as_str().is_some_and(|s| names.contains(s))),
                    Some(rest) => members.retain_mut(|m| !walk(m, rest, names)),
                }
                before > 0 && members.is_empty()
            }
            (Some(child), Some(rest)) => return walk(child, rest, names),
            _ => return false,
        };
        if emptied {
            fields.remove(key);
        }
        false
    }
    if walk(value, path, names) {
        let mut at = value;
        let mut parts = path.split('.').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                if let Some(fields) = at.as_object_mut() {
                    fields.remove(part);
                }
                return;
            }
            match at.get_mut(part) {
                Some(next) => at = next,
                None => return,
            }
        }
    }
}
