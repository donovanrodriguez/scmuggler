use super::*;

/// Why an entry is not converted at all, when converting it would give a
/// rule that matches more traffic or enforces less than the Panorama rule.
pub(super) fn refusal(collection: &str, entry: &Element, fields: &[Field]) -> Option<String> {
    if collection == "decryption-exclusions" {
        let off = entry
            .child("exclude")
            .is_some_and(|e| e.text.trim() == "no");
        return off.then(|| {
            "it is switched off (`exclude no`), and a decryption exclusion of SCM has no such \
             state"
                .to_string()
        });
    }
    if collection == "external-dynamic-lists" {
        let kinds = entry.child("type").map(|t| t.children.as_slice());
        let urls: Vec<&Element> = kinds
            .unwrap_or_default()
            .iter()
            .filter_map(|k| k.child("url"))
            .collect();
        if urls.iter().any(|u| url_has_userinfo(&u.text)) {
            return Some(
                "its URL holds a user name or password, which a snapshot never holds (give \
                 them in the list's authentication)"
                    .to_string(),
            );
        }
        if let Some(param) = urls.iter().find_map(|u| credential_parameter(&u.text)) {
            let which = match param {
                crate::scope::SecretParameter::Named(name) => {
                    format!("the query parameter `{}`", printable(&name))
                }
                crate::scope::SecretParameter::Nameless => {
                    "a query parameter without a name".to_string()
                }
            };
            return Some(format!(
                "its URL has {which}, which looks like a credential, and a snapshot never \
                 holds one"
            ));
        }
        return None;
    }
    if !is_rule_collection(collection) {
        return None;
    }
    if let Some(why) = rule_refusal(entry, fields) {
        return Some(why);
    }
    let security = matches!(collection, "security-rules" | "security-rules-post");
    if !security {
        return None;
    }
    if let Some(missing) = SECURITY_MATCH_FIELDS
        .iter()
        .find(|f| entry.child(f).is_none())
    {
        return Some(format!(
            "it has no `{missing}`, which every Panorama security rule holds, and without it \
             the rule would match other traffic"
        ));
    }
    if let Some(kind) = entry.child("rule-type").map(|t| t.text.trim()) {
        if kind != "universal" {
            return Some(format!(
                "its rule type is `{}`, and an SCM security rule has no rule type, so it would \
                 match as a universal rule",
                printable(kind)
            ));
        }
    }
    if entry.at(&["profile-setting", "profiles"]).is_some() {
        return Some(
            "it names single security profiles, and an SCM rule names only a profile group, so \
             it would lose its profiles (put them into a profile group in Panorama)"
                .to_string(),
        );
    }
    None
}

/// True when a URL has user info (`user:password@`) in its authority,
/// also when it is written with one slash after the scheme or without a
/// scheme (`//user@host`).
pub(super) fn url_has_userinfo(url: &str) -> bool {
    let url = url.trim();
    let scheme = url
        .find(':')
        .filter(|&at| {
            at > 0
                && url[..at]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        })
        .map_or(0, |at| at + 1);
    let rest = url[scheme..].trim_start_matches(['/', '\\']);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    authority.contains('@')
}

/// The first query or fragment parameter of `url` named like a credential
/// (`scope::secret_parameter`).
pub(super) fn credential_parameter(url: &str) -> Option<crate::scope::SecretParameter> {
    crate::scope::secret_parameter(url.trim())
}

/// Children of a rule that no shape maps and that change neither what the
/// rule matches nor what it does: `group-tag` only groups rules in a view,
/// and `description` is text.
pub(super) const HARMLESS_RULE_CHILDREN: &[&str] = &["group-tag", "description"];

/// Member lists of a rule that may be empty: they name no traffic.
pub(super) const EMPTY_RULE_LISTS: &[&str] = &["tag", "profile-setting/group"];

/// The match fields every Panorama security rule holds; PAN-OS commits no
/// rule without one, and a missing one must not become `any`.
pub(super) const SECURITY_MATCH_FIELDS: &[&str] = &[
    "from",
    "to",
    "source",
    "destination",
    "service",
    "application",
];

/// Why a rule is not converted because a child the shape does not map
/// would change what it matches or does. A device `target` that names a
/// firewall or a tag, a negation set to `yes`, and any other child that
/// holds more than `any` members count; an empty child, a negation set to
/// `no`, and a member list of `any` alone mean what a rule without them
/// means.
pub(super) fn is_rule_collection(collection: &str) -> bool {
    crate::client::collection_named(collection).is_some_and(|(_, c)| c.rulebase().is_some())
}

/// Leaves out a field whose element holds only an empty `any` choice
/// (`<dscp-tos><any/></dscp-tos>`), which means what a missing field means.
pub(super) fn drop_any_choices(object: &mut json::Map, source: &Element, fields: &[Field]) {
    for field in fields {
        let any_only = source.child(&field.xml).is_some_and(|e| {
            !e.children.is_empty()
                && e.children
                    .iter()
                    .all(|c| c.name == "any" && c.children.is_empty() && c.text.trim().is_empty())
        });
        if any_only && matches!(object.get(&field.key), Some(Value::Object(o)) if o.is_empty()) {
            object.remove(&field.key);
        }
    }
}

/// The first path a rule item left out or could not read inside a field
/// its shape maps. A child no field maps was judged by `rule_refusal`, so
/// what it left out is no reason to refuse the rule.
pub(super) fn unread_rule_field(trouble: &[String], fields: &[Field]) -> Option<String> {
    trouble
        .iter()
        .find(|path| {
            let top = path.split('/').next().unwrap_or_default();
            fields.iter().any(|f| f.xml == top)
        })
        .cloned()
}

/// True for an element whose every leaf holds `no` or nothing. A `member`
/// is a name and never such a leaf, also when the name is `no`.
pub(super) fn only_no(e: &Element) -> bool {
    let text = e.text.trim();
    if e.name == "member" {
        return false;
    }
    match e.children.is_empty() {
        true => text.is_empty() || text == "no",
        false => text.is_empty() && e.children.iter().all(only_no),
    }
}

/// True for a `target` that names no firewall: nothing but an empty
/// `devices`, an empty `tags`, and `negate` set to `no`.
pub(super) fn targets_every_firewall(target: &Element) -> bool {
    let empty = |e: &Element| e.children.is_empty() && e.text.trim().is_empty();
    target.text.trim().is_empty()
        && target.children.iter().all(|c| match c.name.as_str() {
            "devices" | "tags" => empty(c),
            "negate" => c.children.is_empty() && c.text.trim() == "no",
            _ => false,
        })
}

pub(super) fn rule_refusal(entry: &Element, fields: &[Field]) -> Option<String> {
    let targets: Vec<&Element> = entry
        .children
        .iter()
        .filter(|c| c.name == "target")
        .collect();
    if targets.len() > 1 || targets.iter().any(|t| !targets_every_firewall(t)) {
        return Some(
            "its target limits it to some firewalls (or to every firewall but some), and \
             scmuggler writes no rule for named firewalls, so it would apply to every \
             firewall of its folder"
                .to_string(),
        );
    }
    for child in &entry.children {
        let name = child.name.as_str();
        if name == "target"
            || HARMLESS_RULE_CHILDREN.contains(&name)
            || fields.iter().any(|f| f.xml == name)
        {
            continue;
        }
        let any = !child.children.is_empty()
            && child.text.trim().is_empty()
            && child
                .children
                .iter()
                .all(|m| m.name == "member" && m.children.is_empty() && m.text.trim() == "any");
        if only_no(child) || any {
            continue;
        }
        return Some(format!(
            "it has `{}`, which the SCM rule has no field for, and without it the rule would \
             match other traffic or act otherwise",
            printable(name)
        ));
    }
    None
}
