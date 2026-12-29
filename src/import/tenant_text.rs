use super::*;

/// `body` of a tenant-level write with every value at a secret path in a
/// form that is printed masked, a number or a flag included.
pub(super) fn covered(at: &Target, body: &Value) -> Value {
    let tenant = at.tenant.as_ref();
    let c = tenant.and_then(|t| scope::api(t.api)?.collection(at.collection));
    match c {
        Some(c) => snapshot::disguised(body, c.secret.paths),
        None => body.clone(),
    }
}

/// The hosts of the URLs that `v` holds at a `not_given` path: they are
/// hidden like secrets, and where they point decides what a write does.
pub(super) fn hosts_at(c: &TenantCollection, v: &Value) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    snapshot::each_secret_mut(&mut v.clone(), c.secret.not_given, &[], &mut |_, value| {
        if let Some(url) = snapshot::plain_text(value) {
            hosts.extend(hosts_of(&url));
        }
        None
    });
    // Any URL in the plain form is hidden, whoever wrote it there.
    c.each_secret_url(&mut v.clone(), &mut |url| {
        if let Some(url) = snapshot::plain_text(&Value::from(url)) {
            hosts.extend(hosts_of(&url));
        }
        None
    });
    hosts
}

/// What `hosts_at` gives for a URL whose host cannot be named. It holds
/// a space, so it is no host.
pub(super) const NO_HOST: &str = "no host";

/// What a note names as the host of `url`: every reading of its host, or
/// a text that says that none can be named. Never a part of the user info.
fn hosts_of(url: &str) -> Vec<String> {
    match scope::url_hosts(url).as_slice() {
        [] => vec![NO_HOST.to_string()],
        hosts => hosts.iter().map(|host| host.to_string()).collect(),
    }
}

/// The note for a list of names that differs in a locked object.
pub(super) fn frozen_note(label: &str, field: &str, to: &str) -> String {
    format!(
        "{label}: its `{field}` differ in a predefined {}, which scmuggler never attaches or \
         detaches; that part is left as it is",
        to.trim_end_matches('s')
    )
}

pub(super) fn label_of(api: &TenantApi, c: &TenantCollection, name: &str) -> String {
    format!(
        "{}/{}",
        diff::tenant_subject(api.name, Some(c.name)),
        printable(&shortened(name))
    )
}

/// How many characters of a tenant-level object's name a plan or progress
/// line shows.
pub(super) const LABEL_CHARS: usize = 80;

/// The name of a tenant-level object as a line shows it. The name of a
/// red teaming prompt is its whole text, so a name longer than
/// `LABEL_CHARS` characters is cut there and ends in three dots; the part
/// in parentheses that `TenantCollection::key_of` adds stays. Only the
/// label is cut: the object is still keyed by its whole name.
pub(super) fn shortened(name: &str) -> String {
    let (text, also) = match name.rfind(" (") {
        Some(at) if name.ends_with(')') => name.split_at(at),
        _ => (name, ""),
    };
    match text.char_indices().nth(LABEL_CHARS) {
        Some((cut, _)) => format!("{}...{also}", &text[..cut]),
        None => name.to_string(),
    }
}

pub(super) fn by_name_note(label: &str, c: &TenantCollection) -> String {
    format!(
        "{label}: the tenant or the snapshot holds more than one object of a name this request \
         gives, and a request for {} names it by that name alone; not planned (give each a name \
         of its own, or change it by hand)",
        a(c.noun)
    )
}

/// The note for an object whose name a request cannot carry.
pub(super) fn unaddressable(label: &str, c: &TenantCollection) -> String {
    format!(
        "{label}: its name cannot address {} in a request (it is empty, or `.` or `..`, \
         which a path cannot hold); not planned",
        a(c.noun)
    )
}

/// `noun` with its indefinite article.
pub(super) fn a(noun: &str) -> String {
    let vowel = noun
        .chars()
        .next()
        .is_some_and(|first| "aeiouAEIOU".contains(first));
    match vowel {
        true => format!("an {noun}"),
        false => format!("a {noun}"),
    }
}

/// The reason a note gives for a write a collection never takes, as a
/// clause that starts with ` (`, or nothing.
pub(super) fn because(c: &TenantCollection) -> String {
    match c.allow.reason {
        "" => String::new(),
        reason => format!(" ({reason})"),
    }
}
