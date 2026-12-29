/// The hosts a URL can point at, without its user info, for a plan line.
/// One host for a URL that reads one way. Two for a backslash in the
/// authority, which parsers that follow the URL standard of browsers take
/// for the end of the host and others do not. None when no host can be
/// named without doubt: an `@` behind the authority (a password with `/`,
/// `?`, or `#` would end the authority early and put the user info in the
/// place of the host), a `:` that starts no port, or no host at all. The
/// scheme is taken off as `has_user_info` does it.
pub fn url_hosts(url: &str) -> Vec<&str> {
    let rest = after_scheme(url).trim_start_matches('/');
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, behind) = rest.split_at(end);
    if behind.contains('@') {
        return Vec::new();
    }
    fn host_of(part: &str) -> &str {
        part.rsplit('@').next().unwrap_or_default()
    }
    let mut hosts = Vec::new();
    if let Some((before, _)) = authority.split_once('\\') {
        hosts.push(host_of(before));
    }
    hosts.push(host_of(authority));
    match hosts.iter().all(|host| is_plain_host(host)) {
        true => hosts,
        false => Vec::new(),
    }
}

/// True for a host with nothing of a credential in it: not empty, no
/// backslash, and a `:` only in front of a port or inside the brackets of
/// an IPv6 address.
fn is_plain_host(host: &str) -> bool {
    let port = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let name = match host.strip_prefix('[').and_then(|h| h.split_once(']')) {
        Some((_, "")) => return !host.contains('\\'),
        Some((_, behind)) => {
            return !host.contains('\\') && behind.strip_prefix(':').is_some_and(port)
        }
        None => match host.rsplit_once(':') {
            Some((name, p)) if port(p) => name,
            Some(_) => return false,
            None => host,
        },
    };
    !name.is_empty() && !name.contains([':', '\\'])
}

/// A URL without its scheme: a scheme followed by a slash (`https://`,
/// `https:/`) is taken off, and anything else is left as it is.
fn after_scheme(url: &str) -> &str {
    url.split_once(':')
        .filter(|(scheme, rest)| {
            let mut chars = scheme.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                && rest.starts_with('/')
        })
        .map_or(url, |(_, rest)| rest)
}

/// True for a URL whose authority holds user info (`user:password@`).
/// A scheme followed by any number of slashes (`https://`, `https:/`) and
/// a scheme-relative `//` are taken off before the authority is read.
pub fn has_user_info(url: &str) -> bool {
    let scheme = after_scheme(url);
    let rest = scheme.trim_start_matches('/');
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.contains('@')
}

/// Words that, anywhere in the name of a query parameter (percent-decoded
/// and in lower case), say that its value is a credential.
const STRONG_SECRET_WORDS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "apikey",
    "accesskey",
    "privatekey",
    "authkey",
    "signature",
    "sessionid",
    "authorization",
    "jwt",
    "bearer",
    "passcode",
    "sessid",
];

/// Words that say the same only as a whole part of the name, split at
/// every character that is no ASCII letter or digit and before an upper
/// case letter that follows a lower case letter or a digit.
const WEAK_SECRET_WORDS: &[&str] = &["key", "sig", "auth", "pwd", "pass", "pw", "sid"];

/// A query or fragment parameter of a URL that looks like a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretParameter {
    /// A `name=value` pair; the percent-decoded name.
    Named(String),
    /// A query part without `=`, which may be the credential itself.
    Nameless,
}

/// True for a parameter name that says its value is a credential: one of
/// `STRONG_SECRET_WORDS` anywhere in it, or one of `WEAK_SECRET_WORDS` as
/// a whole part.
pub fn is_credential_name(name: &str) -> bool {
    let decoded = percent_decode(name);
    let lower = decoded.to_ascii_lowercase();
    if STRONG_SECRET_WORDS.iter().any(|w| lower.contains(w)) {
        return true;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut previous: Option<char> = None;
    for c in decoded.chars() {
        if !c.is_ascii_alphanumeric() {
            parts.push(std::mem::take(&mut current));
        } else {
            let boundary = c.is_ascii_uppercase()
                && previous.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit());
            if boundary {
                parts.push(std::mem::take(&mut current));
            }
            current.push(c.to_ascii_lowercase());
        }
        previous = Some(c);
    }
    parts.push(current);
    parts
        .iter()
        .any(|p| WEAK_SECRET_WORDS.contains(&p.as_str()))
}

/// The first parameter of the query, the fragment, or the path of `url`
/// whose name is a credential name (`is_credential_name`). In the fragment
/// only `name=value` parts count, so a route (`#/auth/login`) or an anchor
/// (`#key-features`) is none, and in the path only the named parameters of
/// a segment (`/list.txt;jsessionid=...`).
pub fn secret_parameter(url: &str) -> Option<SecretParameter> {
    let (before, fragment) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let (path, query) = match before.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before, None),
    };
    let in_path = path
        .split('/')
        .flat_map(|segment| segment.split(';').skip(1))
        .filter_map(|p| p.split_once('=').map(|(name, _)| name))
        .find(|name| is_credential_name(name));
    if let Some(name) = in_path {
        return Some(SecretParameter::Named(percent_decode(name)));
    }
    let pairs = |text: Option<&str>, in_fragment: bool| -> Vec<(String, bool)> {
        text.map(|t| {
            t.split(['&', ';'])
                .map(|p| (p.to_string(), in_fragment))
                .collect()
        })
        .unwrap_or_default()
    };
    pairs(query, false)
        .into_iter()
        .chain(pairs(fragment, true))
        .find_map(|(pair, in_fragment)| match pair.split_once('=') {
            Some((name, _)) => {
                is_credential_name(name).then(|| SecretParameter::Named(percent_decode(name)))
            }
            None if in_fragment => None,
            None => is_credential_name(&pair).then_some(SecretParameter::Nameless),
        })
}

/// `text` with every `%XX` escape and every IIS `%uXXXX` escape decoded and
/// `+` read as a space; an escape that is no valid hex stays as it is, and
/// bytes that are no UTF-8 are replaced.
pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        let wide = (bytes[i] == b'%' && matches!(bytes.get(i + 1), Some(b'u' | b'U')))
            .then(|| text.get(i + 2..i + 6))
            .flatten()
            .and_then(|h| u32::from_str_radix(h, 16).ok());
        if let Some(code) = wide {
            let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            i += 6;
            continue;
        }
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// True for a URL whose query or fragment has a parameter named like a
/// credential (`secret_parameter`).
pub fn has_query_secret(url: &str) -> bool {
    secret_parameter(url).is_some()
}

/// True for a URL a `secret_urls` field hides: one with user info or with
/// a credential in its query.
pub fn is_secret_url(url: &str) -> bool {
    has_user_info(url) || has_query_secret(url)
}
