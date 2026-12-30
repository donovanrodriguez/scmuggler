use crate::json::{self, Value};
use std::collections::BTreeMap;

/// How the config API lists a secret it stores encrypted. Seen live on
/// 2026-12-23: a create and a PUT that carry this form store it unchanged.
pub const STORED_SECRET_PREFIX: &str = "-AQ==";

/// True for a string in the stored form of a secret: the prefix and then
/// base64 text. No other form at a secret path of a folder or snippet
/// object is ever sent.
pub fn is_stored_secret(v: &Value) -> bool {
    v.as_str()
        .and_then(|s| s.strip_prefix(STORED_SECRET_PREFIX))
        .is_some_and(|rest| {
            rest.len() >= 28
                && rest.len() <= 4096
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        })
}

/// The length of the password hash at the start of `text`, or `None`: a
/// `$`, a scheme of one to three letters or digits, a `$`, and then at
/// least 20 more characters of a crypt string, 30 to 512 characters in
/// all. The config API answers a local user by id with such a hash
/// (seen live on 2026-12-23, 55 characters).
const HASH_MAX: usize = 512;

fn is_crypt_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'$' | b'=' | b',')
}

fn hash_run(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let run = bytes.iter().take_while(|b| is_crypt_byte(**b)).count();
    hash_in_run(bytes, run)
}

/// As `hash_run`, for `bytes` whose first `run` bytes are crypt characters
/// and whose next byte is none, so a caller that walks a long text counts
/// each run once.
fn hash_in_run(bytes: &[u8], run: usize) -> Option<usize> {
    if bytes.first() != Some(&b'$') {
        return None;
    }
    let scheme = bytes[1..]
        .iter()
        .take(4)
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    if !(1..=3).contains(&scheme) || bytes.get(1 + scheme) != Some(&b'$') {
        return None;
    }
    let rest = run.checked_sub(2 + scheme)?;
    (rest >= 20 && (30..=HASH_MAX).contains(&run)).then_some(run)
}

/// True for a string that is a password hash and nothing else. A snapshot
/// keeps one at a secret path, nothing prints it, and no write sends it,
/// because the API would hash it again (seen live for a local user).
pub fn is_password_hash(v: &Value) -> bool {
    v.as_str().is_some_and(|s| hash_run(s) == Some(s.len()))
}

/// How a PEM block of a private key begins and ends. The certificate
/// export of the config API answers a key as an `ENCRYPTED PRIVATE KEY`
/// block (seen live on 2026-12-24).
const KEY_BEGIN: &str = "-----BEGIN ";
const KEY_LABEL: &str = "PRIVATE KEY-----";
const KEY_END: &str = "-----END ";
/// How the base64 of a PEM text begins (`-----BEGIN`), which is how an
/// import request carries a certificate and its key. A server answer that
/// echoes such a request, whole or cut short, shows none of it.
const KEY_BASE64: &str = "LS0tLS1CRUdJTi";

/// Where the PEM private key block that starts at the beginning of `text`
/// ends: `-----BEGIN <words> PRIVATE KEY-----` up to the dashes that close
/// its `-----END` line, or the whole text when it has no end line.
fn key_block(text: &str) -> Option<usize> {
    let rest = text.strip_prefix(KEY_BEGIN)?;
    // The words before `PRIVATE KEY` are upper-case letters and spaces, at
    // most 32 of them, so the search is bounded.
    let words = rest
        .bytes()
        .take(48)
        .take_while(|b| b.is_ascii_uppercase() || *b == b' ')
        .count();
    let label = rest[..words].find("PRIVATE KEY").filter(|at| *at <= 32)?;
    if !rest[label..].starts_with(KEY_LABEL) {
        return None;
    }
    let body = KEY_BEGIN.len() + label + KEY_LABEL.len();
    let Some(end) = text[body..].find(KEY_END) else {
        return Some(text.len());
    };
    let closing = body + end + KEY_END.len();
    Some(match text[closing..].find("-----") {
        Some(dashes) => closing + dashes + 5,
        None => text.len(),
    })
}

/// The first PEM private key block in `text`, as the certificate export
/// answers it after the certificate.
pub fn key_block_in(text: &str) -> Option<&str> {
    let mut from = 0;
    while let Some(at) = text[from..].find(KEY_BEGIN) {
        let start = from + at;
        if let Some(run) = key_block(&text[start..]) {
            return Some(&text[start..start + run]);
        }
        from = start + KEY_BEGIN.len();
    }
    None
}

/// True for a string that is one PEM private key block, at most 64 KiB.
/// A snapshot keeps the encrypted key of a certificate in this form.
pub fn is_key_block(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        let s = s.trim();
        s.len() <= 65_536 && key_block(s) == Some(s.len())
    })
}

/// How a passphrase that scmuggler made for a private key begins, so that
/// it is found and masked like every other secret.
pub const PASSPHRASE_PREFIX: &str = "scmk1-";
// The certificate import takes a passphrase of at most 31 characters
// (seen live on 2026-12-24: HTTP 400 for 32), so this is 30 in all.
const PASSPHRASE_HEX: usize = 24;

fn passphrase_run(text: &str) -> Option<usize> {
    made_run(text, PASSPHRASE_PREFIX, PASSPHRASE_HEX)
}

/// The length of a secret scmuggler made at the start of `text`: `prefix`
/// and then `hex` lower-case hex digits.
fn made_run(text: &str, prefix: &str, hex: usize) -> Option<usize> {
    let rest = text.strip_prefix(prefix)?.as_bytes();
    let found = rest
        .iter()
        .take(hex)
        .take_while(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        .count();
    (found == hex).then_some(prefix.len() + hex)
}

/// How a password that scmuggler made for a new object begins (a local
/// user an import creates: the API never gives the old password out).
pub const PASSWORD_PREFIX: &str = "scmp1-";
const PASSWORD_HEX: usize = 32;

/// A new password from 16 random bytes, 38 characters.
pub fn new_password(random: &[u8; 16]) -> String {
    format!("{PASSWORD_PREFIX}{}", crate::sha256::hex(random))
}

/// True for a password in the form `new_password` makes.
pub fn is_new_password(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| made_run(s, PASSWORD_PREFIX, PASSWORD_HEX) == Some(s.len()))
}

/// True for a passphrase in the form `key_passphrase` makes.
pub fn is_key_passphrase(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| passphrase_run(s) == Some(s.len()))
}

/// True for a string that holds a PEM private key block anywhere, such as
/// a certificate followed by its key. Such a text is masked when it is
/// printed and is never handed out by a side that keeps no secrets.
pub fn holds_key_block(v: &Value) -> bool {
    v.as_str().is_some_and(|s| key_block_in(s).is_some())
}

/// What is masked wherever an object is printed: a kept secret, or a text
/// with a private key inside.
fn is_printed_masked(v: &Value) -> bool {
    is_kept_secret(v) || holds_key_block(v) || is_new_password(v) || supplied_text(v).is_some()
}

/// What a side that keeps no secrets never hands out, and what only a
/// client that was told to may send: a sendable secret, or a text with a
/// private key inside.
fn is_guarded(v: &Value) -> bool {
    is_sendable_secret(v) || holds_key_block(v) || supplied_text(v).is_some()
}

/// A passphrase for an exported private key, from 12 random bytes.
pub fn key_passphrase(random: &[u8; 12]) -> String {
    format!("{PASSPHRASE_PREFIX}{}", crate::sha256::hex(random))
}

/// How a secret begins that the user gave during this run (the passphrase
/// of a key file): the prefix and the hex of its bytes. No snapshot file
/// is read with it; it exists so that such a text is masked like every
/// other secret and can be told from a text of the snapshot.
pub const SUPPLIED_PREFIX: &str = "scms1-";

/// `text` in the form of a secret the user gave during this run.
pub fn supplied(text: &str) -> String {
    format!("{SUPPLIED_PREFIX}{}", crate::sha256::hex(text.as_bytes()))
}

/// The text of a secret in the form `supplied` makes, or `None`.
pub fn supplied_text(v: &Value) -> Option<String> {
    unhexed(v, SUPPLIED_PREFIX)
}

/// How a secret begins that a snapshot holds as plain text: the prefix
/// and the hex of its bytes. `convert` writes it for a secret a Panorama
/// config held under the default master key (`mkey::decrypt`). It is kept,
/// masked, and guarded like the stored form, only ever at a secret path,
/// and a request carries the text itself (`decode_plain`).
pub const PLAIN_PREFIX: &str = "scmx1-";

/// `text` in the plain form.
pub fn plain(text: &str) -> String {
    format!("{PLAIN_PREFIX}{}", crate::sha256::hex(text.as_bytes()))
}

/// The text of a secret in the plain form, or `None`.
pub fn plain_text(v: &Value) -> Option<String> {
    // The bare prefix is the empty text.
    match v.as_str() == Some(PLAIN_PREFIX) {
        true => Some(String::new()),
        false => unhexed(v, PLAIN_PREFIX),
    }
}

/// True when `v` holds a string in the plain form anywhere but at a
/// `secrets` path, where no write may carry one.
pub fn plain_outside_secrets(v: &Value, secrets: &[&str]) -> bool {
    fn any_plain(v: &Value) -> bool {
        match v {
            Value::String(_) => plain_text(v).is_some(),
            Value::Array(members) => members.iter().any(any_plain),
            Value::Object(map) => map.values().any(any_plain),
            _ => false,
        }
    }
    let mut rest = v.clone();
    hide_secret_values(&mut rest, secrets);
    any_plain(&rest)
}

/// The parts of a URL that are a credential by themselves: its user info,
/// the password in it, and the value of each query parameter that
/// `scope::is_credential_name` takes for one. A server can name one of
/// them in an answer without the whole URL.
pub fn url_secrets(url: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let Some((_, rest)) = url.split_once("://") else {
        return parts;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if let Some((info, _)) = rest[..end].rsplit_once('@') {
        parts.push(info.to_string());
        parts.extend(
            info.split_once(':')
                .map(|(_, password)| password.to_string()),
        );
    }
    let query = rest.split_once('?').map_or("", |(_, q)| q);
    for pair in query.split(['&', '#', ';']) {
        if let Some((name, value)) = pair.split_once('=') {
            if crate::scope::is_credential_name(name) {
                parts.push(value.to_string());
            }
        }
    }
    parts.retain(|p| !p.is_empty());
    parts
}

/// The texts of `body` to hide in a server's answer to the request that
/// carried it, by the registry paths `secrets` and not by key names: every
/// text at a path that holds a real secret, whatever its length, and a
/// text of eight or more characters at a path of `listed`, the paths the
/// registry says the API lists as plain text (a header or parameter value,
/// a URL format, an app setting, a URL), where a short value such as `no`
/// is no secret and hiding it would hide most of an error text. The
/// credential parts of a URL are hidden by themselves too.
pub fn secrets_to_hide(body: &Value, secrets: &[&str], listed: &[&str]) -> Vec<String> {
    let mut hidden = Vec::new();
    for pattern in secrets {
        let listed = listed.contains(pattern);
        let mut placed = Vec::new();
        strings_at_secrets(body, &[pattern], &mut placed);
        for text in placed {
            hidden.extend(url_secrets(&text));
            if !text.is_empty() && (!listed || text.len() >= 8) {
                hidden.push(text);
            }
        }
    }
    hidden
}

/// The secrets of `v` in the plain form that are URLs, each with its place
/// as `each_secret_mut` names it: a plan prints such a URL as a secret, and
/// where it points decides what the object does. Every text at an `@url`
/// path counts, and a text with a scheme at any other secret path.
pub fn hidden_urls(v: &Value, secrets: &[&str]) -> BTreeMap<String, String> {
    let mut urls = BTreeMap::new();
    // One walk for the `@url` paths and one for the others, whatever the
    // number of paths.
    let (always, by_scheme): (Vec<&str>, Vec<&str>) =
        secrets.iter().partition(|p| p.ends_with(URL_SUFFIX));
    for (patterns, always) in [(always, true), (by_scheme, false)] {
        if patterns.is_empty() {
            continue;
        }
        each_secret_mut(&mut v.clone(), &patterns, &[], &mut |place, value| {
            if let Some(url) = plain_text(value) {
                if always || url.contains("://") {
                    urls.insert(place.to_string(), url);
                }
            }
            None
        });
    }
    urls
}

/// True when `new` holds a secret a request can carry at every secret
/// place where `old` holds one that no request can carry, so that a write
/// of `new` over `old` removes none of them. `blocked` says whether an
/// object still holds a secret no request can carry.
pub fn carries_secrets_of(
    old: &Value,
    new: &Value,
    secrets: &[&str],
    blocked: &dyn Fn(&Value) -> bool,
) -> bool {
    let mut carried = BTreeMap::new();
    each_secret_mut(&mut new.clone(), secrets, &[], &mut |place, value| {
        if is_sendable_secret(value) {
            carried.insert(place.to_string(), value.clone());
        }
        None
    });
    if carried.is_empty() {
        return false;
    }
    let mut covered = old.clone();
    each_secret_mut(&mut covered, secrets, &[], &mut |place, _| {
        carried.get(place).cloned()
    });
    !blocked(&covered)
}

/// Key names that mark a value as a secret whatever its length, for
/// hiding what a request carried in a server's answer.
pub const SECRET_KEY_WORDS: [&str; 6] = ["secret", "pass", "psk", "community", "credential", "key"];

/// Puts the text in place of every string of `v` in the plain form, as a
/// request carries it, and adds to `texts` each text to hide in the
/// server's answer: any text under a key named like a secret, and a text
/// of eight or more characters under any other key. A short value of
/// another field (`no`, `1`: an app setting, a parameter) is no secret,
/// and hiding it would hide most of an error text.
pub fn decode_plain(v: &mut Value, texts: &mut Vec<String>) {
    fn walk(v: &mut Value, named: bool, texts: &mut Vec<String>) {
        match v {
            Value::String(_) => {
                if let Some(text) = plain_text(v) {
                    texts.extend(url_secrets(&text));
                    if named || text.len() >= 8 {
                        texts.push(text.clone());
                    }
                    *v = Value::from(text);
                }
            }
            Value::Array(members) => members.iter_mut().for_each(|m| walk(m, named, texts)),
            Value::Object(map) => {
                for (key, inner) in map.iter_mut() {
                    let lower = key.to_lowercase();
                    let secret = SECRET_KEY_WORDS.iter().any(|word| lower.contains(word));
                    walk(inner, named || secret, texts);
                }
            }
            _ => {}
        }
    }
    walk(v, false, texts);
}

fn unhexed(v: &Value, prefix: &str) -> Option<String> {
    let hex = v.as_str()?.strip_prefix(prefix)?.as_bytes();
    if hex.is_empty() || hex.len() % 2 != 0 {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let bytes: Option<Vec<u8>> = hex
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? * 16 + digit(pair[1])?))
        .collect();
    String::from_utf8(bytes?).ok()
}

/// True for a secret a write may carry as the snapshot holds it: the
/// stored form, the encrypted private key of a certificate, or the
/// passphrase scmuggler made for one.
pub fn is_sendable_secret(v: &Value) -> bool {
    is_stored_secret(v) || is_key_block(v) || is_key_passphrase(v) || plain_text(v).is_some()
}

/// True for a secret a converted snapshot may hold: what `convert` writes,
/// which is never the stored form, because a `-AQ==` text of a Panorama
/// config is not a secret SCM stored.
pub fn is_converted_secret(v: &Value) -> bool {
    is_key_block(v) || is_key_passphrase(v) || plain_text(v).is_some()
}

/// True for a value a snapshot keeps at a secret path of a folder or
/// snippet object: a sendable secret, or a password hash.
pub fn is_kept_secret(v: &Value) -> bool {
    is_sendable_secret(v) || is_password_hash(v)
}

/// What a snapshot holds in place of a secret (`Collection::secrets`). The
/// text is the same whatever the server sent, so a snapshot never holds a
/// password, a key, or the hashed or encrypted form of one.
pub const SECRET_PLACEHOLDER: &str = "<secret not exported>";

/// True when the object keys `path` match the dotted `pattern`, in which a
/// part `*` stands for any one key.
pub(super) fn path_matches(pattern: &str, path: &[&str]) -> bool {
    let mut parts = pattern.split('.');
    let mut keys = path.iter();
    loop {
        match (parts.next(), keys.next()) {
            (None, None) => return true,
            (Some(part), Some(key)) if part == "*" || part == *key => {}
            _ => return false,
        }
    }
}

/// True when `pattern` names the place `path` inside an object whose `name`
/// is `owner`. A pattern is a path as for `path_matches`.
///
/// It may end in `@!word,word`, for a list of name and value pairs in which
/// only some names are known to hold no secret. The last part of the path
/// is then the value key of an entry, and the part before it is the list.
/// Every value of an entry counts, except the value of an entry whose
/// `name` is exactly one of the words, and except a `name` that is a
/// string. So an entry with another name, an entry without a string name,
/// any other key of an entry, and an entry that is a map of setting names
/// to values are all hidden.
///
/// It may instead end in `@url`: the place holds a secret only when a
/// string at or below it is a URL with user info or a credential parameter
/// (`scope::is_secret_url`), or the placeholder (`secret_here`).
pub(super) fn secret_at(pattern: &str, path: &[&str], owner: Option<&str>) -> bool {
    if let Some(plain) = pattern.strip_suffix(URL_SUFFIX) {
        return path_matches(plain, path);
    }
    let Some((plain, allowed)) = pattern.split_once("@!") else {
        return path_matches(pattern, path);
    };
    let (Some((list, value_key)), Some((key, above))) = (plain.rsplit_once('.'), path.split_last())
    else {
        return false;
    };
    if !path_matches(list, above) {
        return false;
    }
    if *key == "name" {
        return owner.is_none();
    }
    if *key != value_key {
        return true;
    }
    !owner.is_some_and(|name| allowed.split(',').any(|word| word == name))
}

const URL_SUFFIX: &str = "@url";

/// `secret_at` with the value at the place, for the `@url` form: the place
/// holds a secret when any string at or below it (a list member, a value
/// of a nested object) is the placeholder or a secret URL.
fn secret_here(pattern: &str, path: &[&str], owner: Option<&str>, v: &Value) -> bool {
    fn holds_secret_url(v: &Value) -> bool {
        match v {
            // A URL an export kept is in the plain form.
            Value::String(url) => {
                url == SECRET_PLACEHOLDER
                    || crate::scope::is_secret_url(url)
                    || plain_text(v).is_some()
            }
            Value::Array(members) => members.iter().any(holds_secret_url),
            Value::Object(map) => map.values().any(holds_secret_url),
            _ => false,
        }
    }
    secret_at(pattern, path, owner) && (!pattern.ends_with(URL_SUFFIX) || holds_secret_url(v))
}

fn name_of(map: &json::Map) -> Option<String> {
    map.get("name").and_then(Value::as_str).map(str::to_string)
}

/// Replaces every value at a `secrets` path with `SECRET_PLACEHOLDER`.
/// Paths are written as for `sort_sets`, with the `@!` form of `secret_at`.
/// The whole value goes, whatever its type, and when the value is an array
/// each member is replaced, so the number of entries stays visible. A
/// `null` stays, because it is no secret.
fn hide_secrets<'a>(v: &'a mut Value, path: &mut Vec<&'a str>, secrets: &[&str]) {
    hide_below(v, path, secrets, None, None);
}

pub(super) fn hide_below<'a>(
    v: &'a mut Value,
    path: &mut Vec<&'a str>,
    secrets: &[&str],
    owner: Option<&str>,
    keep: Option<&dyn Fn(&Value) -> bool>,
) {
    if !path.is_empty() && secrets.iter().any(|s| secret_here(s, path, owner, v)) {
        let stays = |m: &Value| matches!(m, Value::Null) || keep.is_some_and(|kept| kept(m));
        match v {
            Value::Array(members) => {
                for m in members.iter_mut().filter(|m| !stays(m)) {
                    *m = Value::from(SECRET_PLACEHOLDER);
                }
            }
            _ if stays(v) => {}
            _ => *v = Value::from(SECRET_PLACEHOLDER),
        }
        return;
    }
    match v {
        Value::Object(map) => {
            let name = name_of(map);
            for (k, child) in map.iter_mut() {
                path.push(k);
                hide_below(child, path, secrets, name.as_deref(), keep);
                path.pop();
            }
        }
        Value::Array(members) => {
            for m in members {
                hide_below(m, path, secrets, owner, keep);
            }
        }
        _ => {}
    }
}

/// `v`, an object of a product API, with every secret the API listed as
/// text in the plain form, which an import can send back and every print
/// masks. A value the API only showed as a mask, a hash, or another form
/// is the placeholder, and so is an encrypted or hashed copy of a secret
/// (a key that ends in `_encrypted` or `_hash`), which means nothing in
/// another tenant. A `null`, a number, and a flag stay.
pub fn listed_form(v: &mut Value, secrets: &[&str]) {
    fn all(v: &mut Value, copy: bool) {
        match v {
            Value::Object(map) => map.values_mut().for_each(|child| all(child, copy)),
            Value::Array(members) => members.iter_mut().for_each(|m| all(m, copy)),
            Value::String(_) => {
                if !copy {
                    encode_listed(v);
                }
                if plain_text(v).is_none() {
                    *v = Value::from(SECRET_PLACEHOLDER);
                }
            }
            _ => {}
        }
    }
    fn walk<'a>(v: &'a mut Value, path: &mut Vec<&'a str>, secrets: &[&str], owner: Option<&str>) {
        if !path.is_empty() && secrets.iter().any(|s| secret_here(s, path, owner, v)) {
            let copy = path
                .last()
                .is_some_and(|k| k.ends_with("_encrypted") || k.ends_with("_hash"));
            all(v, copy);
            return;
        }
        match v {
            Value::Object(map) => {
                let name = name_of(map);
                for (k, child) in map.iter_mut() {
                    path.push(k);
                    walk(child, path, secrets, name.as_deref());
                    path.pop();
                }
            }
            Value::Array(members) => members
                .iter_mut()
                .for_each(|m| walk(m, path, secrets, owner)),
            _ => {}
        }
    }
    walk(v, &mut Vec::new(), secrets, None);
}

/// True when a write may carry `v`, the value at a secret path: a text in
/// the plain form, a number, a flag, or a list or object of these. A
/// `null` counts when `null_ok`.
pub fn sendable_as_listed(v: &Value, null_ok: bool) -> bool {
    match v {
        Value::String(_) => plain_text(v).is_some(),
        Value::Null => null_ok,
        Value::Array(members) => members.iter().all(|m| sendable_as_listed(m, true)),
        Value::Object(map) => map.values().all(|m| sendable_as_listed(m, true)),
        _ => true,
    }
}

/// Calls `f` with every string at a `secrets` path of `v` and where it
/// sits (the keys from the item down, joined with `.`, a list member as
/// `[its name]` or `[its index]`), and puts what `f` returns in its
/// place. `skip` names top-level keys that are left alone.
pub fn each_secret_mut(
    v: &mut Value,
    secrets: &[&str],
    skip: &[&str],
    f: &mut dyn FnMut(&str, &Value) -> Option<Value>,
) {
    fn walk<'a>(
        v: &'a mut Value,
        path: &mut Vec<&'a str>,
        shown: &mut Vec<String>,
        secrets: &[&str],
        owner: Option<&str>,
        f: &mut dyn FnMut(&str, &Value) -> Option<Value>,
    ) {
        if !path.is_empty() && secrets.iter().any(|s| secret_here(s, path, owner, v)) {
            // A list member is told by its index, a key of an object by
            // its name, at any depth: everything below is the secret.
            fn put(
                at: &mut Value,
                shown: &mut Vec<String>,
                f: &mut dyn FnMut(&str, &Value) -> Option<Value>,
            ) {
                match at {
                    Value::String(_) => {
                        if let Some(new) = f(&shown.concat(), at) {
                            *at = new;
                        }
                    }
                    Value::Array(members) => {
                        for (i, m) in members.iter_mut().enumerate() {
                            shown.push(format!("[{i}]"));
                            put(m, shown, f);
                            shown.pop();
                        }
                    }
                    Value::Object(map) => {
                        for (k, child) in map.iter_mut() {
                            shown.push(format!(".{k}"));
                            put(child, shown, f);
                            shown.pop();
                        }
                    }
                    _ => {}
                }
            }
            put(v, shown, f);
            return;
        }
        match v {
            Value::Object(map) => {
                let name = name_of(map);
                for (k, child) in map.iter_mut() {
                    path.push(k);
                    shown.push(match shown.is_empty() {
                        true => k.to_string(),
                        false => format!(".{k}"),
                    });
                    walk(child, path, shown, secrets, name.as_deref(), f);
                    shown.pop();
                    path.pop();
                }
            }
            Value::Array(members) => {
                for (i, m) in members.iter_mut().enumerate() {
                    let tag = m
                        .get("name")
                        .and_then(Value::as_str)
                        .map_or_else(|| i.to_string(), str::to_string);
                    shown.push(format!("[{tag}]"));
                    walk(m, path, shown, secrets, owner, f);
                    shown.pop();
                }
            }
            _ => {}
        }
    }
    if secrets.is_empty() {
        return;
    }
    if let Value::Object(map) = v {
        let name = name_of(map);
        for (k, child) in map.iter_mut() {
            if skip.contains(&k.as_str()) {
                continue;
            }
            let mut path = vec![k.as_str()];
            let mut shown = vec![k.to_string()];
            walk(child, &mut path, &mut shown, secrets, name.as_deref(), f);
        }
    }
}

/// Puts `HIDDEN_TEXT` in place of every string of `v` that is in the
/// stored form, wherever it sits: for a side whose stored secrets another
/// tenant made.
pub fn hide_stored_anywhere(v: &mut Value) {
    mask_where(v, &is_stored_secret, &mut || HIDDEN_TEXT);
}

/// The file of a snapshot directory that holds secrets the snapshot
/// cannot carry in a form a tenant takes, by the place of each.
pub const MISSING_SECRETS_FILE: &str = "missing-secrets.yaml";

/// The file of a snapshot directory that records, for each tenant and
/// place, a keyed digest of the secret of `MISSING_SECRETS_FILE` that an
/// import last sent there. It holds no secret.
pub const SENT_SECRETS_FILE: &str = "sent-secrets.yaml";

/// Puts one text the API listed for a secret into the plain form (see
/// `encode_listed_secrets`).
fn encode_listed(v: &mut Value) {
    // An empty text is a value like any other. A text that looks
    // like one of scmuggler's own forms is a text too, and is wrapped,
    // so that it comes back as it was listed.
    // A mask is a run of one character that is no letter or digit:
    // asterisks (seen live), or the bullets a UI shows.
    // A value of one or two characters (`*`, `-`) is a value.
    let mask = |text: &str| {
        let mut chars = text.chars();
        text.chars().count() >= 3
            && chars
                .next()
                .is_some_and(|first| !first.is_alphanumeric() && chars.all(|c| c == first))
    };
    // Anything that looks like a crypt string is a hash, also of a
    // scheme `is_password_hash` does not know: it is never wrapped, so
    // that no write sends a hash as a password.
    let crypt = |text: &str| {
        let mut parts = text.split('$');
        parts.next() == Some("")
            && parts.next().is_some_and(|scheme| {
                !scheme.is_empty()
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            && parts.next().is_some()
    };
    let listed = v
        .as_str()
        .is_some_and(|text| text != SECRET_PLACEHOLDER && !mask(text));
    let as_stored = is_stored_secret(v)
        || is_password_hash(v)
        || holds_key_block(v)
        || v.as_str().is_some_and(crypt);
    if listed && !as_stored {
        *v = Value::from(plain(v.as_str().unwrap_or_default()));
    }
}

/// Puts every text the API listed at a `secrets` path of `v` into the
/// plain form, so that an export keeps it and an import sends it back: a
/// header value of an HTTP server profile, an app setting of an agent
/// profile, a URL with a credential. A secret in the stored form, a
/// password hash, a key, the placeholder, and a mask of
/// asterisks (how the API shows a secret it does not give out, seen live
/// for a local user) are left as they are, and so is anything that is no
/// string.
pub fn encode_listed_secrets(v: &mut Value, secrets: &[&str]) {
    fn walk<'a>(v: &'a mut Value, path: &mut Vec<&'a str>, secrets: &[&str], owner: Option<&str>) {
        if !path.is_empty() && secrets.iter().any(|s| secret_here(s, path, owner, v)) {
            match v {
                Value::Array(members) => members.iter_mut().for_each(encode_listed),
                _ => encode_listed(v),
            }
            return;
        }
        match v {
            Value::Object(map) => {
                let name = name_of(map);
                for (k, child) in map.iter_mut() {
                    path.push(k);
                    walk(child, path, secrets, name.as_deref());
                    path.pop();
                }
            }
            Value::Array(members) => {
                for m in members {
                    walk(m, path, secrets, owner);
                }
            }
            _ => {}
        }
    }
    if !secrets.is_empty() {
        walk(v, &mut Vec::new(), secrets, None);
    }
}

/// The values at the `secrets` paths of `v`, in walk order.
pub fn secret_values(v: &Value, secrets: &[&str]) -> Vec<Value> {
    let mut found = Vec::new();
    secret_places(v, secrets, &mut |at| found.push(at.clone()));
    found
}

/// Which secret places of a pair count as a secret that cannot be
/// compared: the side that holds the placeholder does not have the secret,
/// so nothing shows whether the two differ there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unseen {
    /// The placeholder on either side against a text in the plain form on
    /// the other: a comparison of two sides, of which either can be the
    /// one that was not given the secret.
    AgainstPlain,
    /// The placeholder on the first side against whatever the second
    /// holds: the first is the tenant, which keeps the secret to itself,
    /// and the second is what a write would send.
    OnFirst,
}

impl Unseen {
    fn hides(self, first: &Value, second: &Value) -> bool {
        let hidden = |v: &Value| v.as_str() == Some(SECRET_PLACEHOLDER);
        match self {
            Unseen::AgainstPlain => {
                (hidden(first) && plain_text(second).is_some())
                    || (hidden(second) && plain_text(first).is_some())
            }
            Unseen::OnFirst => hidden(first),
        }
    }
}

/// True when the secret places of `first` and `second` are seen to
/// differ: the two do not have the same places, or a pair of values is
/// unequal and is no secret that cannot be compared (`unseen`).
pub fn secrets_seen_to_differ(
    first: &Value,
    second: &Value,
    secrets: &[&str],
    unseen: Unseen,
) -> bool {
    let (at_first, at_second) = (
        secret_values(first, secrets),
        secret_values(second, secrets),
    );
    at_first.len() != at_second.len()
        || at_first
            .iter()
            .zip(&at_second)
            .any(|(x, y)| x != y && !unseen.hides(x, y))
}

/// True when `first` and `second` are the same but for secrets that
/// cannot be compared (`unseen`): equal outside the secret places, and
/// not seen to differ in them.
pub fn differ_at_most_in_unseen_secrets(
    first: &Value,
    second: &Value,
    secrets: &[&str],
    unseen: Unseen,
) -> bool {
    let hidden = |v: &Value| {
        let mut v = v.clone();
        hide_secret_values(&mut v, secrets);
        v
    };
    !secrets.is_empty()
        && hidden(first) == hidden(second)
        && !secrets_seen_to_differ(first, second, secrets, unseen)
}

/// Puts `SECRET_PLACEHOLDER` in place of every value at a `secrets` path of
/// `v` (see `hide_secrets`).
pub fn hide_secret_values(v: &mut Value, secrets: &[&str]) {
    if !secrets.is_empty() {
        hide_secrets(v, &mut Vec::new(), secrets);
    }
}

/// For each pattern in `secrets`, whether `v` has a value at a path it
/// matches. Any value counts, also a `null`, the placeholder, and a text
/// someone wrote into a snapshot by hand.
#[cfg(test)]
pub fn secret_hits(v: &Value, secrets: &[&str]) -> Vec<bool> {
    fn walk<'a>(
        v: &'a Value,
        path: &mut Vec<&'a str>,
        secrets: &[&str],
        hits: &mut [bool],
        owner: Option<&str>,
    ) {
        if !path.is_empty() {
            let mut at_secret = false;
            for (hit, pattern) in hits.iter_mut().zip(secrets) {
                if secret_here(pattern, path, owner, v) {
                    *hit = true;
                    at_secret = true;
                }
            }
            if at_secret {
                return;
            }
        }
        match v {
            Value::Object(map) => {
                let name = name_of(map);
                for (k, child) in map.iter() {
                    path.push(k);
                    walk(child, path, secrets, hits, name.as_deref());
                    path.pop();
                }
            }
            Value::Array(members) => {
                for m in members {
                    walk(m, path, secrets, hits, owner);
                }
            }
            _ => {}
        }
    }
    let mut hits = vec![false; secrets.len()];
    walk(v, &mut Vec::new(), secrets, &mut hits, None);
    hits
}

/// Every string at or below a `secrets` path of `v`.
pub fn strings_at_secrets(v: &Value, secrets: &[&str], out: &mut Vec<String>) {
    fn strings(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Array(members) => members.iter().for_each(|m| strings(m, out)),
            Value::Object(map) => map.values().for_each(|m| strings(m, out)),
            _ => {}
        }
    }
    secret_places(v, secrets, &mut |at| strings(at, out));
}

/// Calls `f` with every value at a `secrets` path of `v`: each member of
/// an array there, and the array itself when it is empty.
fn secret_places<'a>(v: &'a Value, secrets: &[&str], f: &mut dyn FnMut(&'a Value)) {
    fn walk<'a>(
        v: &'a Value,
        path: &mut Vec<&'a str>,
        secrets: &[&str],
        owner: Option<&str>,
        f: &mut dyn FnMut(&'a Value),
    ) {
        if !path.is_empty() && secrets.iter().any(|s| secret_here(s, path, owner, v)) {
            match v {
                Value::Array(members) if !members.is_empty() => members.iter().for_each(f),
                _ => f(v),
            }
            return;
        }
        match v {
            Value::Object(map) => {
                let name = name_of(map);
                for (k, child) in map.iter() {
                    path.push(k);
                    walk(child, path, secrets, name.as_deref(), f);
                    path.pop();
                }
            }
            Value::Array(members) => {
                for m in members {
                    walk(m, path, secrets, owner, f);
                }
            }
            _ => {}
        }
    }
    if !secrets.is_empty() {
        walk(v, &mut Vec::new(), secrets, None, f);
    }
}

/// True when `v` has, at one of the `secrets` paths of its collection, a
/// value that is not in the stored form (`is_stored_secret`): the
/// placeholder, a `null`, or a hand-written text. A write of such an
/// object would send that as the secret, so nothing writes it. A value in
/// the stored form is in memory only for a snapshot with `secrets: kept`
/// and a tenant read for one (`canonicalize_keeping`), and can be sent
/// back. A field elsewhere that happens to hold the placeholder text does
/// not count.
pub fn has_secret_field(v: &Value, secrets: &[&str]) -> bool {
    let mut found = false;
    secret_places(v, secrets, &mut |at| {
        found |= !is_stored_secret(at) && plain_text(at).is_none()
    });
    found
}

/// The stored secrets `v` holds at the `secrets` paths, in walk order.
#[cfg(test)]
pub fn stored_secrets<'a>(v: &'a Value, secrets: &[&str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    secret_places(v, secrets, &mut |at| {
        if is_stored_secret(at) {
            found.extend(at.as_str());
        }
    });
    found
}

/// What a printed object shows in place of a stored secret.
pub const SECRET_SHOWN: &str = "<secret>";
/// The same, on the new side of a comparison whose old side holds another
/// secret at that place.
pub const SECRET_SHOWN_CHANGED: &str = "<secret, changed>";

fn stored_anywhere<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) if is_guarded(v) => out.push(s),
        Value::Array(members) => members.iter().for_each(|m| stored_anywhere(m, out)),
        Value::Object(map) => map.values().for_each(|m| stored_anywhere(m, out)),
        _ => {}
    }
}

fn mask_stored(v: &mut Value, token: &mut dyn FnMut() -> &'static str) {
    mask_where(v, &is_printed_masked, token);
}

fn mask_where(
    v: &mut Value,
    secret: &dyn Fn(&Value) -> bool,
    token: &mut dyn FnMut() -> &'static str,
) {
    match v {
        Value::String(_) if secret(v) => *v = Value::from(token()),
        Value::Array(members) => members
            .iter_mut()
            .for_each(|m| mask_where(m, secret, token)),
        Value::Object(map) => map.values_mut().for_each(|m| mask_where(m, secret, token)),
        _ => {}
    }
}

/// True when a string anywhere in `v` is in the stored form of a secret.
pub fn holds_stored_secret(v: &Value) -> bool {
    let mut found = Vec::new();
    stored_anywhere(v, &mut found);
    !found.is_empty()
}

/// `v` as it may be printed: every string in the stored form of a secret,
/// wherever it sits, is `SECRET_SHOWN`. Nothing that prints an object (a
/// diff, a plan) shows a stored secret.
pub fn masked(v: &Value) -> Value {
    let mut out = v.clone();
    mask_stored(&mut out, &mut || SECRET_SHOWN);
    out
}

/// The stored secrets of `v` with the place of each: the object keys from
/// `v` down, and for a member of a list its `name` when it has one, or
/// else its index.
fn stored_by_place<'a>(v: &'a Value, place: &mut Vec<String>, out: &mut Vec<(String, &'a str)>) {
    match v {
        Value::String(s) if is_printed_masked(v) => out.push((place.join("\u{0}"), s)),
        Value::Array(members) => {
            for (i, m) in members.iter().enumerate() {
                let part = m.get("name").and_then(Value::as_str);
                place.push(part.map_or(format!("#{i}"), |n| format!("={n}")));
                stored_by_place(m, place, out);
                place.pop();
            }
        }
        Value::Object(map) => {
            for (k, m) in map.iter() {
                place.push(k.clone());
                stored_by_place(m, place, out);
                place.pop();
            }
        }
        _ => {}
    }
}

/// The two sides of a printed change. A stored secret of `after` is
/// `SECRET_SHOWN_CHANGED` when `before` holds another stored secret at
/// that place, so a change of a secret is a visible line that shows
/// neither value. A secret at a place `before` has none at is new and is
/// `SECRET_SHOWN`, as is one that stayed the same.
pub fn shown_pair(before: &Value, after: &Value) -> (Value, Value) {
    let (mut old, mut new) = (Vec::new(), Vec::new());
    stored_by_place(before, &mut Vec::new(), &mut old);
    stored_by_place(after, &mut Vec::new(), &mut new);
    // The secrets of each place of the old side, so that an object with
    // many of them is printed in linear time.
    let mut at: std::collections::HashMap<_, Vec<_>> = std::collections::HashMap::new();
    for (place, secret) in &old {
        at.entry(place).or_default().push(secret);
    }
    let changed: Vec<bool> = new
        .iter()
        .map(|(place, secret)| {
            at.get(place)
                .is_some_and(|secrets| secrets.iter().any(|s| *s != secret))
        })
        .collect();
    let mut index = 0;
    let mut out = after.clone();
    mask_stored(&mut out, &mut || {
        index += 1;
        match changed.get(index - 1) {
            Some(true) => SECRET_SHOWN_CHANGED,
            _ => SECRET_SHOWN,
        }
    });
    (masked(before), out)
}

/// `text` with every run in the stored form of a secret replaced by
/// `SECRET_SHOWN`, for text that is no parsed value (a server answer, a
/// trace line, a key printed as JSON).
pub fn masked_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(STORED_SECRET_PREFIX) {
        let tail = &rest[at + STORED_SECRET_PREFIX.len()..];
        let run = tail
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            .count();
        out.push_str(&rest[..at]);
        match run >= 16 {
            true => out.push_str(SECRET_SHOWN),
            false => out.push_str(&rest[at..at + STORED_SECRET_PREFIX.len() + run]),
        }
        rest = &tail[run..];
    }
    out.push_str(rest);
    without_keys(&without_hashes(&out))
}

/// `text` with every PEM private key block and every passphrase of
/// `key_passphrase` replaced by `SECRET_SHOWN`. A block may be written
/// with real line ends or with the `\n` of a JSON string.
fn without_keys(text: &str) -> String {
    // Where the next candidate of each kind starts, searched again only
    // once the walk has passed it, so the whole is linear in the text.
    fn next(
        text: &str,
        from: usize,
        needle: &str,
        known: &mut Option<Option<usize>>,
    ) -> Option<usize> {
        match known {
            Some(Some(at)) if *at >= from => Some(*at),
            Some(None) => None,
            _ => {
                let found = text[from..].find(needle).map(|at| from + at);
                *known = Some(found);
                found
            }
        }
    }
    let needles = [
        KEY_BEGIN,
        PASSPHRASE_PREFIX,
        KEY_BASE64,
        PASSWORD_PREFIX,
        SUPPLIED_PREFIX,
        PLAIN_PREFIX,
    ];
    let mut known = [None, None, None, None, None, None];
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut from) = (0, 0);
    loop {
        let mut first: Option<(usize, usize)> = None;
        for (kind, needle) in needles.iter().enumerate() {
            if let Some(at) = next(text, from, needle, &mut known[kind]) {
                if first.is_none_or(|(best, _)| at < best) {
                    first = Some((at, kind));
                }
            }
        }
        let Some((at, kind)) = first else {
            break;
        };
        let run = match kind {
            0 => key_block(&text[at..]),
            1 => passphrase_run(&text[at..]),
            3 => made_run(&text[at..], PASSWORD_PREFIX, PASSWORD_HEX),
            4 | 5 => {
                let hex = text[at + SUPPLIED_PREFIX.len()..]
                    .bytes()
                    .take_while(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                    .count();
                (hex >= 2).then_some(SUPPLIED_PREFIX.len() + hex)
            }
            _ => Some(
                text[at..]
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                    .count(),
            ),
        };
        match run {
            Some(run) => {
                out.push_str(&text[copied..at]);
                out.push_str(SECRET_SHOWN);
                copied = at + run;
                from = copied;
            }
            None => from = at + needles[kind].len(),
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// `text` with every password hash in it (`hash_run`) replaced by
/// `SECRET_SHOWN`.
fn without_hashes(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut at, mut run_end) = (0, 0, 0);
    while at < bytes.len() {
        // A hash starts a word: a `$` inside a longer run of letters,
        // digits, and `$` is part of that text.
        let inside = at > 0 && (bytes[at - 1] == b'$' || bytes[at - 1].is_ascii_alphanumeric());
        if bytes[at] != b'$' || inside {
            at += 1;
            continue;
        }
        if run_end <= at {
            run_end = at
                + bytes[at..]
                    .iter()
                    .take_while(|b| is_crypt_byte(**b))
                    .count();
        }
        match hash_in_run(&bytes[at..], run_end - at) {
            Some(run) => {
                out.push_str(&text[copied..at]);
                out.push_str(SECRET_SHOWN);
                at += run;
                copied = at;
            }
            None => at += 1,
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// `v` as it may be printed when its secrets are found by place and not by
/// form: every value at a `secrets` path that is no `null`, not the
/// placeholder, and not a kept form becomes a text in the stored form
/// that is derived from it (a SHA-256), so `masked` and `shown_pair` hide
/// it and still tell a changed secret from an unchanged one.
pub fn disguised(v: &Value, secrets: &[&str]) -> Value {
    fn walk<'a>(v: &'a mut Value, path: &mut Vec<&'a str>, secrets: &[&str], owner: Option<&str>) {
        if !path.is_empty() && secrets.iter().any(|s| secret_here(s, path, owner, v)) {
            let cover = |m: &mut Value| {
                let plain = !matches!(m, Value::Null)
                    && m.as_str() != Some(SECRET_PLACEHOLDER)
                    && !is_kept_secret(m);
                if plain {
                    let text = match m.as_str() {
                        Some(s) => s.to_string(),
                        None => m.to_string(),
                    };
                    let digest = crate::sha256::hex(&crate::sha256::sha256(&[text.as_bytes()]));
                    *m = Value::from(format!("{STORED_SECRET_PREFIX}{digest}"));
                }
            };
            match v {
                Value::Array(members) => members.iter_mut().for_each(cover),
                _ => cover(v),
            }
            return;
        }
        match v {
            Value::Object(map) => {
                let name = name_of(map);
                for (k, child) in map.iter_mut() {
                    path.push(k);
                    walk(child, path, secrets, name.as_deref());
                    path.pop();
                }
            }
            Value::Array(members) => {
                for m in members {
                    walk(m, path, secrets, owner);
                }
            }
            _ => {}
        }
    }
    let mut out = v.clone();
    if !secrets.is_empty() {
        walk(&mut out, &mut Vec::new(), secrets, None);
    }
    out
}

/// True when `v` has any value at one of the `secrets` paths: the strict
/// form of `has_secret_field`, for config whose secrets are never kept
/// (the tenant-level collections).
pub fn has_any_secret_value(v: &Value, secrets: &[&str]) -> bool {
    let mut found = false;
    secret_places(v, secrets, &mut |_| found = true);
    found
}

/// True when `v` has, at one of the `secrets` paths, a value `counts`
/// accepts.
pub fn has_secret_value_where(
    v: &Value,
    secrets: &[&str],
    counts: &dyn Fn(&Value) -> bool,
) -> bool {
    let mut found = false;
    secret_places(v, secrets, &mut |at| found |= counts(at));
    found
}

/// `v` as a side that keeps secrets hands it out: a stored secret at a
/// `secrets` path stays, and every other value there is the placeholder,
/// as `canonicalize_keeping` leaves it.
pub fn keep_stored_only(v: &mut Value, secrets: &[&str]) {
    if !secrets.is_empty() {
        hide_below(v, &mut Vec::new(), secrets, None, Some(&is_kept_secret));
    }
}

/// As `keep_stored_only`, without password hashes: how a side hands out
/// an item when the other side is a snapshot from before hashes were
/// kept (`secrets: kept`), which holds the placeholder in their place.
pub fn keep_sendable_only(v: &mut Value, secrets: &[&str]) {
    if !secrets.is_empty() {
        hide_below(v, &mut Vec::new(), secrets, None, Some(&is_sendable_secret));
    }
}

/// What a side that keeps no secrets hands out in place of a text that is
/// in the form of a secret and sits outside the secret fields (a `-AQ==`
/// text in a description, for example). It is not the placeholder, which
/// an ordinary field may hold as its text: no write ever carries this
/// marker, so such a text is never overwritten with it.
pub const HIDDEN_TEXT: &str = "<text not read: it has the form of a secret>";

/// True when `v` holds `HIDDEN_TEXT` anywhere.
pub fn holds_hidden_text(v: &Value) -> bool {
    match v {
        Value::String(s) => s == HIDDEN_TEXT,
        Value::Array(members) => members.iter().any(holds_hidden_text),
        Value::Object(map) => map.values().any(holds_hidden_text),
        _ => false,
    }
}

/// `v` as a converted snapshot hands it out: at a `secrets` path only what
/// `convert` writes stays (`is_converted_secret`), and a string in the
/// stored form anywhere is the placeholder.
pub fn converted_only(v: &mut Value, secrets: &[&str]) {
    if !secrets.is_empty() {
        hide_below(
            v,
            &mut Vec::new(),
            secrets,
            None,
            Some(&is_converted_secret),
        );
    }
    mask_where(
        v,
        &|m| is_stored_secret(m) || supplied_text(m).is_some(),
        &mut || HIDDEN_TEXT,
    );
}

/// `v` as a side that keeps no secrets hands it out: the placeholder at
/// every `secrets` path, and in place of every string in the stored form
/// wherever it sits, so that such a text (one a Panorama config encrypted
/// under its own key, or one typed by hand) is never sent.
pub fn without_stored(v: &mut Value, secrets: &[&str]) {
    hide_secret_values(v, secrets);
    // Only the stored form: a text elsewhere that looks like a password
    // hash is ordinary content and no write sends a hash anyway.
    mask_where(v, &is_guarded, &mut || HIDDEN_TEXT);
}
