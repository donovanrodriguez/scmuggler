//! Snapshot format: a git-friendly directory tree of canonicalized YAML.
//!
//! ```text
//! <snapshot>/
//!   manifest.yaml              # tsg_id, timestamp, tool version, folders
//!   <dir>/<collection>.yaml    # sorted sequence, one file per collection
//!   snippets/<dir>/<collection>.yaml     # the objects and rules of one snippet
//!   tenant/<api>/<collection>.yaml       # tenant-level config of one API
//! ```
//!
//! `<dir>` is the folder's directory name; the manifest maps each folder
//! name to it:
//!
//! ```text
//! folders:
//!   - dir: Mobile Users
//!     name: Mobile Users
//! ```
//!
//! Canonicalization rules (so diffs are stable):
//! - items sorted by "name", then "folder", then "snippet", then the whole
//!   item's JSON text, so ties and nameless items never keep server order
//! - the rulebases (`Collection::ordered`) are not sorted: they keep the
//!   server's order, and the manifest lists them under `ordered_collections`
//! - server-assigned keys stripped from the top level of each item: `id`
//!   and `override_id` everywhere, plus the collection's own
//!   `Collection::strip` keys (`position` on the rulebases). A key with one
//!   of these names deeper inside an item is kept
//! - arrays inside an item keep the server's order, except the ones the
//!   collection lists in `Collection::sets`, whose members are sorted
//! - object ids are not written; `IdMap` keeps them in memory for import
//! - written by `yaml::emit`: sorted keys, two-space indent, one trailing
//!   newline, and quotes around any string YAML could read as another type

use crate::client::Collection;
use crate::error::{bail, Context, Result};
use crate::json::{self, Value};
use crate::scope;
use crate::text;
use crate::yaml;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

/// Top-level keys stripped from every item before writing. Both are UUIDs
/// the server assigns: `id` names the object itself, and `override_id` (seen
/// on a tag) is the `id` of the same-named object it overrides. Neither
/// means anything in another tenant. A collection can add keys of its own
/// (`Collection::strip`). `folder`, `snippet`, `override_loc`, and
/// `override_type` stay: they say where the object is defined and what it
/// overrides, and `diff` keys objects by the first two.
pub const STRIP_KEYS: &[&str] = &["id", "override_id"];

/// The collections a snapshot from before item 11 can hold; its manifest
/// does not list them.
pub const FIRST_COLLECTIONS: &[&str] = &[
    "addresses",
    "address-groups",
    "services",
    "service-groups",
    "tags",
    "security-rules",
    "security-rules-post",
];

/// One exported folder: its name in the tenant and the directory that holds
/// its collection files. The two differ when the name is not usable as a
/// directory name (see `folders::dir_name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderEntry {
    pub name: String,
    pub dir: String,
    /// The folder's name in the tenant's folders listing, when it differs
    /// from `name` (`Prisma Access` for `Shared`). `diff --folder` accepts it.
    pub listed_as: Option<String>,
    /// Collections the API refused to list for this folder. They have no
    /// file, and that does not mean the collection is empty, so `diff` does
    /// not compare them.
    pub unavailable: Vec<String>,
}

impl FolderEntry {
    /// A folder whose name is also its directory name.
    #[cfg(test)]
    pub fn plain(name: &str) -> Self {
        FolderEntry {
            name: name.to_string(),
            dir: name.to_string(),
            listed_as: None,
            unavailable: Vec::new(),
        }
    }

    fn to_value(&self) -> Value {
        let mut m = json::Map::new();
        m.insert("name".into(), self.name.as_str().into());
        m.insert("dir".into(), self.dir.as_str().into());
        if let Some(listed) = &self.listed_as {
            m.insert("listed_as".into(), listed.as_str().into());
        }
        if !self.unavailable.is_empty() {
            m.insert("unavailable".into(), strings(&self.unavailable));
        }
        Value::Object(m)
    }

    /// A bare string is the form written before item 8: the name is the
    /// directory name.
    fn from_value(v: &Value) -> Option<Self> {
        if let Some(name) = v.as_str() {
            return Some(FolderEntry {
                name: name.to_string(),
                dir: name.to_string(),
                listed_as: None,
                unavailable: Vec::new(),
            });
        }
        v.as_object()?;
        Some(FolderEntry {
            name: v.get("name")?.as_str()?.to_string(),
            dir: v.get("dir")?.as_str()?.to_string(),
            listed_as: match v.get("listed_as") {
                None => None,
                Some(listed) => Some(listed.as_str()?.to_string()),
            },
            unavailable: match v.get("unavailable") {
                None => Vec::new(),
                Some(list) => string_list(list)?,
            },
        })
    }
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| s.as_str().into()).collect())
}

fn string_list(v: &Value) -> Option<Vec<String>> {
    v.as_array()?
        .iter()
        .map(|s| s.as_str().map(str::to_string))
        .collect()
}

/// One snippet whose objects and rules the snapshot holds, in
/// `snippets/<dir>/<collection>.yaml` (see `Snippets::collections`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnippetEntry {
    pub name: String,
    pub dir: String,
}

/// What a snapshot records about snippets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snippets {
    /// The snippets attached to each config folder of the tenant, by folder
    /// name, for every folder that has one, exported or not. A rule listing
    /// holds one marker per attached snippet that has rules (see
    /// `is_marker`), and this map is what tells a marker from a rule.
    pub attached: BTreeMap<String, Vec<String>>,
    /// The snippets the snapshot holds files of, by name: the ones
    /// attached to an exported folder or a folder above it, the ones with a
    /// marker in an exported rule listing, and, in an export of the whole
    /// tenant, every snippet that is not predefined or read-only.
    pub exported: Vec<SnippetEntry>,
    /// Snippets the export wanted and the API refused to list.
    pub skipped: Vec<String>,
    /// The collections each exported snippet has a file of (see
    /// `client::snippet_collections`). Empty stands for `security-rules`
    /// alone, which is what a snapshot from before item 18 holds; one from
    /// before item 20 lists the ten rule collections.
    pub collections: Vec<String>,
}

impl Snippets {
    /// The collections each exported snippet has a file of.
    pub fn held(&self) -> Vec<&str> {
        match self.collections.is_empty() {
            true => vec![crate::client::SNIPPET_SECURITY_RULES],
            false => self.collections.iter().map(String::as_str).collect(),
        }
    }

    pub fn entry(&self, name: &str) -> Option<&SnippetEntry> {
        self.exported.iter().find(|e| e.name == name)
    }
}

/// What a snapshot holds of one tenant-level API (`scope::TenantApi`), in
/// `tenant/<api>/<collection>.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantEntry {
    pub api: String,
    /// Every collection the export asked the API for.
    pub collections: Vec<String>,
    /// The ones the API refused to list. They have no file, and that does
    /// not mean the collection is empty.
    pub unavailable: Vec<String>,
}

impl TenantEntry {
    /// True when the snapshot has a file for `collection`.
    pub fn holds(&self, collection: &str) -> bool {
        self.collections.iter().any(|c| c == collection)
            && !self.unavailable.iter().any(|c| c == collection)
    }

    /// True when the entry has a directory: the API listed something.
    pub fn has_dir(&self) -> bool {
        self.collections.iter().any(|c| self.holds(c))
    }
}

/// The `api` of the `tenant` entry that every converted manifest holds next
/// to `converted_from`. It is no plain name, so a reader since item 16 that
/// does not know it refuses the manifest (`check_tenant`), and an older
/// scmuggler cannot import a converted snapshot without the guards that
/// `converted_from` turns on. The entry has no collections.
pub const CONVERTED_MARKER: &str = "Converted_From_Panorama";

/// The `api` of the `tenant` entry that every manifest with a
/// `snippet_filter` holds. As `CONVERTED_MARKER`, it is no plain name, so a
/// scmuggler that does not know `snippet_filter` refuses the manifest and
/// cannot read the definitions of a few snippets as those of the whole
/// tenant, or a snapshot without folders as a tenant without folders.
pub const SNIPPET_MARKER: &str = "Limited_To_Snippets";

/// The `api` of the `tenant` entry that every manifest with `predefined:
/// left_out` holds. As the two markers above, it is no plain name, so a
/// scmuggler that does not know the key refuses the manifest: it would
/// report every predefined object the other side of a diff holds as added
/// or deleted (seen with the binary of the commit before this key).
pub const PREDEFINED_MARKER: &str = "Without_Predefined";

/// The `api` of the `tenant` entry that every manifest with `files` holds.
/// As the markers above, it is no plain name, so a scmuggler that does not
/// know `files` refuses the manifest: it would take a missing empty file
/// for a damaged snapshot or, in an older form, for a collection that was
/// never exported.
pub const FILES_MARKER: &str = "Empty_Files_Left_Out";

/// The `api` of the `tenant` entry that every manifest with `secrets: kept`
/// holds. As the markers above, it is no plain name, so a scmuggler that
/// does not know the key refuses the manifest: its export would put the
/// placeholder over the stored secrets, and its `diff` would print them.
pub const SECRETS_MARKER: &str = "Secrets_Kept";

/// The value of the manifest key `secrets` in a snapshot that holds the
/// stored form of secrets (every export keeps them). The key has no other
/// value.
pub const SECRETS_KEPT: &str = "kept";

/// The value of `secrets` in a snapshot that also holds, at the secret
/// paths of its tenant-level collections, whatever the API listed there
/// (`Manifest::tenant_secrets`). A scmuggler that knows only `kept` refuses
/// the value, so it never prints such a file.
pub const SECRETS_ALL: &str = "all";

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
/// text of eight or more characters at a path whose values the API lists
/// as plain text (a header or parameter value, a URL format, an app
/// setting, a URL), where a short value such as `no` is no secret and
/// hiding it would hide most of an error text. The credential parts of a
/// URL are hidden by themselves too.
pub fn secrets_to_hide(body: &Value, secrets: &[&str]) -> Vec<String> {
    let mut hidden = Vec::new();
    for pattern in secrets {
        let listed = pattern.contains('@')
            || [".value", "url_format", "ddns_vendor_config"]
                .iter()
                .any(|end| pattern.ends_with(end));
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

/// The value of the manifest key `predefined` in a snapshot that leaves
/// out what SCM ships with. The key has no other value.
pub const PREDEFINED_LEFT_OUT: &str = "left_out";

/// What counts as content SCM ships with, for a snapshot that leaves it
/// out and for a comparison with such a snapshot. In a folder's listing it
/// is an item whose `snippet` field names a locked snippet (the snippet
/// definitions say which are locked) or one of `client::LOCKED_SNIPPETS`,
/// the two names the predefined catalogs carry. A snippet marker has no
/// `snippet` field, so it is never one. At the tenant level it is what
/// `scope::TenantCollection::ships` says.
#[derive(Debug, Clone, Default)]
pub struct Shipped {
    snippets: BTreeSet<String>,
}

impl Shipped {
    /// With the locked snippets `names` holds next to the two fixed ones.
    pub fn with(names: impl IntoIterator<Item = String>) -> Self {
        let fixed = crate::client::LOCKED_SNIPPETS.iter().map(|n| n.to_string());
        Shipped {
            snippets: fixed.chain(names).collect(),
        }
    }

    /// The names of the snippets that count as shipped, sorted.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.snippets.iter().map(String::as_str)
    }

    /// True when the snippet `name` is one SCM ships with.
    pub fn snippet(&self, name: &str) -> bool {
        self.snippets.contains(name)
    }

    /// True when `item` of a folder's listing comes from such a snippet.
    pub fn folder_item(&self, item: &Value) -> bool {
        let snippet = item.get("snippet").and_then(Value::as_str);
        snippet.is_some_and(|name| self.snippet(name))
    }

    /// The locked snippets a tenant's snippet definitions name, sorted.
    pub fn locked_snippets(definitions: &[Value]) -> Vec<String> {
        let Some(c) = crate::scope::SETUP.collection(crate::scope::SETUP_SNIPPETS) else {
            return Vec::new();
        };
        let locked = definitions.iter().filter(|d| c.holds(d) && c.is_locked(d));
        let names: BTreeSet<&str> = locked.filter_map(|d| c.name_of(d)).collect();
        names.into_iter().map(str::to_string).collect()
    }
}

/// Keys a snippet marker can carry in a raw listing. `id` and `position`
/// are stripped before a snapshot is written. `policy_type` was seen on
/// security rule markers, `snippet_ref` on SD-WAN ones, and `loc` and
/// `type` on the one network packet broker marker of the lab tenant.
const MARKER_KEYS: &[&str] = &[
    "folder",
    "id",
    "loc",
    "name",
    "policy_type",
    "position",
    "snippet_ref",
    "type",
];

/// True when `item`, listed for `listed_folder` in a security-rule
/// collection, is a snippet marker and not a rule: it has no key outside
/// `MARKER_KEYS`, and its `name` is a snippet attached to the folder its
/// `folder` field names. The API puts such an item where the rules of that
/// snippet sit in the rulebase.
pub fn is_marker(
    attached: &BTreeMap<String, Vec<String>>,
    item: &Value,
    listed_folder: &str,
) -> bool {
    let Some(fields) = item.as_object() else {
        return false;
    };
    let folder = match fields.get("folder") {
        None => listed_folder,
        Some(Value::String(f)) => f.as_str(),
        Some(_) => return false,
    };
    let Some(name) = fields.get("name").and_then(Value::as_str) else {
        return false;
    };
    fields.keys().all(|k| MARKER_KEYS.contains(&k.as_str()))
        && attached
            .get(folder)
            .is_some_and(|names| names.iter().any(|n| n == name))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub tsg_id: String,
    pub exported_at: String,
    pub tool_version: String,
    /// Exported folders, parents before children.
    pub folders: Vec<FolderEntry>,
    /// Folders the tenant lists but the API refused every collection for.
    /// They have no directory, and `diff` does not compare them.
    pub skipped_folders: Vec<String>,
    /// The folders the export was limited to with `--folder`; empty for an
    /// export of every folder. A folder that a filtered snapshot does not
    /// list was not exported, which says nothing about the tenant.
    pub filter: Vec<String>,
    /// Collections whose files keep the order the server listed them in
    /// (the rulebases). Empty in a snapshot written before item 9, which
    /// sorted every collection by name, so its files say nothing about
    /// rule order and `diff` does not compare it.
    pub ordered_collections: Vec<String>,
    /// Every collection the export asked for in each folder. A listed
    /// collection has a file in every folder that does not name it under
    /// `unavailable`, so a missing file means a damaged snapshot. Empty in
    /// a snapshot written before item 11; there a missing file can also
    /// mean the export did not know the collection, so `diff` does not
    /// compare it.
    pub collections: Vec<String>,
    /// True when `folders` was read in the form used before item 8, a list
    /// of bare strings. Such an export covered only the folders it lists,
    /// so, as with `filter`, a folder it lacks was not exported. Never
    /// written: `to_value` always writes the mapping form.
    pub before_discovery: bool,
    /// Snippet data, written since item 9.5. `None` in an older snapshot:
    /// it holds no snippet rules, and its rule files cannot tell a snippet
    /// marker from a rule the API listed without content.
    pub snippets: Option<Snippets>,
    /// Tenant-level config, one entry per API the export asked, written
    /// since item 16. `None` in an older snapshot and in an export limited
    /// with `--folder`: such a snapshot holds no tenant-level data, which
    /// says nothing about the tenant.
    pub tenant: Option<Vec<TenantEntry>>,
    /// Where the snapshot came from when it was not exported from a tenant
    /// (`panorama` for `convert`). Such a snapshot holds only what it
    /// converted, so `diff` does not compare what only the other side holds
    /// and `import` never deletes and never updates a tenant-level object.
    /// `None` for an export.
    pub converted_from: Option<String>,
    /// The snippets an export was limited to with `--snippet`; empty for an
    /// export without it. Such a snapshot holds the definitions of these
    /// snippets alone, so a snippet it does not name was not looked for,
    /// which says nothing about the tenant. With an empty `filter` it holds
    /// no folder either.
    pub snippet_filter: Vec<String>,
    /// `Some` for a snapshot that leaves out what SCM ships with (the
    /// default of an export; see `Shipped`), with the names of the locked
    /// snippets the tenant had when it was read, sorted. Such a snapshot
    /// holds no object of those snippets, no directory for them, and no
    /// locked tenant-level object but the folder definitions, which says
    /// nothing about the tenant. `None` for a snapshot that holds that
    /// content: one written with `--with-predefined`, by a version from
    /// before the key, or by `convert`.
    pub without_predefined: Option<Vec<String>>,
    /// True for a snapshot that holds secrets in the form the API stores
    /// them (an export; key `secrets: kept` with the marker
    /// `SECRETS_MARKER`). Only such a snapshot is read with those values,
    /// and only its import sends them.
    pub secrets_kept: bool,
    /// True for a snapshot whose tenant-level files hold what the API
    /// listed at their secret paths (`secrets: all`). Never without
    /// `secrets_kept`.
    pub tenant_secrets: bool,
    /// `Some` for a snapshot that writes a collection file only when it
    /// holds an item (the default since the change after item 34), with the
    /// path of every collection file it wrote (`<dir>/<collection>.yaml`
    /// below the snapshot root), sorted. A collection the manifest says a
    /// place holds and whose file the list does not name is empty there;
    /// a file the list names must exist, and a file it does not name must
    /// not, so a lost file is never read as an empty collection. `None`
    /// for a snapshot that writes every file, empty ones included.
    pub files: Option<Vec<String>>,
}

impl Manifest {
    fn to_value(&self) -> Value {
        let mut m = json::Map::new();
        m.insert("tsg_id".into(), self.tsg_id.as_str().into());
        m.insert("exported_at".into(), self.exported_at.as_str().into());
        m.insert("tool_version".into(), self.tool_version.as_str().into());
        let folders = self.folders.iter().map(FolderEntry::to_value).collect();
        m.insert("folders".into(), Value::Array(folders));
        if !self.skipped_folders.is_empty() {
            m.insert("skipped_folders".into(), strings(&self.skipped_folders));
        }
        if !self.filter.is_empty() {
            m.insert("filter".into(), strings(&self.filter));
        }
        if !self.ordered_collections.is_empty() {
            m.insert(
                "ordered_collections".into(),
                strings(&self.ordered_collections),
            );
        }
        if !self.collections.is_empty() {
            m.insert("collections".into(), strings(&self.collections));
        }
        if let Some(snippets) = &self.snippets {
            let attached = snippets.attached.iter().map(|(folder, names)| {
                let mut e = json::Map::new();
                e.insert("folder".into(), folder.as_str().into());
                e.insert("snippets".into(), strings(names));
                Value::Object(e)
            });
            m.insert("attached_snippets".into(), Value::Array(attached.collect()));
            if !snippets.exported.is_empty() {
                let exported = snippets.exported.iter().map(|s| {
                    let mut e = json::Map::new();
                    e.insert("name".into(), s.name.as_str().into());
                    e.insert("dir".into(), s.dir.as_str().into());
                    Value::Object(e)
                });
                m.insert("snippets".into(), Value::Array(exported.collect()));
            }
            if !snippets.skipped.is_empty() {
                m.insert("skipped_snippets".into(), strings(&snippets.skipped));
            }
            if snippets.held() != [crate::client::SNIPPET_SECURITY_RULES] {
                m.insert("snippet_collections".into(), strings(&snippets.collections));
            }
        }
        if !self.snippet_filter.is_empty() {
            m.insert("snippet_filter".into(), strings(&self.snippet_filter));
        }
        let marker = |api: &str| TenantEntry {
            api: api.to_string(),
            collections: Vec::new(),
            unavailable: Vec::new(),
        };
        let mut markers = Vec::new();
        if self.converted_from.is_some() {
            markers.push(marker(CONVERTED_MARKER));
        }
        if !self.snippet_filter.is_empty() {
            markers.push(marker(SNIPPET_MARKER));
        }
        if let Some(locked) = &self.without_predefined {
            m.insert("predefined".into(), PREDEFINED_LEFT_OUT.into());
            m.insert("predefined_snippets".into(), strings(locked));
            markers.push(marker(PREDEFINED_MARKER));
        }
        if let Some(files) = &self.files {
            m.insert("files".into(), strings(files));
            markers.push(marker(FILES_MARKER));
        }
        if self.secrets_kept {
            let mode = match self.tenant_secrets {
                true => SECRETS_ALL,
                false => SECRETS_KEPT,
            };
            m.insert("secrets".into(), mode.into());
            markers.push(marker(SECRETS_MARKER));
        }
        let tenant: Option<Vec<TenantEntry>> = match (&self.tenant, markers.is_empty()) {
            (t, true) => t.clone(),
            (Some(t), false) => Some(t.iter().cloned().chain(markers).collect()),
            (None, false) => Some(markers),
        };
        if let Some(tenant) = &tenant {
            let entries = tenant.iter().map(|t| {
                let mut e = json::Map::new();
                e.insert("api".into(), t.api.as_str().into());
                e.insert("collections".into(), strings(&t.collections));
                if !t.unavailable.is_empty() {
                    e.insert("unavailable".into(), strings(&t.unavailable));
                }
                Value::Object(e)
            });
            m.insert("tenant".into(), Value::Array(entries.collect()));
        }
        if let Some(source) = &self.converted_from {
            m.insert("converted_from".into(), source.as_str().into());
        }
        Value::Object(m)
    }

    /// Unknown keys are ignored so newer manifests stay readable.
    fn from_value(v: &Value) -> Result<Self> {
        let field = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .with_context(|| format!("missing or non-string \"{k}\""))
        };
        let before_discovery = v
            .get("folders")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|e| e.as_str().is_some()));
        let (tenant, [marked, limited, without, listed, kept]) = tenant_from(v)?;
        let (secrets_kept, tenant_secrets) = match v.get("secrets") {
            None => (false, false),
            Some(mode) if mode.as_str() == Some(SECRETS_KEPT) => (true, false),
            Some(mode) if mode.as_str() == Some(SECRETS_ALL) => (true, true),
            Some(_) => bail!(
                "\"secrets\" has a value this version of scmuggler does not know (it knows \
                 `{SECRETS_KEPT}` and `{SECRETS_ALL}`)"
            ),
        };
        let without_predefined = match (v.get("predefined"), v.get("predefined_snippets")) {
            (None, None) => None,
            (None, Some(_)) => bail!(
                "the manifest has `predefined_snippets` and lacks `predefined`, so it cannot be \
                 told whether the snapshot leaves predefined content out; export again"
            ),
            (Some(mode), names) => {
                if mode.as_str() != Some(PREDEFINED_LEFT_OUT) {
                    bail!(
                        "\"predefined\" has a value this version of scmuggler does not know \
                         (it knows `{PREDEFINED_LEFT_OUT}`)"
                    );
                }
                let names = names.context(
                    "the manifest has `predefined` and lacks the list `predefined_snippets`; \
                     export again",
                )?;
                Some(
                    string_list(names)
                        .context("\"predefined_snippets\" is not a list of strings")?,
                )
            }
        };
        let files = match v.get("files") {
            None => None,
            Some(list) => Some(string_list(list).context("\"files\" is not a list of strings")?),
        };
        let m = Manifest {
            without_predefined,
            files,
            secrets_kept,
            tenant_secrets,
            snippet_filter: match v.get("snippet_filter") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"snippet_filter\" is not a list of strings")?
                }
            },
            snippets: snippets_from(v)?,
            tenant,
            converted_from: match v.get("converted_from") {
                None => None,
                Some(source) => Some(
                    source
                        .as_str()
                        .context("\"converted_from\" is not a string")?
                        .to_string(),
                ),
            },
            before_discovery,
            tsg_id: field("tsg_id")?,
            exported_at: field("exported_at")?,
            tool_version: field("tool_version")?,
            folders: v
                .get("folders")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().map(FolderEntry::from_value).collect())
                .context(
                    "missing \"folders\" list, or an entry in it is neither a string nor a \
                     mapping with string \"name\" and \"dir\" (and, when present, a string \
                     \"listed_as\" and a list of strings \"unavailable\")",
                )?,
            skipped_folders: match v.get("skipped_folders") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"skipped_folders\" is not a list of strings")?
                }
            },
            filter: match v.get("filter") {
                None => Vec::new(),
                Some(list) => string_list(list).context("\"filter\" is not a list of strings")?,
            },
            ordered_collections: match v.get("ordered_collections") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"ordered_collections\" is not a list of strings")?
                }
            },
            collections: match v.get("collections") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"collections\" is not a list of strings")?
                }
            },
        };
        match (m.converted_from.is_some(), marked) {
            (true, false) => bail!(
                "the manifest has `converted_from` and lacks the `tenant` entry \
                 `{CONVERTED_MARKER}` that every converted snapshot holds; convert the config \
                 again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{CONVERTED_MARKER}` and lacks \
                 `converted_from`, so it cannot be told whether it is a converted snapshot; \
                 convert the config again"
            ),
            _ => {}
        }
        if v.get("snippet_filter").is_some() && m.snippet_filter.is_empty() {
            bail!("\"snippet_filter\" names no snippet");
        }
        match (!m.snippet_filter.is_empty(), limited) {
            (true, false) => bail!(
                "the manifest has `snippet_filter` and lacks the `tenant` entry \
                 `{SNIPPET_MARKER}` that every export limited with --snippet writes; export \
                 again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{SNIPPET_MARKER}` and lacks \
                 `snippet_filter`, so it cannot be told which snippets it is limited to; export \
                 again"
            ),
            _ => {}
        }
        match (m.without_predefined.is_some(), without) {
            (true, false) => bail!(
                "the manifest has `predefined` and lacks the `tenant` entry \
                 `{PREDEFINED_MARKER}` that every export without predefined content writes; \
                 export again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{PREDEFINED_MARKER}` and lacks \
                 `predefined`, so it cannot be told whether the snapshot leaves predefined \
                 content out; export again"
            ),
            _ => {}
        }
        match (m.files.is_some(), listed) {
            (true, false) => bail!(
                "the manifest has `files` and lacks the `tenant` entry `{FILES_MARKER}` that \
                 every snapshot with a file list writes; export again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{FILES_MARKER}` and lacks `files`, so it \
                 cannot be told which collection files the snapshot holds; export again"
            ),
            _ => {}
        }
        if m.secrets_kept && m.converted_from.is_some() {
            bail!(
                "the manifest has `secrets` and `converted_from`; a converted snapshot holds no \
                 secret that SCM stored"
            );
        }
        match (m.secrets_kept, kept) {
            (true, false) => bail!(
                "the manifest has `secrets` and lacks the `tenant` entry `{SECRETS_MARKER}` \
                 that every snapshot with secrets holds; export again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{SECRETS_MARKER}` and lacks `secrets`, so \
                 it cannot be told whether the snapshot holds stored secrets; export again"
            ),
            _ => {}
        }
        check_folders(&m.folders)?;
        check_snippets(&m)?;
        check_tenant(&m)?;
        check_files(&m)?;
        Ok(m)
    }

    /// True when `item` in a rule listing of `listed_folder` is a snippet
    /// marker. Always false for a manifest without snippet data.
    pub fn is_marker(&self, item: &Value, listed_folder: &str) -> bool {
        self.snippets
            .as_ref()
            .is_some_and(|s| is_marker(&s.attached, item, listed_folder))
    }

    /// True when the snapshot can hold `collection`: the manifest lists it,
    /// or the manifest is from before item 11, lists none, and the
    /// collection is one of the seven that exports of that time wrote.
    pub fn may_hold(&self, collection: &str) -> bool {
        match self.collections.is_empty() {
            true => FIRST_COLLECTIONS.contains(&collection),
            false => self.collections.iter().any(|c| c == collection),
        }
    }

    /// True when the file of `collection` is in the server's order.
    pub fn keeps_order_of(&self, collection: &str) -> bool {
        self.ordered_collections.iter().any(|c| c == collection)
    }

    /// The entry for the folder called `name` in the tenant.
    /// True when the snapshot holds at least one collection file for
    /// `entry`, so its directory must exist. A folder that none of the
    /// exported collections is served for has no file and no directory.
    pub fn expects_files_in(&self, entry: &FolderEntry) -> bool {
        if self.files.is_some() {
            return self.lists_files_in(&entry.dir);
        }
        crate::client::all_collections().any(|c| {
            self.may_hold(c.name)
                && c.serves(&entry.name)
                && !entry.unavailable.iter().any(|u| u == c.name)
        })
    }

    pub fn folder(&self, name: &str) -> Option<&FolderEntry> {
        self.folders.iter().find(|f| f.name == name)
    }

    /// True when the file list (`files`) names a file directly in the
    /// directory `rel`. False for a manifest without a file list.
    pub fn lists_files_in(&self, rel: &str) -> bool {
        self.files.iter().flatten().any(|f| {
            f.strip_prefix(rel)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|name| !name.contains('/'))
        })
    }

    /// The entry for the tenant-level API called `api`.
    pub fn tenant_entry(&self, api: &str) -> Option<&TenantEntry> {
        self.tenant.iter().flatten().find(|t| t.api == api)
    }
}

/// Reads `tenant`: a list of mappings with a string `api`, a list of
/// strings `collections`, and an optional list of strings `unavailable`.
/// The marker entry of a converted snapshot (`CONVERTED_MARKER`) is taken
/// out and reported as the second value, and the one of an export limited
/// with `--snippet` (`SNIPPET_MARKER`) and the one of an export without
/// predefined content (`PREDEFINED_MARKER`) after it, in the order of
/// `MARKERS`; a list that held only markers reads as no `tenant` key.
fn tenant_from(v: &Value) -> Result<(Option<Vec<TenantEntry>>, [bool; 5])> {
    let Some(list) = v.get("tenant") else {
        return Ok((None, [false; 5]));
    };
    let shape = "a mapping with a string \"api\", a list of strings \"collections\", and, when \
                 present, a list of strings \"unavailable\"";
    let entries = list
        .as_array()
        .with_context(|| format!("\"tenant\" is not a list; each entry is {shape}"))?;
    let mut found = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let entry = (|| {
            Some(TenantEntry {
                api: e.get("api")?.as_str()?.to_string(),
                collections: string_list(e.get("collections")?)?,
                unavailable: match e.get("unavailable") {
                    None => Vec::new(),
                    Some(list) => string_list(list)?,
                },
            })
        })();
        found.push(entry.with_context(|| format!("tenant[{i}] is not {shape}"))?);
    }
    let mut seen = [false; 5];
    for (marker, seen) in MARKERS.into_iter().zip(&mut seen) {
        let marked = found.iter().filter(|e| e.api == marker).count();
        if marked > 1 {
            bail!("the `tenant` entry `{marker}` appears more than once");
        }
        if found
            .iter()
            .any(|e| e.api == marker && !(e.collections.is_empty() && e.unavailable.is_empty()))
        {
            bail!("the `tenant` entry `{marker}` lists collections, which it never has");
        }
        *seen = marked == 1;
    }
    found.retain(|e| !MARKERS.contains(&e.api.as_str()));
    match found.is_empty() && seen.contains(&true) {
        true => Ok((None, seen)),
        false => Ok((Some(found), seen)),
    }
}

/// The `tenant` entries that are no API: each marks a manifest key that an
/// older reader must not ignore.
const MARKERS: [&str; 5] = [
    CONVERTED_MARKER,
    SNIPPET_MARKER,
    PREDEFINED_MARKER,
    FILES_MARKER,
    SECRETS_MARKER,
];

/// An API's name becomes a directory name under `tenant/`, so it may hold
/// only lower-case ASCII letters, digits, and `-`, which is what every name
/// in `scope::TENANT_APIS` is made of. Two entries may not share a name.
/// When the snapshot holds tenant-level data, no folder may use the
/// directory `tenant`; `folders::dir_name` never writes that name.
fn check_tenant(m: &Manifest) -> Result<()> {
    let Some(tenant) = &m.tenant else {
        return Ok(());
    };
    for (i, entry) in tenant.iter().enumerate() {
        let plain = !entry.api.is_empty()
            && entry
                .api
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !plain {
            bail!(
                "tenant[{i}] has an `api` that is not a plain name (lower-case ASCII letters, \
                 digits, and `-`)"
            );
        }
        if tenant[..i].iter().any(|earlier| earlier.api == entry.api) {
            bail!("tenant[{i}] repeats the `api` of an earlier entry");
        }
    }
    if tenant.iter().any(TenantEntry::has_dir) {
        if let Some(i) = m
            .folders
            .iter()
            .position(|f| f.dir.eq_ignore_ascii_case(TENANT_DIR))
        {
            bail!(
                "folders[{i}] uses the directory `{TENANT_DIR}`, which holds the tenant-level \
                 config of this snapshot"
            );
        }
    }
    Ok(())
}

/// Reads `attached_snippets`, `snippets`, and `skipped_snippets`. The first
/// key says that the snapshot has snippet data; without it the other two
/// are not read.
fn snippets_from(v: &Value) -> Result<Option<Snippets>> {
    let Some(attached) = v.get("attached_snippets") else {
        return Ok(None);
    };
    let text = |e: &Value, k: &str| e.get(k).and_then(Value::as_str).map(str::to_string);
    let mut found = Snippets::default();
    let entries = attached.as_array().context(
        "\"attached_snippets\" is not a list of mappings with a string \"folder\" and a list \
         of strings \"snippets\"",
    )?;
    for (i, e) in entries.iter().enumerate() {
        let pair = text(e, "folder").zip(e.get("snippets").and_then(string_list));
        let (folder, names) = pair.with_context(|| {
            format!(
                "attached_snippets[{i}] is not a mapping with a string \"folder\" and a list of \
                 strings \"snippets\""
            )
        })?;
        if found.attached.insert(folder, names).is_some() {
            bail!("attached_snippets[{i}] repeats the folder of an earlier entry");
        }
    }
    if let Some(list) = v.get("snippets") {
        let entries = list
            .as_array()
            .context("\"snippets\" is not a list of mappings with string \"name\" and \"dir\"")?;
        for (i, e) in entries.iter().enumerate() {
            let (name, dir) = text(e, "name").zip(text(e, "dir")).with_context(|| {
                format!("snippets[{i}] is not a mapping with string \"name\" and \"dir\"")
            })?;
            found.exported.push(SnippetEntry { name, dir });
        }
    }
    if let Some(list) = v.get("skipped_snippets") {
        found.skipped =
            string_list(list).context("\"skipped_snippets\" is not a list of strings")?;
    }
    if let Some(list) = v.get("snippet_collections") {
        found.collections =
            string_list(list).context("\"snippet_collections\" is not a list of strings")?;
        // A name this version does not know would be a file that is never
        // read, so its objects would drop out of every comparison unseen.
        for (i, name) in found.collections.iter().enumerate() {
            if crate::client::snippet_collection_named(name).is_none() {
                bail!(
                    "snippet_collections[{i}] is not a collection this version of scmuggler \
                     reads for a snippet (a collection that is not bound to folders, or the \
                     pre rule collection of a rulebase, such as `security-rules`)"
                );
            }
        }
    }
    Ok(Some(found))
}

/// True for a directory name `folders::dir_name` can write: not empty, no
/// `.` or space at either end, no manifest file name, no device name
/// Windows reserves (with or without an extension), and only ASCII letters,
/// digits, `-`, `_`, `%`, space, and `.`.
fn is_plain_dir(f: &str) -> bool {
    let edge = |c: Option<char>| matches!(c, None | Some(' ' | '.'));
    !edge(f.chars().next())
        && !edge(f.chars().last())
        && !f.eq_ignore_ascii_case(MANIFEST)
        && !f.eq_ignore_ascii_case(OLD_MANIFEST)
        && !crate::folders::is_windows_device(f)
        && f.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_% .".contains(c))
}

/// Each entry of `files` is the path of a collection file below the
/// snapshot root: one to three parts joined with `/`, each a plain
/// directory name, the last ending in `.yaml`, so no entry can name a file
/// outside the snapshot. The list is sorted and holds no entry twice.
fn check_files(m: &Manifest) -> Result<()> {
    let Some(files) = &m.files else {
        return Ok(());
    };
    // Without `collections` a reader falls back to the collections of the
    // first exports, and a file list would make each of their missing
    // files an empty collection; no export writes that combination.
    if m.collections.is_empty() {
        bail!("the manifest has `files` and no `collections`, so it cannot be told which collections its places hold; export again");
    }
    for (i, f) in files.iter().enumerate() {
        let parts: Vec<&str> = f.split('/').collect();
        let named = parts.last().and_then(|l| l.strip_suffix(".yaml"));
        let plain = (parts.len() == 2 || [SNIPPETS_DIR, TENANT_DIR].contains(&parts[0]))
            && (2..=3).contains(&parts.len())
            && parts[..parts.len() - 1].iter().all(|p| is_plain_dir(p))
            && named.is_some_and(is_plain_dir);
        if !plain {
            bail!(
                "files[{i}] is no path of a collection file (a folder directory, or \
                 `snippets/<dir>` or `tenant/<api>`, and a file name that ends in .yaml)"
            );
        }
    }
    if files.windows(2).any(|w| w[0] >= w[1]) {
        bail!("\"files\" is not sorted, or names a file twice");
    }
    Ok(())
}

/// A snippet's `dir` becomes a directory name under `snippets/`, so it
/// follows the rules of a folder's `dir`. Two entries may not share a name
/// or a directory. When the snapshot holds snippet rules, no folder may use
/// the directory `snippets`; `folders::dir_name` never writes that name.
fn check_snippets(m: &Manifest) -> Result<()> {
    let Some(snippets) = &m.snippets else {
        return Ok(());
    };
    for (i, entry) in snippets.exported.iter().enumerate() {
        if !is_plain_dir(&entry.dir) {
            bail!(
                "snippets[{i}] has no plain directory name (the rules are those of a folder's \
                 `dir`)"
            );
        }
        if entry.name.is_empty() {
            bail!("snippets[{i}] has an empty name");
        }
    }
    let named = snippets
        .exported
        .iter()
        .map(|e| (e.name.as_str(), e.dir.as_str()));
    if let Some(repeat) = first_repeat(named) {
        match repeat {
            Repeat::Name(i, j) => bail!("snippets[{i}] has the same name as snippets[{j}]"),
            Repeat::Dir(i, j) => bail!(
                "snippets[{i}] has the same directory as snippets[{j}], or one that differs \
                 only in letter case"
            ),
        }
    }
    // A snippet the manifest says it left out as predefined content cannot
    // be one whose objects it holds: a comparison would take that
    // snippet's objects and folder copies out, and a real change in them
    // would read as no difference.
    let locked: HashSet<&str> = m
        .without_predefined
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    if let Some(i) = snippets
        .exported
        .iter()
        .position(|e| locked.contains(e.name.as_str()))
    {
        bail!(
            "snippets[{i}] is also listed under `predefined_snippets`, which names the snippets \
             this snapshot left out; a snapshot cannot hold a snippet it left out, so export it \
             again"
        );
    }
    if !snippets.exported.is_empty() {
        if let Some(i) = m
            .folders
            .iter()
            .position(|f| f.dir.eq_ignore_ascii_case(SNIPPETS_DIR))
        {
            bail!(
                "folders[{i}] uses the directory `{SNIPPETS_DIR}`, which holds the snippet rules \
                 of this snapshot"
            );
        }
    }
    Ok(())
}

/// A folder's `dir` becomes a directory name under the snapshot root, so it
/// may hold only what `folders::dir_name` writes: ASCII letters, digits,
/// `-`, `_`, `%`, and a space or `.` that is neither first nor last. That
/// leaves out path separators, a Windows drive prefix (`C:x`, which
/// `Path::join` would take as a new base), and every character
/// `text::printable` would escape. A re-export deletes the directories the
/// previous manifest lists, so a `dir` that starts with `.` (`.git`) or is a
/// manifest file name is refused as well. Two entries may not share a name,
/// and their directories must differ in more than letter case, so that no
/// two folders read or replace the same directory. The error gives the
/// index, not the text, because the text may hold such characters.
fn check_folders(folders: &[FolderEntry]) -> Result<()> {
    for (i, entry) in folders.iter().enumerate() {
        if !is_plain_dir(&entry.dir) {
            bail!(
                "folders[{i}] has no plain directory name: it is empty, starts or ends \
                 with `.` or a space, is a manifest file name, or has a character other \
                 than ASCII letters, digits, `-`, `_`, `%`, space, and `.` (a path \
                 separator, `:`, a control character, or a character outside ASCII, \
                 for example)"
            );
        }
        if entry.name.is_empty() {
            bail!("folders[{i}] has an empty name");
        }
    }
    let named = folders.iter().map(|e| (e.name.as_str(), e.dir.as_str()));
    match first_repeat(named) {
        Some(Repeat::Name(i, j)) => bail!("folders[{i}] has the same name as folders[{j}]"),
        Some(Repeat::Dir(i, j)) => bail!(
            "folders[{i}] has the same directory as folders[{j}], or one that differs only in \
             letter case"
        ),
        None => Ok(()),
    }
}

/// The first entry, by index, whose name or lower-case directory an earlier
/// entry has, with the index of that earlier entry. A name is checked
/// before a directory, as the pairwise check did.
enum Repeat {
    Name(usize, usize),
    Dir(usize, usize),
}

fn first_repeat<'a>(entries: impl Iterator<Item = (&'a str, &'a str)>) -> Option<Repeat> {
    let mut names: HashMap<&str, usize> = HashMap::new();
    let mut dirs: HashMap<String, usize> = HashMap::new();
    for (i, (name, dir)) in entries.enumerate() {
        if let Some(&j) = names.get(name) {
            return Some(Repeat::Name(i, j));
        }
        let lower = dir.to_lowercase();
        if let Some(&j) = dirs.get(&lower) {
            return Some(Repeat::Dir(i, j));
        }
        names.insert(name, i);
        dirs.insert(lower, i);
    }
    None
}

/// What a snapshot holds in place of a secret (`Collection::secrets`). The
/// text is the same whatever the server sent, so a snapshot never holds a
/// password, a key, or the hashed or encrypted form of one.
pub const SECRET_PLACEHOLDER: &str = "<secret not exported>";

/// The `snippet` value of the predefined catalog entries that a collection
/// with `drop_predefined` leaves out.
const PREDEFINED_SNIPPET: &str = "predefined-snippet";

/// Canonical form of one listing: leaves out the predefined catalog entries
/// of a collection that says so, strips `STRIP_KEYS` and the collection's
/// own `strip` keys from the top level of each item (a dotted `strip` key
/// only at its path inside the item), puts
/// `SECRET_PLACEHOLDER` in place of every value at a `secrets` path, sorts
/// the members of the arrays the collection declares as `sets` at any
/// depth, and, unless the collection is `ordered`, sorts the items. An
/// ordered collection (a rulebase) keeps the order the server listed it in,
/// because that order is part of the config.
pub fn canonicalize(items: Vec<Value>, c: &Collection) -> Vec<Value> {
    canonicalize_keeping(items, c, false)
}

/// As `canonicalize`; with `keep_secrets` a value at a `secrets` path
/// stays when it is in the stored form (`is_stored_secret`). Every other
/// value there is still replaced by the placeholder.
pub fn canonicalize_keeping(
    mut items: Vec<Value>,
    c: &Collection,
    keep_secrets: bool,
) -> Vec<Value> {
    if c.drop_predefined {
        items.retain(|i| i.get("snippet").and_then(Value::as_str) != Some(PREDEFINED_SNIPPET));
    }
    for item in &mut items {
        if let Some(obj) = item.as_object_mut() {
            for k in STRIP_KEYS {
                obj.remove(*k);
            }
        }
        if item.as_object().is_some() {
            for k in c.strip {
                let parts: Vec<&str> = k.split('.').collect();
                strip_path(item, &parts);
            }
        }
        if !c.secrets.is_empty() {
            let kept: &dyn Fn(&Value) -> bool = &is_kept_secret;
            hide_below(
                item,
                &mut Vec::new(),
                c.secrets,
                None,
                keep_secrets.then_some(kept),
            );
        }
        sort_sets(item, &mut Vec::new(), c.sets);
    }
    if !c.ordered {
        items.sort_by_cached_key(sort_key);
    }
    items
}

/// Removes the key a dotted strip key names from inside an item: `parts`
/// are the object keys from `v` down, and an array on the way adds no part,
/// so `members.id` names the `id` of each object in `members`.
fn strip_path(v: &mut Value, parts: &[&str]) {
    match v {
        Value::Array(members) => members.iter_mut().for_each(|m| strip_path(m, parts)),
        Value::Object(map) => match parts {
            [last] => {
                map.remove(*last);
            }
            [first, rest @ ..] => {
                if let Some(child) = map.get_mut(*first) {
                    strip_path(child, rest);
                }
            }
            [] => {}
        },
        _ => {}
    }
}

/// Takes out of `item` what the dotted strip keys of `strip` name. A
/// snapshot from before such a key was stripped still holds the value,
/// and a side that reads it leaves it out as an export does now.
pub fn strip_nested(item: &mut Value, strip: &[&str]) {
    for key in strip.iter().filter(|k| k.contains('.')) {
        strip_path(item, &key.split('.').collect::<Vec<_>>());
    }
}

/// True when `item` holds the key a strip key names: a top-level key, or
/// for a dotted strip key the key at that path, where an array on the way
/// adds no part.
pub fn holds_strip_key(item: &Value, key: &str) -> bool {
    fn walk(v: &Value, parts: &[&str]) -> bool {
        match v {
            Value::Array(members) => members.iter().any(|m| walk(m, parts)),
            Value::Object(map) => match parts {
                [last] => map.contains_key(*last),
                [first, rest @ ..] => map.get(*first).is_some_and(|c| walk(c, rest)),
                [] => false,
            },
            _ => false,
        }
    }
    match item {
        Value::Object(_) => walk(item, &key.split('.').collect::<Vec<_>>()),
        _ => false,
    }
}

/// True when the object keys `path` match the dotted `pattern`, in which a
/// part `*` stands for any one key.
fn path_matches(pattern: &str, path: &[&str]) -> bool {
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
fn secret_at(pattern: &str, path: &[&str], owner: Option<&str>) -> bool {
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

fn hide_below<'a>(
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

/// Takes the `snippet` key off the settings a folder holds as its own.
/// The API lists them with the snippet their inherited form comes from
/// (seen live for the decryption settings: `folder` is the folder itself
/// and `snippet` is `default`, which is attached to the root). An item
/// whose snippet is attached to this very folder is the snippet's own and
/// stays as it is, and so is one that names another folder.
pub fn own_settings(item: &mut Value, folder: &str, attached_here: &[String]) {
    let own = item.get("folder").and_then(Value::as_str) == Some(folder);
    let from = item.get("snippet").and_then(Value::as_str);
    let of_this_folder = from.is_some_and(|s| attached_here.iter().any(|a| a == s));
    if own && from.is_some() && !of_this_folder {
        if let Some(fields) = item.as_object_mut() {
            fields.remove("snippet");
        }
    }
}

/// The first version whose exports store a folder's own settings of a
/// collection that is addressed by its folder as the folder's own object.
/// An older snapshot may lack them although the tenant had them.
pub const OWN_SETTINGS_SINCE: (u32, u32) = (0, 2);

/// Whether a snapshot of `tool_version` was written by a version from
/// `OWN_SETTINGS_SINCE` on.
pub fn stores_own_settings(tool_version: &str) -> bool {
    written_since(tool_version, OWN_SETTINGS_SINCE)
}

/// Whether `tool_version` is `since` or later. A version that cannot be
/// read counts as old.
pub fn written_since(tool_version: &str, since: (u32, u32)) -> bool {
    let mut parts = tool_version.split('.').map(|p| p.parse::<u32>().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) => (major, minor) >= since,
        _ => false,
    }
}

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

/// Sorts the members of every array whose path is in `sets`. `path` holds
/// the object keys from the item down to `v`; an array adds no part, so
/// `entries.tag` names the `tag` array of each object in `entries`. Only an
/// array of strings is sorted (by code point, duplicates kept); any other
/// content is left as it is.
fn sort_sets<'a>(v: &'a mut Value, path: &mut Vec<&'a str>, sets: &[&str]) {
    match v {
        Value::Object(map) => {
            for (k, child) in map.iter_mut() {
                path.push(k);
                sort_sets(child, path, sets);
                path.pop();
            }
        }
        Value::Array(members) => {
            let is_set = sets.iter().any(|s| s.split('.').eq(path.iter().copied()));
            if is_set && members.iter().all(|m| m.as_str().is_some()) {
                members.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
            for m in members {
                sort_sets(m, path, sets);
            }
        }
        _ => {}
    }
}

/// Identifies an object within one collection file. A folder listing also
/// returns objects inherited from ancestor folders and snippets, so the same
/// name can appear once per defining `folder`/`snippet`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectKey {
    /// `None` for an object without a string `name`.
    pub name: Option<String>,
    pub folder: String,
    pub snippet: Option<String>,
}

impl ObjectKey {
    /// An object without a string `folder` counts as defined in the listed
    /// folder, so it pairs with a copy that names that folder.
    pub fn of(v: &Value, listed_folder: &str) -> Self {
        let field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        ObjectKey {
            name: field("name"),
            folder: field("folder").unwrap_or_else(|| listed_folder.to_string()),
            snippet: field("snippet"),
        }
    }

    /// The key of an object of the collection `collection`, which says what
    /// identifies its objects (`Collection::key_of`): the name, another
    /// field, or nothing but the folder for a settings object. A collection
    /// the registry does not know is keyed by `name`.
    pub fn keyed(collection: &str, v: &Value, listed_folder: &str) -> Self {
        let mut key = Self::of(v, listed_folder);
        if let Some((_, c)) = crate::client::collection_named(collection) {
            key.name = c.key_of(v);
        }
        key
    }
}

/// What `IdMap::get` knows about an object.
#[derive(Debug, PartialEq, Eq)]
pub enum IdLookup<'a> {
    /// Every listing that held the object gave this id.
    Known(&'a str),
    /// The listings gave more than one id for this key, so the id does not
    /// say which object is meant.
    Ambiguous,
    /// No listing held the object with a string `id` (predefined services
    /// have none).
    Unknown,
}

/// The ids the tenant gave its objects, by collection and object key. It is
/// built from the raw listings while they are exported and lives in memory
/// only: `canonicalize` strips `id`, so no snapshot file holds one.
#[derive(Debug, Default)]
pub struct IdMap {
    ids: BTreeMap<(String, ObjectKey), BTreeSet<String>>,
    /// The ids of the snippet markers in the rule listings, by collection
    /// and key. A marker is not addressed by a write; a rule can be moved
    /// to right below one (seen live).
    markers: BTreeMap<(String, ObjectKey), BTreeSet<String>>,
    /// The revisions the tenant listed for each tenant-level object, by
    /// API, collection, and name, lowest revision first.
    tenant: BTreeMap<(String, String, String), Vec<scope::Listed>>,
}

impl IdMap {
    /// Records the string `id` of each item of one raw listing of
    /// `listed_folder`. An inherited object is listed in every descendant
    /// folder under the same key, and all of those listings feed one entry.
    pub fn record(&mut self, collection: &str, listed_folder: &str, items: &[Value]) {
        for item in items {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                self.ids
                    .entry((
                        collection.to_string(),
                        ObjectKey::keyed(collection, item, listed_folder),
                    ))
                    .or_default()
                    .insert(id.to_string());
            }
        }
    }

    /// Records the id of each snippet marker in `items`, one raw rule
    /// listing of `listed_folder`.
    pub fn record_markers(&mut self, collection: &str, listed_folder: &str, items: &[Value]) {
        for item in items {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                let key = ObjectKey::keyed(collection, item, listed_folder);
                let ids = self.markers.entry((collection.to_string(), key));
                ids.or_default().insert(id.to_string());
            }
        }
    }

    /// The id of the marker `key` in `collection`, when every listing gave
    /// the same one.
    pub fn marker(&self, collection: &str, key: &ObjectKey) -> Option<&str> {
        let ids = self.markers.get(&(collection.to_string(), key.clone()))?;
        match ids.len() {
            1 => ids.iter().next().map(String::as_str),
            _ => None,
        }
    }

    /// The id to address `key` with in `collection`. The import planner
    /// asks for the target of an update, a delete, and a move.
    pub fn get(&self, collection: &str, key: &ObjectKey) -> IdLookup<'_> {
        let ids = self.ids.get(&(collection.to_string(), key.clone()));
        let mut ids = ids.into_iter().flatten();
        match (ids.next(), ids.next()) {
            (None, _) => IdLookup::Unknown,
            (Some(id), None) => IdLookup::Known(id),
            (Some(_), Some(_)) => IdLookup::Ambiguous,
        }
    }

    /// Drops what was recorded for one tenant-level collection.
    pub fn forget_tenant(&mut self, api: &str, collection: &str) {
        self.tenant
            .retain(|(a, c, _), _| a != api || c != collection);
    }

    /// Records one listed revision of a tenant-level object.
    pub fn record_tenant(&mut self, api: &str, collection: &str, listed: scope::Listed) {
        let key = (api.to_string(), collection.to_string(), listed.name.clone());
        let revisions = self.tenant.entry(key).or_default();
        revisions.push(listed);
        revisions.sort_by_key(|l| l.revision);
    }

    /// Every revision the tenant listed for a tenant-level object, lowest
    /// first; the last one is the current object. Empty when the tenant did
    /// not list the name with an id.
    pub fn revisions(&self, api: &str, collection: &str, name: &str) -> &[scope::Listed] {
        let key = (api.to_string(), collection.to_string(), name.to_string());
        self.tenant.get(&key).map_or(&[], Vec::as_slice)
    }

    /// Every tenant-level object of one collection with the revisions the
    /// tenant listed for it.
    pub fn tenant_objects<'a>(
        &'a self,
        api: &'a str,
        collection: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a [scope::Listed])> {
        self.tenant
            .iter()
            .filter(move |((a, c, _), _)| a == api && c == collection)
            .map(|((_, _, name), revisions)| (name.as_str(), revisions.as_slice()))
    }

    /// Number of objects with a known or ambiguous id.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Number of keys the listings gave more than one id for.
    pub fn ambiguous(&self) -> usize {
        self.ids.values().filter(|ids| ids.len() > 1).count()
    }
}

/// Sort key computed after stripping, so it depends only on content that is
/// written out. The last part is the item as compact JSON, which is stable
/// because object keys are always serialized in sorted order.
fn sort_key(v: &Value) -> (String, String, String, String) {
    let field = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    (
        field("name"),
        field("folder"),
        field("snippet"),
        v.to_string(),
    )
}

pub const MANIFEST: &str = "manifest.yaml";

/// Directory under the snapshot root that holds one directory per snippet.
/// `folders::dir_name` encodes a folder of this name, so no folder directory
/// can take its place.
pub const SNIPPETS_DIR: &str = "snippets";

/// The directory of a snippet's files relative to the snapshot root, also
/// the key of those files in a snapshot held in memory. A folder directory
/// has no `/`, so the two never collide.
pub fn snippet_dir(dir: &str) -> String {
    format!("{SNIPPETS_DIR}/{dir}")
}

/// Directory under the snapshot root that holds one directory per
/// tenant-level API. `folders::dir_name` encodes a folder of this name, so no
/// folder directory can take its place.
pub const TENANT_DIR: &str = "tenant";

/// The directory of an API's files relative to the snapshot root, also the
/// key of those files in a snapshot held in memory.
pub fn tenant_dir(api: &str) -> String {
    format!("{TENANT_DIR}/{api}")
}

/// Manifest file name of snapshots written before item 5.
pub const OLD_MANIFEST: &str = "manifest.json";

/// A path as error messages print it, with control and bidi characters
/// escaped.
fn shown(path: impl AsRef<Path>) -> String {
    text::printable(&path.as_ref().display().to_string())
}

fn collection_path(dir: &Path, name: &str) -> std::path::PathBuf {
    dir.join(format!("{name}.yaml"))
}

/// The most bytes one snapshot file may hold. The largest file of a full
/// export of the lab tenant is far below it; the cap keeps a sparse file or
/// a device from filling memory before the parser sees a byte.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Reads one snapshot file as text, `Ok(None)` when nothing is at `path`.
/// A symbolic link, anything that is no regular file, and a file of more
/// than `MAX_FILE_BYTES` are errors, so a snapshot can neither make a
/// reader take another directory's file for its own nor read a device. The
/// file that is opened must be the one that was checked.
fn read_file(path: &Path) -> Result<Option<String>> {
    use std::io::Read;
    let checked = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", shown(path))),
    };
    if checked.file_type().is_symlink() {
        bail!(
            "read {}: it is a symbolic link, and a snapshot file must be a regular file of the \
             snapshot",
            shown(path)
        );
    }
    if !checked.is_file() {
        bail!("read {}: it is no regular file", shown(path));
    }
    if checked.len() > MAX_FILE_BYTES {
        bail!(
            "read {}: the file has {} bytes, and a snapshot file may have at most {MAX_FILE_BYTES}",
            shown(path),
            checked.len()
        );
    }
    let file = std::fs::File::open(path).with_context(|| format!("read {}", shown(path)))?;
    let opened = file
        .metadata()
        .with_context(|| format!("read {}", shown(path)))?;
    if !same_file(&checked, &opened) {
        bail!("read {}: the file changed while it was opened", shown(path));
    }
    let mut raw = String::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("read {}", shown(path)))?;
    if raw.len() as u64 > MAX_FILE_BYTES {
        bail!(
            "read {}: the file has more than {MAX_FILE_BYTES} bytes, the most a snapshot file \
             may have",
            shown(path)
        );
    }
    Ok(Some(raw))
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino() && b.is_file()
}

#[cfg(not(unix))]
fn same_file(_: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    b.is_file()
}

/// Whether `rel` (parts joined with `/`) below `root` is a directory,
/// looked at part by part without following a symbolic link: `Ok(false)`
/// when a part is missing, and an error for a link or a part that is no
/// directory. `root` itself may be a link.
pub fn real_dir(root: &Path, rel: &str) -> Result<bool> {
    let mut at = root.to_path_buf();
    for part in rel.split('/') {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() => bail!(
                "{}: it is a symbolic link, and a snapshot directory must be a directory of the \
                 snapshot",
                shown(&at)
            ),
            Ok(m) if m.is_dir() => {}
            Ok(_) => bail!("{}: it is no directory", shown(&at)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).with_context(|| format!("read {}", shown(&at))),
        }
    }
    Ok(true)
}

/// Reads the collection file `rel/name.yaml` of a snapshot whose manifest
/// may have a file list (`files`). Without one this is
/// `read_collection_in`. With one, a file the list names must exist, a
/// file it does not name must not exist, and a file the list leaves out
/// reads as an empty collection when `held` says the manifest holds that
/// collection there, and as no file otherwise.
pub fn read_listed(
    root: &Path,
    rel: &str,
    name: &str,
    files: Option<&[String]>,
    held: bool,
) -> Result<Option<Vec<Value>>> {
    let Some(files) = files else {
        return read_collection_in(root, rel, name);
    };
    let path = format!("{rel}/{name}.yaml");
    let listed = files.binary_search(&path).is_ok();
    let found = read_collection_in(root, rel, name)?;
    let shown = || text::printable(&root.join(&path).display().to_string());
    match (listed, found) {
        (true, Some(items)) => Ok(Some(items)),
        (true, None) => bail!(
            "{}: manifest.yaml lists this file, and the snapshot does not have it; the \
             snapshot is incomplete, so export it again",
            shown()
        ),
        (false, Some(_)) => bail!(
            "{}: the file list of manifest.yaml does not name this file, so it does not belong \
             to the snapshot; remove it or export again",
            shown()
        ),
        (false, None) => Ok(held.then(Vec::new)),
    }
}

/// `read_collection_if_present` for the directory `rel` below `root`,
/// which `real_dir` checks first; a missing directory holds no file.
pub fn read_collection_in(root: &Path, rel: &str, name: &str) -> Result<Option<Vec<Value>>> {
    match real_dir(root, rel)? {
        true => read_collection_if_present(&root.join(rel), name),
        false => Ok(None),
    }
}

/// The file in a tenant-level API's directory that names, for a snapshot
/// that leaves out what SCM ships with (`Manifest::without_predefined`),
/// the objects of each collection of that API it left out: a mapping from
/// a collection name to the sorted keys (`TenantCollection::key_of`) of
/// those objects, the objects below a locked parent included. Every
/// collection the API was read for is in it, also with an empty list. A
/// test pins that no `TenantCollection` is called `left_out`, so the file
/// never takes the place of a collection file.
pub const LEFT_OUT_FILE: &str = "left_out";

/// The keys of the left-out objects of one API, by collection.
pub type LeftOutKeys = BTreeMap<String, Vec<String>>;

/// Writes `tenant/<api>/left_out.yaml` into `dir`, the API's directory.
pub fn write_left_out(dir: &Path, keys: &LeftOutKeys) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = collection_path(dir, LEFT_OUT_FILE);
    let map: BTreeMap<String, Value> = keys
        .iter()
        .map(|(c, names)| {
            let mut sorted: Vec<&String> = names.iter().collect();
            sorted.sort();
            sorted.dedup();
            let list = sorted
                .into_iter()
                .map(|n| Value::from(n.as_str()))
                .collect();
            (c.clone(), Value::Array(list))
        })
        .collect();
    let out = yaml::emit(&Value::Object(map));
    std::fs::write(&path, out).with_context(|| format!("write {}", shown(&path)))
}

/// Reads the left-out keys of one API from `dir`, its directory: `None`
/// when the file is missing. A file that is no mapping of collection names
/// to lists of strings is an error.
pub fn read_left_out(dir: &Path) -> Result<Option<BTreeMap<String, BTreeSet<String>>>> {
    let path = collection_path(dir, LEFT_OUT_FILE);
    let Some(raw) = read_file(&path)? else {
        return Ok(None);
    };
    let parsed = yaml::parse(&raw).with_context(|| format!("parse {}", shown(&path)))?;
    let Value::Object(map) = parsed else {
        bail!(
            "parse {}: expected a mapping of collection names to lists of keys",
            shown(&path)
        );
    };
    let mut found = BTreeMap::new();
    for (collection, keys) in map {
        let keys = string_list(&keys).with_context(|| {
            format!(
                "parse {}: the entry of a collection is not a list of strings",
                shown(&path)
            )
        })?;
        found.insert(collection, keys.into_iter().collect());
    }
    Ok(Some(found))
}

pub fn write_collection(dir: &Path, name: &str, items: &[Value]) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = collection_path(dir, name);
    let out = yaml::emit(&Value::Array(items.to_vec()));
    std::fs::write(&path, out).with_context(|| format!("write {}", shown(&path)))
}

/// Test builds: turns a snapshot with a file list into one of the older
/// form, which writes every file: each collection the manifest holds in a
/// folder, a snippet, or a tenant-level API gets an empty file where it has
/// none, and the manifest loses `files` and its marker. Tests that edit a
/// manifest by hand into an older form start from this.
#[cfg(test)]
pub fn write_every_file(root: &Path) {
    let (mut m, children) = read_manifest_marked(root).unwrap();
    let Some(files) = m.files.take() else { return };
    let write = |rel: String, name: &str| {
        if files.binary_search(&format!("{rel}/{name}.yaml")).is_err() {
            write_collection(&root.join(&rel), name, &[]).unwrap();
        }
    };
    for entry in &m.folders {
        for c in crate::client::all_collections() {
            if m.may_hold(c.name)
                && c.serves(&entry.name)
                && !entry.unavailable.iter().any(|u| u == c.name)
            {
                write(entry.dir.clone(), c.name);
            }
        }
    }
    if let Some(snippets) = &m.snippets {
        for entry in &snippets.exported {
            for name in snippets.held() {
                write(snippet_dir(&entry.dir), name);
            }
        }
    }
    for entry in m.tenant.iter().flatten() {
        for c in entry.collections.iter().filter(|c| entry.holds(c)) {
            write(tenant_dir(&entry.api), c);
        }
    }
    write_manifest_marked(root, &m, children).unwrap();
}

/// Test builds: reads a collection file. A missing file that the file
/// list of the snapshot's manifest (`files`, found one or two directories
/// up) leaves out reads as empty where the manifest holds the collection,
/// as `read_listed` reads it.
#[cfg(test)]
pub fn read_collection(dir: &Path, name: &str) -> Result<Vec<Value>> {
    let path = collection_path(dir, name);
    if !path.exists() {
        for root in dir.ancestors().skip(1).take(2) {
            if !root.join(MANIFEST).exists() {
                continue;
            }
            let m = read_manifest(root)?;
            let Some(files) = &m.files else { break };
            let rel = dir
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let held = if let Some(api) = rel.strip_prefix("tenant/") {
                m.tenant_entry(api).is_some_and(|e| e.holds(name))
            } else if let Some(d) = rel.strip_prefix("snippets/") {
                m.snippets.as_ref().is_some_and(|s| {
                    s.exported.iter().any(|e| e.dir == d) && s.held().contains(&name)
                })
            } else {
                m.folders.iter().find(|f| f.dir == rel).is_some_and(|f| {
                    m.may_hold(name)
                        && !f.unavailable.iter().any(|u| u == name)
                        && crate::client::collection_named(name)
                            .is_some_and(|(_, c)| c.serves(&f.name))
                })
            };
            if held && files.binary_search(&format!("{rel}/{name}.yaml")).is_err() {
                return Ok(Vec::new());
            }
        }
    }
    let raw = read_file(&path)?
        .ok_or_else(not_found)
        .with_context(|| format!("read {}", shown(&path)))?;
    parse_collection(&path, &raw)
}

fn not_found() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::NotFound)
}

/// Like `read_collection`, but a missing file is `Ok(None)`. Every other read
/// or parse error is returned, so a corrupt file never reads as an empty one.
/// A missing file next to a `<name>.json` from an older version is an error
/// too, so a half-converted snapshot does not read as empty.
pub fn read_collection_if_present(dir: &Path, name: &str) -> Result<Option<Vec<Value>>> {
    let path = collection_path(dir, name);
    let Some(raw) = read_file(&path)? else {
        let old = dir.join(format!("{name}.json"));
        if old.is_file() {
            bail!(
                "read {}: not found, but {} is there, so this folder holds JSON files from an \
                 older scmuggler; snapshots are YAML now, so export it again",
                shown(&path),
                shown(&old)
            );
        }
        return Ok(None);
    };
    parse_collection(&path, &raw).map(Some)
}

fn parse_collection(path: &Path, raw: &str) -> Result<Vec<Value>> {
    let Value::Array(items) = yaml::parse(raw).with_context(|| format!("parse {}", shown(path)))?
    else {
        bail!(
            "parse {}: expected a YAML sequence of mappings",
            shown(path)
        );
    };
    if let Some(i) = items.iter().position(|v| v.as_object().is_none()) {
        bail!(
            "parse {}: expected a YAML sequence of mappings, but item {i} is not a mapping",
            shown(path)
        );
    }
    Ok(items)
}

pub fn write_manifest(dir: &Path, m: &Manifest) -> Result<()> {
    write_manifest_marked(dir, m, false)
}

/// The manifest key that says the folders of `filter` were exported with
/// every folder below them (an export with `--folder` and without
/// `--no-children`), so a folder the tenant later adds below one of them is
/// in the scope of the snapshot. It is written only next to a `filter`, as
/// `true`. A reader that does not know it reads only the folders `filter`
/// lists, as before.
pub const FILTER_CHILDREN: &str = "filter_children";

/// `write_manifest`, with `FILTER_CHILDREN` when `filter_children` is set
/// and the manifest has a `filter`.
pub fn write_manifest_marked(dir: &Path, m: &Manifest, filter_children: bool) -> Result<()> {
    check_folders(&m.folders).context("write manifest.yaml")?;
    check_snippets(m).context("write manifest.yaml")?;
    check_tenant(m).context("write manifest.yaml")?;
    let mut value = m.to_value();
    if let (true, false, Value::Object(map)) = (filter_children, m.filter.is_empty(), &mut value) {
        map.insert(FILTER_CHILDREN.into(), Value::Bool(true));
    }
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join(MANIFEST), yaml::emit(&value)).context("write manifest.yaml")
}

pub fn read_manifest(dir: &Path) -> Result<Manifest> {
    read_manifest_marked(dir).map(|(m, _)| m)
}

/// `read_manifest`, and whether the manifest has `FILTER_CHILDREN`. A value
/// other than a boolean, and the key without a `filter`, fail to load.
pub fn read_manifest_marked(dir: &Path) -> Result<(Manifest, bool)> {
    let path = dir.join(MANIFEST);
    let raw = match read_file(&path)? {
        Some(raw) => raw,
        None if dir.join(OLD_MANIFEST).is_file() => {
            bail!(
                "read {}: not found, but {OLD_MANIFEST} is there, so this is a JSON snapshot \
                 from an older scmuggler; snapshots are YAML now, so export it again",
                shown(&path)
            );
        }
        None => return Err(not_found()).with_context(|| format!("read {}", shown(&path))),
    };
    let parse_context = || format!("parse {}", shown(&path));
    let v = yaml::parse(&raw).with_context(parse_context)?;
    let m = Manifest::from_value(&v).with_context(parse_context)?;
    let children = match v.get(FILTER_CHILDREN) {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!(
            "{}: \"{FILTER_CHILDREN}\" is not a boolean",
            parse_context()
        ),
    };
    if children && m.filter.is_empty() {
        bail!(
            "{}: \"{FILTER_CHILDREN}\" is set, and there is no \"filter\"",
            parse_context()
        );
    }
    Ok((m, children))
}

/// Reads the manifest of a snapshot written before item 5 (`manifest.json`).
/// Collections of such a snapshot are not readable any more; this exists so
/// `export` can tell an old snapshot from an unrelated directory.
pub fn read_old_manifest(dir: &Path) -> Result<Manifest> {
    let path = dir.join(OLD_MANIFEST);
    let raw = read_file(&path)?
        .ok_or_else(not_found)
        .with_context(|| format!("read {}", shown(&path)))?;
    let parse_context = || format!("parse {}", shown(&path));
    let v = json::parse(&raw).with_context(parse_context)?;
    Manifest::from_value(&v).with_context(parse_context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::collection;
    use crate::json::json;

    const PLAIN: Collection = collection("things", "");

    fn fixture_items(name: &str) -> Vec<Value> {
        let (_, c) = crate::client::collection_named(name).expect("a registry collection");
        crate::client::fixture_items(c)
    }

    /// The fixture of every collection that declares secrets holds the
    /// text `example-secret-value` at each kind of place its entry names.
    /// None of it may reach the snapshot text, whatever the collection.
    #[test]
    fn no_secret_of_any_secret_bearing_collection_reaches_the_snapshot() {
        let bearing: Vec<&Collection> = crate::client::all_collections()
            .filter(|c| !c.secrets.is_empty())
            .collect();
        let names: Vec<&str> = bearing.iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            [
                "certificates",
                "external-dynamic-lists",
                "http-server-profiles",
                "scep-profiles",
                "ldap-server-profiles",
                "radius-server-profiles",
                "tacacs-server-profiles",
                "mfa-servers",
                "local-users",
                "authentication-profiles",
                "ethernet-interfaces",
                "aggregate-interfaces",
                "layer3-subinterfaces",
                "vlan-interfaces",
                "ike-gateways",
                "bgp-auth-profiles",
                "ospf-auth-profiles",
                "logical-routers",
                "virtual-routers",
                "url-admin-override",
                "autoscale",
                "service-settings",
                "shared-infrastructure-settings",
                "remote-networks",
                "service-connections",
                "agent-profiles",
            ]
        );
        for c in bearing {
            let raw = fixture_items(c.name);
            let before = json::to_string(&Value::Array(raw.clone()));
            let secrets = before.matches("example-secret-value").count();
            assert!(secrets > 0, "{}: the fixture holds no secret", c.name);
            let items = canonicalize(raw, c);
            let text = yaml::emit(&Value::Array(items.clone()));
            assert!(!text.contains("example-secret-value"), "{}: {text}", c.name);
            assert_eq!(
                text.matches(SECRET_PLACEHOLDER).count(),
                secrets,
                "{}: one placeholder per secret\n{text}",
                c.name
            );
            assert!(
                items.iter().all(|i| has_secret_field(i, c.secrets)),
                "{}",
                c.name
            );
            // Every path the registry names is exercised by the fixture, so
            // a path that is dropped from the registry fails this test.
            let mut hit = vec![false; c.secrets.len()];
            for item in &items {
                for (seen, now) in hit.iter_mut().zip(secret_hits(item, c.secrets)) {
                    *seen |= now;
                }
            }
            for (pattern, seen) in c.secrets.iter().zip(hit) {
                assert!(seen, "{}: the fixture has no value at `{pattern}`", c.name);
            }
            assert_eq!(
                yaml::parse(&text).unwrap(),
                Value::Array(items),
                "{}",
                c.name
            );
        }
    }

    /// A list of name and value pairs is hidden but for the entries whose
    /// name is on the allowlist of the pattern (the app settings of an
    /// agent profile). An entry of any other shape is hidden too.
    #[test]
    fn a_secret_pattern_with_an_allowlist_hides_every_other_entry() {
        let c = Collection {
            secrets: &["app.config.value@!connect-method,tunnel-mtu"],
            ..collection("things", "")
        };
        let hidden = SECRET_PLACEHOLDER;
        let raw = json!({"name": "connect-method", "value": "outside the list", "app": {"config": [
            {"name": "connect-method", "value": ["user-logon"]},
            {"name": "tunnel-mtu", "value": [1400]},
            {"name": "Connect-Method", "value": "another letter case"},
            {"name": "connect-method-2", "value": "a longer name"},
            {"name": "agent-user-override-key", "value": ["one", "two"]},
            {"name": "quiet", "value": null},
            {"value": "no name"},
            {"name": 7, "value": "a name that is no string"},
            {"name": "tunnel-mtu", "value": [1400], "note": "another key"},
            {"connect-method": "map style"}
        ]}});
        let items = canonicalize(vec![raw], &c);
        assert_eq!(
            items,
            [
                json!({"name": "connect-method", "value": "outside the list", "app": {"config": [
                    {"name": "connect-method", "value": ["user-logon"]},
                    {"name": "tunnel-mtu", "value": [1400]},
                    {"name": "Connect-Method", "value": hidden},
                    {"name": "connect-method-2", "value": hidden},
                    {"name": "agent-user-override-key", "value": [hidden, hidden]},
                    {"name": "quiet", "value": null},
                    {"value": hidden},
                    {"name": hidden, "value": hidden},
                    {"name": "tunnel-mtu", "value": [1400], "note": hidden},
                    {"connect-method": hidden}
                ]}})
            ]
        );
        assert!(has_secret_field(&items[0], c.secrets));
        let hit = |config: Value| has_secret_field(&json!({"app": {"config": config}}), c.secrets);
        assert!(!hit(json!([{"name": "connect-method", "value": ["x"]}])));
        assert!(!hit(json!([])));
        assert!(hit(json!([{"name": "other", "value": ["x"]}])));
        assert!(hit(json!([{"name": "other", "value": null}])));
        assert!(hit(json!([{"value": ["x"]}])));
        assert!(hit(json!({"connect-method": ["user-logon"]})));
        // The same keys outside the list are no secret.
        assert!(!has_secret_field(
            &json!({"config": [{"name": "other", "value": 1}], "app": {"value": 2}}),
            c.secrets
        ));
    }

    #[test]
    fn a_secret_pattern_matches_by_its_path_and_its_allowlist() {
        let open = "a.b.value@!x,y";
        assert!(!secret_at(open, &["a", "b", "value"], Some("x")));
        assert!(!secret_at(open, &["a", "b", "value"], Some("y")));
        assert!(secret_at(open, &["a", "b", "value"], Some("z")));
        assert!(secret_at(open, &["a", "b", "value"], Some("X")));
        assert!(secret_at(open, &["a", "b", "value"], Some("")));
        assert!(secret_at(open, &["a", "b", "value"], None));
        assert!(secret_at(open, &["a", "b", "other"], Some("x")));
        assert!(!secret_at(open, &["a", "b", "name"], Some("z")));
        assert!(secret_at(open, &["a", "b", "name"], None));
        assert!(!secret_at(open, &["a", "b"], Some("z")));
        assert!(!secret_at(open, &["a", "value"], Some("z")));
        assert!(!secret_at(open, &["a", "b", "value", "deep"], Some("z")));
        assert!(!secret_at(open, &["value"], None));
        assert!(secret_at("a.b", &["a", "b"], None));
        assert!(!secret_at("a.b", &["a", "c"], None));
    }

    #[test]
    fn a_collection_without_secrets_keeps_a_field_named_like_one() {
        let items = canonicalize(vec![json!({"name": "a", "password": "kept"})], &PLAIN);
        assert_eq!(items, [json!({"name": "a", "password": "kept"})]);
        assert!(!has_secret_field(&items[0], PLAIN.secrets));
    }

    #[test]
    fn a_secret_is_replaced_at_its_path_only_and_whatever_its_type() {
        let c = Collection {
            secrets: &[
                "password",
                "server.secret",
                "format.*.headers.value",
                "keys.key",
            ],
            ..collection("things", "")
        };
        let items = canonicalize(
            vec![json!({
                "name": "a",
                "password": {"hashed": "x"},
                "nested": {"password": "not at the path"},
                "server": [{"name": "s1", "secret": "one"}, {"name": "s2", "secret": 7}, {"name": "s3"}],
                "format": {
                    "traffic": {"headers": [{"name": "h", "value": "v1"}], "payload": "p"},
                    "threat": {"headers": [{"name": "h", "value": "v2"}]}
                },
                "keys": {"key": ["k1", "k2", null]},
                "secret": "top level is not server.secret"
            })],
            &c,
        );
        let hidden = SECRET_PLACEHOLDER;
        assert_eq!(
            items,
            [json!({
                "name": "a",
                "password": hidden,
                "nested": {"password": "not at the path"},
                "server": [{"name": "s1", "secret": hidden}, {"name": "s2", "secret": hidden}, {"name": "s3"}],
                "format": {
                    "traffic": {"headers": [{"name": "h", "value": hidden}], "payload": "p"},
                    "threat": {"headers": [{"name": "h", "value": hidden}]}
                },
                "keys": {"key": [hidden, hidden, null]},
                "secret": "top level is not server.secret"
            })]
        );
    }

    /// The server returns a secret hashed or encrypted (seen live), and the
    /// same secret can come back as another text. The snapshot does not
    /// depend on it.
    #[test]
    fn two_spellings_of_one_secret_give_the_same_bytes() {
        let c = Collection {
            secrets: &["password"],
            ..collection("things", "")
        };
        let text = |secret: &str| {
            let item = json!({"id": "1", "name": "a", "password": secret});
            yaml::emit(&Value::Array(canonicalize(vec![item], &c)))
        };
        assert_eq!(text("$5$salt$one"), text("-AQ==other"));
    }

    #[test]
    fn a_secret_field_is_found_by_its_path_and_not_by_the_placeholder_text() {
        let secrets: &[&str] = &["password", "server.secret"];
        let hit = |v: Value| has_secret_field(&v, secrets);
        assert!(hit(json!({"name": "a", "password": (SECRET_PLACEHOLDER)})));
        assert!(hit(json!({"name": "a", "password": "written by hand"})));
        assert!(hit(json!({"name": "a", "password": null})));
        assert!(hit(
            json!({"name": "a", "server": [{"name": "s"}, {"secret": 1}]})
        ));
        assert!(!hit(
            json!({"name": "a", "description": (SECRET_PLACEHOLDER)})
        ));
        assert!(!hit(json!({"name": "a", "server": [{"name": "s"}]})));
        assert!(!hit(json!({"name": "a", "nested": {"password": "x"}})));
        assert_eq!(
            secret_hits(&json!({"server": {"secret": "x"}}), secrets),
            [false, true]
        );
    }

    #[test]
    fn a_null_at_a_secret_path_stays_null_in_the_snapshot() {
        let c = Collection {
            secrets: &["password"],
            ..collection("things", "")
        };
        let items = canonicalize(vec![json!({"name": "a", "password": null})], &c);
        assert_eq!(items, [json!({"name": "a", "password": null})]);
        assert!(has_secret_field(&items[0], c.secrets));
    }

    #[test]
    fn a_secret_path_matches_whole_keys_and_a_star_matches_one_key() {
        assert!(path_matches("a.b", &["a", "b"]));
        assert!(!path_matches("a.b", &["a"]));
        assert!(!path_matches("a", &["a", "b"]));
        assert!(!path_matches("a.b", &["a", "bc"]));
        assert!(path_matches("a.*.c", &["a", "x", "c"]));
        assert!(!path_matches("a.*.c", &["a", "c"]));
        assert!(!path_matches("a.*.c", &["a", "x", "y", "c"]));
    }

    #[test]
    fn the_predefined_catalog_is_left_out_only_where_the_collection_says_so() {
        let (_, apps) = crate::client::collection_named("applications").unwrap();
        let kept = canonicalize(fixture_items("applications"), apps);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["name"], "example-custom-app");
        let (_, services) = crate::client::collection_named("services").unwrap();
        let listed = vec![json!({"name": "service-http", "snippet": "predefined-snippet"})];
        assert_eq!(canonicalize(listed.clone(), services), listed);
    }

    const RULEBASE: Collection = Collection {
        ordered: true,
        strip: &["position"],
        sets: &["source", "profile.members", "entries.tag"],
        ..collection("rules", "")
    };

    fn scratch_dir(name: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::new(name)
    }

    #[test]
    fn canonicalize_strips_ids() {
        let out = canonicalize(vec![json!({"id": "abc-123", "name": "web-01"})], &PLAIN);
        assert_eq!(out, vec![json!({"name": "web-01"})]);
    }

    fn canon_one(item: Value, c: &Collection) -> Value {
        canonicalize(vec![item], c).remove(0)
    }

    #[test]
    fn canonicalize_strips_the_server_ids_and_keeps_the_location_fields() {
        let out = canon_one(
            json!({
                "id": "11111111-1111-4111-8111-111111111111",
                "override_id": "22222222-2222-4222-8222-222222222222",
                "override_loc": "default",
                "override_type": "snippet",
                "folder": "Shared",
                "snippet": "optional-default",
                "name": "prod",
                "position": "pre"
            }),
            &PLAIN,
        );
        assert_eq!(
            out,
            json!({
                "override_loc": "default",
                "override_type": "snippet",
                "folder": "Shared",
                "snippet": "optional-default",
                "name": "prod",
                "position": "pre"
            })
        );
    }

    #[test]
    fn strip_keys_are_removed_from_the_top_level_only() {
        let out = canon_one(
            json!({
                "id": "a",
                "name": "r",
                "position": "pre",
                "nested": {"id": "kept", "override_id": "kept", "position": "kept"},
                "entries": [{"id": "kept", "position": "1"}]
            }),
            &RULEBASE,
        );
        assert_eq!(
            out,
            json!({
                "name": "r",
                "nested": {"id": "kept", "override_id": "kept", "position": "kept"},
                "entries": [{"id": "kept", "position": "1"}]
            })
        );
    }

    #[test]
    fn a_dotted_strip_key_removes_a_server_id_inside_the_members_of_a_site() {
        let (_, sites) = crate::client::collection_named("sites").unwrap();
        let out = canon_one(
            json!({
                "id": "11111111-1111-4111-8111-111111111111",
                "name": "branch",
                "members": [
                    {"id": "22222222-2222-4222-8222-222222222222", "name": "rn", "remote_network": "rn", "mode": "active"},
                    {"name": "rn2", "remote_network": "rn2", "mode": "backup"}
                ],
                "qos": {"id": "kept"}
            }),
            sites,
        );
        assert_eq!(
            out,
            json!({
                "name": "branch",
                "members": [
                    {"name": "rn", "remote_network": "rn", "mode": "active"},
                    {"name": "rn2", "remote_network": "rn2", "mode": "backup"}
                ],
                "qos": {"id": "kept"}
            })
        );
    }

    #[test]
    fn a_dotted_strip_key_removes_the_key_at_its_own_depth_only() {
        let (_, sites) = crate::client::collection_named("sites").unwrap();
        let out = canon_one(
            json!({
                "name": "branch",
                "members": [
                    {"id": "a", "name": "rn", "peer": {"id": "kept below a member"}},
                    {"id": "b", "name": "rn2", "members": [{"id": "kept in a nested list"}]},
                    "a member that is no object",
                    null,
                    [{"id": "c", "name": "in a list inside the list"}]
                ],
                "site": {"members": [{"id": "kept under another key"}]}
            }),
            sites,
        );
        assert_eq!(
            out,
            json!({
                "name": "branch",
                "members": [
                    {"name": "rn", "peer": {"id": "kept below a member"}},
                    {"name": "rn2", "members": [{"id": "kept in a nested list"}]},
                    "a member that is no object",
                    null,
                    [{"name": "in a list inside the list"}]
                ],
                "site": {"members": [{"id": "kept under another key"}]}
            })
        );
        // `members` that is one object, a scalar, or absent is no error.
        for (given, kept) in [
            (
                json!({"name": "s", "members": {"id": "x", "name": "m"}}),
                json!({"name": "s", "members": {"name": "m"}}),
            ),
            (
                json!({"name": "s", "members": "none"}),
                json!({"name": "s", "members": "none"}),
            ),
            (json!({"name": "s"}), json!({"name": "s"})),
        ] {
            assert_eq!(canon_one(given, sites), kept);
        }
    }

    #[test]
    fn a_dotted_strip_key_leaves_a_key_of_that_name_at_the_top_level_and_deeper() {
        let (_, sites) = crate::client::collection_named("sites").unwrap();
        let made = Collection {
            strip: &["a.b.gone", "plain"],
            ..*sites
        };
        let out = canon_one(
            json!({
                "name": "n",
                "plain": 1,
                "gone": "kept at the top level",
                "b": {"gone": "kept: no a above it"},
                "a": [
                    {"gone": "kept one level up", "plain": "kept below the top level",
                     "b": [{"gone": 1, "stays": 2, "b": {"gone": "kept one level down"}}]},
                    {"b": {"gone": 3}}
                ]
            }),
            &made,
        );
        assert_eq!(
            out,
            json!({
                "name": "n",
                "gone": "kept at the top level",
                "b": {"gone": "kept: no a above it"},
                "a": [
                    {"gone": "kept one level up", "plain": "kept below the top level",
                     "b": [{"stays": 2, "b": {"gone": "kept one level down"}}]},
                    {"b": {}}
                ]
            })
        );
    }

    /// A dotted strip key names a place inside the item only. A key that
    /// is literally called `members.id` at the top level is ordinary
    /// content, and `holds_strip_key` finds what `canonicalize` strips.
    #[test]
    fn a_dotted_strip_key_is_a_path_and_never_a_top_level_key() {
        let (_, sites) = crate::client::collection_named("sites").unwrap();
        let item = json!({"name": "s", "members.id": "kept", "members": [{"id": "x"}]});
        assert!(holds_strip_key(&item, "members.id"));
        assert!(holds_strip_key(&item, "name"));
        assert!(!holds_strip_key(&item, "members.name"));
        let out = canon_one(item, sites);
        assert_eq!(
            out,
            json!({"name": "s", "members.id": "kept", "members": [{}]})
        );
        assert!(!holds_strip_key(&out, "members.id"));
        assert!(!holds_strip_key(&json!({"members.id": 1}), "members.id"));
        assert!(holds_strip_key(&json!({"a": [[{"b": 1}]]}), "a.b"));
        assert!(!holds_strip_key(&json!("text"), "a"));
    }

    #[test]
    fn a_collection_strips_its_own_keys_and_other_collections_keep_them() {
        let item = json!({"name": "r", "position": "post"});
        assert_eq!(canon_one(item.clone(), &RULEBASE), json!({"name": "r"}));
        assert_eq!(canon_one(item.clone(), &PLAIN), item);
    }

    #[test]
    fn set_arrays_are_sorted_and_other_arrays_keep_their_order() {
        let out = canon_one(
            json!({
                "name": "r",
                "source": ["web", "Db", "app", "10.0.0.0"],
                "source_hip": ["zeta", "alpha"]
            }),
            &RULEBASE,
        );
        assert_eq!(out["source"], json!(["10.0.0.0", "Db", "app", "web"]));
        assert_eq!(out["source_hip"], json!(["zeta", "alpha"]));
    }

    #[test]
    fn a_collection_without_sets_keeps_every_array_as_listed() {
        let item = json!({"name": "g", "source": ["b", "a"], "static": ["z", "y"]});
        assert_eq!(canon_one(item.clone(), &PLAIN), item);
    }

    #[test]
    fn set_arrays_are_found_at_any_depth_by_their_path() {
        let out = canon_one(
            json!({
                "name": "r",
                "profile": {"members": ["b", "a"], "source": ["b", "a"]},
                "entries": [
                    {"tag": ["y", "x"], "members": ["b", "a"]},
                    {"tag": ["d", "c"]}
                ],
                "members": ["b", "a"]
            }),
            &RULEBASE,
        );
        assert_eq!(
            out,
            json!({
                "name": "r",
                "profile": {"members": ["a", "b"], "source": ["b", "a"]},
                "entries": [
                    {"tag": ["x", "y"], "members": ["b", "a"]},
                    {"tag": ["c", "d"]}
                ],
                "members": ["b", "a"]
            })
        );
    }

    #[test]
    fn a_key_with_a_dot_is_not_taken_for_a_nested_path() {
        let item = json!({"name": "r", "profile.members": ["b", "a"]});
        assert_eq!(canon_one(item.clone(), &RULEBASE), item);
    }

    #[test]
    fn a_set_keeps_duplicates_and_a_set_with_a_member_that_is_not_a_string_is_left_alone() {
        let out = canon_one(json!({"name": "r", "source": ["b", "a", "b"]}), &RULEBASE);
        assert_eq!(out["source"], json!(["a", "b", "b"]));
        let mixed = json!({"name": "r", "source": ["b", 1, "a"]});
        assert_eq!(canon_one(mixed.clone(), &RULEBASE), mixed);
        let objects = json!({"name": "r", "source": [{"n": "b"}, {"n": "a"}]});
        assert_eq!(canon_one(objects.clone(), &RULEBASE), objects);
    }

    #[test]
    fn the_order_of_set_members_does_not_change_the_bytes() {
        let text = |c: &Collection, items| yaml::emit(&Value::Array(canonicalize(items, c)));
        for c in [
            &RULEBASE,
            &Collection {
                ordered: false,
                ..RULEBASE
            },
        ] {
            let a = vec![
                json!({"id": "1", "name": "r1", "source": ["a", "b", "c"], "profile": {"members": ["x", "y"]}}),
                json!({"id": "2", "name": "r2", "source": ["k"], "position": "pre"}),
            ];
            let b = vec![
                json!({"id": "9", "name": "r1", "source": ["c", "a", "b"], "profile": {"members": ["y", "x"]}}),
                json!({"id": "8", "name": "r2", "source": ["k"]}),
            ];
            assert_eq!(text(c, a), text(c, b));
        }
    }

    #[test]
    fn items_that_differ_only_in_set_order_sort_the_same_way_from_either_input_order() {
        let sorted = Collection {
            ordered: false,
            ..RULEBASE
        };
        let x = json!({"name": "same", "source": ["b", "a"], "note": "x"});
        let y = json!({"name": "same", "source": ["a", "c"], "note": "y"});
        let one = canonicalize(vec![x.clone(), y.clone()], &sorted);
        let two = canonicalize(vec![y, x], &sorted);
        assert_eq!(one, two);
        assert_eq!(one[0]["note"], "x");
    }

    #[test]
    fn an_ordered_collection_keeps_item_order_while_its_sets_are_sorted() {
        let out = canonicalize(
            vec![
                json!({"name": "zz", "source": ["b", "a"]}),
                json!({"name": "aa", "source": ["d", "c"]}),
            ],
            &RULEBASE,
        );
        assert_eq!(
            out,
            vec![
                json!({"name": "zz", "source": ["a", "b"]}),
                json!({"name": "aa", "source": ["c", "d"]}),
            ]
        );
    }

    #[test]
    fn canonicalize_is_idempotent() {
        let items = vec![
            json!({"id": "1", "name": "b", "source": ["z", "a"], "position": "pre"}),
            json!({"id": "2", "name": "a", "entries": [{"tag": ["q", "p"]}]}),
        ];
        for c in [&RULEBASE, &PLAIN] {
            let once = canonicalize(items.clone(), c);
            assert_eq!(canonicalize(once.clone(), c), once);
        }
    }

    fn key(name: &str, folder: &str) -> ObjectKey {
        ObjectKey {
            name: Some(name.to_string()),
            folder: folder.to_string(),
            snippet: None,
        }
    }

    #[test]
    fn the_id_map_gives_the_id_of_an_object_by_collection_and_key() {
        let mut ids = IdMap::default();
        ids.record(
            "addresses",
            "Shared",
            &[
                json!({"id": "id-web", "name": "web", "folder": "Shared"}),
                json!({"id": "id-all", "name": "web", "folder": "All"}),
                json!({"id": "id-snip", "name": "web", "folder": "All", "snippet": "office"}),
            ],
        );
        ids.record(
            "tags",
            "Shared",
            &[json!({"id": "id-tag", "name": "web", "folder": "Shared"})],
        );
        assert_eq!(
            ids.get("addresses", &key("web", "Shared")),
            IdLookup::Known("id-web")
        );
        assert_eq!(
            ids.get("addresses", &key("web", "All")),
            IdLookup::Known("id-all")
        );
        let snip = ObjectKey {
            snippet: Some("office".into()),
            ..key("web", "All")
        };
        assert_eq!(ids.get("addresses", &snip), IdLookup::Known("id-snip"));
        assert_eq!(
            ids.get("tags", &key("web", "Shared")),
            IdLookup::Known("id-tag")
        );
        assert_eq!(
            ids.get("services", &key("web", "Shared")),
            IdLookup::Unknown
        );
        assert_eq!(
            ids.get("addresses", &key("db", "Shared")),
            IdLookup::Unknown
        );
        assert_eq!(ids.len(), 4);
        assert_eq!(ids.ambiguous(), 0);
    }

    #[test]
    fn the_id_map_takes_an_inherited_copy_from_every_listing_as_one_object() {
        let mut ids = IdMap::default();
        let inherited = json!({"id": "id-1", "name": "web", "folder": "All"});
        ids.record("addresses", "All", std::slice::from_ref(&inherited));
        ids.record("addresses", "Shared", std::slice::from_ref(&inherited));
        assert_eq!(ids.len(), 1);
        assert_eq!(
            ids.get("addresses", &key("web", "All")),
            IdLookup::Known("id-1")
        );
    }

    #[test]
    fn an_object_without_a_folder_is_recorded_under_the_listed_folder() {
        let mut ids = IdMap::default();
        ids.record(
            "addresses",
            "Shared",
            &[json!({"id": "id-1", "name": "web"})],
        );
        assert_eq!(
            ids.get("addresses", &key("web", "Shared")),
            IdLookup::Known("id-1")
        );
    }

    #[test]
    fn an_object_without_a_string_id_is_unknown_to_the_id_map() {
        let mut ids = IdMap::default();
        ids.record(
            "services",
            "All",
            &[
                json!({"name": "predefined"}),
                json!({"id": 7, "name": "numbered"}),
            ],
        );
        assert_eq!(
            ids.get("services", &key("predefined", "All")),
            IdLookup::Unknown
        );
        assert_eq!(
            ids.get("services", &key("numbered", "All")),
            IdLookup::Unknown
        );
        assert_eq!(ids.len(), 0);
    }

    #[test]
    fn two_ids_for_one_key_are_ambiguous_whichever_listing_they_come_from() {
        let mut ids = IdMap::default();
        ids.record(
            "addresses",
            "All",
            &[
                json!({"id": "id-1", "name": "twin", "folder": "All"}),
                json!({"id": "id-2", "name": "twin", "folder": "All"}),
            ],
        );
        ids.record(
            "addresses",
            "All",
            &[json!({"id": "id-3", "name": "moved", "folder": "All"})],
        );
        ids.record(
            "addresses",
            "Shared",
            &[json!({"id": "id-4", "name": "moved", "folder": "All"})],
        );
        assert_eq!(
            ids.get("addresses", &key("twin", "All")),
            IdLookup::Ambiguous
        );
        assert_eq!(
            ids.get("addresses", &key("moved", "All")),
            IdLookup::Ambiguous
        );
        assert_eq!(ids.ambiguous(), 2);
    }

    #[test]
    fn canonicalize_sorts_by_name() {
        let out = canonicalize(
            vec![
                json!({"name": "web-02"}),
                json!({"name": "app-01"}),
                json!({"name": "db-01"}),
            ],
            &PLAIN,
        );
        let names: Vec<_> = out.iter().map(|v| v["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["app-01", "db-01", "web-02"]);
    }

    #[test]
    fn an_ordered_collection_keeps_the_given_order_and_still_strips_ids() {
        let rules = vec![
            json!({"id": "1", "name": "web-02"}),
            json!({"id": "2", "name": "app-01"}),
            json!({"id": "3", "name": "db-01"}),
        ];
        let out = canonicalize(rules, &RULEBASE);
        assert_eq!(
            out,
            vec![
                json!({"name": "web-02"}),
                json!({"name": "app-01"}),
                json!({"name": "db-01"}),
            ]
        );
    }

    #[test]
    fn an_ordered_collection_writes_identical_bytes_for_the_same_order() {
        let a = vec![
            json!({"id": "1", "name": "web", "action": "allow"}),
            json!({"id": "2", "name": "app", "action": "deny"}),
        ];
        let b = vec![
            json!({"action": "allow", "name": "web", "id": "8"}),
            json!({"action": "deny", "name": "app", "id": "9"}),
        ];
        let text = |items| yaml::emit(&Value::Array(canonicalize(items, &RULEBASE)));
        let (text_a, text_b) = (text(a), text(b.clone()));
        assert_eq!(text_a, text_b);
        assert_eq!(
            text_a,
            "- action: allow\n  name: web\n- action: deny\n  name: app\n"
        );
        let mut swapped = b;
        swapped.reverse();
        assert_ne!(text(swapped), text_a);
    }

    #[test]
    fn manifest_records_the_ordered_collections() {
        let dir = scratch_dir("manifest-ordered");
        let mut m = Manifest {
            tsg_id: "1".into(),
            exported_at: "2026-12-04T00:00:00Z".into(),
            tool_version: "0.1.0".into(),
            folders: vec![FolderEntry::plain("Shared")],
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: vec!["security-rules".into(), "security-rules-post".into()],
            collections: Vec::new(),
            before_discovery: false,
            snippets: None,
            tenant: None,
            converted_from: None,
            snippet_filter: Vec::new(),
            without_predefined: None,
            secrets_kept: false,
            tenant_secrets: false,
            files: None,
        };
        write_manifest(&dir, &m).unwrap();
        let text = std::fs::read_to_string(dir.join(MANIFEST)).unwrap();
        assert!(
            text.contains("ordered_collections:\n  - security-rules\n  - security-rules-post\n"),
            "{text}"
        );
        assert_eq!(read_manifest(&dir).unwrap(), m);

        m.ordered_collections.clear();
        write_manifest(&dir, &m).unwrap();
        let text = std::fs::read_to_string(dir.join(MANIFEST)).unwrap();
        assert!(!text.contains("ordered_collections"), "{text}");
        assert_eq!(read_manifest(&dir).unwrap(), m);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_with_ordered_collections_that_is_not_a_list_of_strings_fails() {
        let dir = scratch_dir("manifest-ordered-bad");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(MANIFEST),
            "exported_at: \"2026-12-04T00:00:00Z\"\nfolders:\n  - Shared\n\
             ordered_collections: security-rules\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n",
        )
        .unwrap();
        let err = format!("{:#}", read_manifest(&dir).unwrap_err());
        assert!(
            err.contains("\"ordered_collections\" is not a list of strings"),
            "{err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn same_state_in_any_order_writes_identical_bytes() {
        let a = vec![
            json!({"id": "1", "name": "web-01", "ip_netmask": "10.0.0.1/32"}),
            json!({"id": "2", "name": "db-01", "ip_netmask": "10.0.0.2/32"}),
        ];
        let b = vec![
            json!({"id": "9", "name": "db-01", "ip_netmask": "10.0.0.2/32"}),
            json!({"id": "8", "name": "web-01", "ip_netmask": "10.0.0.1/32"}),
        ];
        let dir = scratch_dir("determinism");
        write_collection(&dir.join("a"), "addresses", &canonicalize(a, &PLAIN)).unwrap();
        write_collection(&dir.join("b"), "addresses", &canonicalize(b, &PLAIN)).unwrap();
        let bytes_a = std::fs::read(dir.join("a/addresses.yaml")).unwrap();
        let bytes_b = std::fs::read(dir.join("b/addresses.yaml")).unwrap();
        assert_eq!(bytes_a, bytes_b);
        assert!(bytes_a.ends_with(b"\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn canonical_bytes(items: Vec<Value>) -> String {
        json::to_string(&Value::Array(canonicalize(items, &PLAIN)))
    }

    #[test]
    fn nameless_items_sort_the_same_in_any_order() {
        let a = vec![json!({"id": "1", "v": 1}), json!({"id": "2", "v": 2})];
        let b = vec![json!({"id": "2", "v": 2}), json!({"id": "1", "v": 1})];
        assert_eq!(canonical_bytes(a), canonical_bytes(b));
    }

    #[test]
    fn same_name_items_sort_the_same_in_any_order() {
        let all = json!({"name": "x", "folder": "All", "value": "a"});
        let shared = json!({"name": "x", "folder": "Shared", "value": "b"});
        let snip = json!({"name": "x", "folder": "Shared", "snippet": "s", "value": "c"});
        let a = vec![all.clone(), shared.clone(), snip.clone()];
        let b = vec![snip, shared, all];
        let out = canonical_bytes(a);
        assert_eq!(out, canonical_bytes(b));
        let parsed = json::parse(&out).unwrap();
        let folders: Vec<Value> = parsed
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["folder"].clone())
            .collect();
        assert_eq!(folders, [json!("All"), json!("Shared"), json!("Shared")]);
    }

    #[test]
    fn collection_round_trips() {
        let items = canonicalize(vec![json!({"name": "prod", "color": "Red"})], &PLAIN);
        let dir = scratch_dir("roundtrip");
        write_collection(&dir, "tags", &items).unwrap();
        assert_eq!(read_collection(&dir, "tags").unwrap(), items);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collection_file_is_block_yaml_with_one_trailing_newline() {
        let dir = scratch_dir("collection-bytes");
        let items = vec![
            json!({"name": "prod", "color": "Red"}),
            json!({"name": "web", "tag": ["a", "b"], "count": 1, "on": "yes"}),
        ];
        write_collection(&dir, "tags", &items).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("tags.yaml")).unwrap(),
            "- color: Red\n  name: prod\n- count: 1\n  name: web\n  \"on\": \"yes\"\n  tag:\n    \
             - a\n    - b\n"
        );
        write_collection(&dir, "empty", &[]).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("empty.yaml")).unwrap(),
            "[]\n"
        );
        assert!(read_collection(&dir, "empty").unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn values_yaml_could_mistype_survive_a_collection_round_trip() {
        let items = canonicalize(
            vec![json!({
                "name": "007",
                "description": "yes",
                "comments": "line one\nline two: with # and trailing space ",
                "tag": ["null", "~", "1e3", "0x1F", "", " padded ", "- dash", "2026-12-04"],
                "port": 443,
                "ratio": (json::parse("1.50").unwrap()),
                "enabled": true,
                "nothing": null,
                "nested": {"off": "on", "list": [], "map": {}}
            })],
            &PLAIN,
        );
        let dir = scratch_dir("mistype");
        write_collection(&dir, "tags", &items).unwrap();
        assert_eq!(read_collection(&dir, "tags").unwrap(), items);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_round_trips() {
        let m = Manifest {
            tsg_id: "1234567890".into(),
            exported_at: "2026-12-04T10:20:30Z".into(),
            tool_version: "0.1.0".into(),
            folders: vec![
                FolderEntry {
                    listed_as: Some("Prisma Access".into()),
                    ..FolderEntry::plain("Shared")
                },
                FolderEntry {
                    name: "a/b".into(),
                    dir: "a%2Fb".into(),
                    listed_as: None,
                    unavailable: vec!["security-rules".into(), "security-rules-post".into()],
                },
            ],
            skipped_folders: vec!["Colo Connect".into()],
            filter: vec!["Shared".into(), "a/b".into()],
            ordered_collections: Vec::new(),
            collections: vec!["addresses".into(), "tags".into()],
            before_discovery: false,
            snippets: None,
            tenant: None,
            converted_from: None,
            snippet_filter: Vec::new(),
            without_predefined: None,
            secrets_kept: false,
            tenant_secrets: false,
            files: None,
        };
        let dir = scratch_dir("manifest");
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest(&dir).unwrap(), m);
        assert_eq!(
            std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
            "collections:\n  - addresses\n  - tags\n\
             exported_at: \"2026-12-04T10:20:30Z\"\nfilter:\n  - Shared\n  - a/b\n\
             folders:\n  - dir: Shared\n    listed_as: Prisma Access\n    name: Shared\n  \
             - dir: a%2Fb\n    name: a/b\n    unavailable:\n      - security-rules\n      \
             - security-rules-post\nskipped_folders:\n  - Colo Connect\n\
             tool_version: \"0.1.0\"\ntsg_id: \"1234567890\"\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A manifest names the rule collections its snippets hold only when
    /// they are more than the security rules, so a snapshot of security
    /// rules alone reads and writes as it did before item 18.
    #[test]
    fn the_rule_collections_of_the_snippets_round_trip_through_the_manifest() {
        let mut m = Manifest::from_value(
            &yaml::parse(
                "attached_snippets: []\nexported_at: \"2026-12-04T10:20:30Z\"\nfolders: []\n\
             tool_version: \"0\"\ntsg_id: \"1\"\n",
            )
            .unwrap(),
        )
        .unwrap();
        let data = m.snippets.clone().unwrap();
        assert!(data.collections.is_empty());
        assert_eq!(data.held(), ["security-rules"]);
        assert!(!yaml::emit(&m.to_value()).contains("snippet_collections"));

        m.snippets.as_mut().unwrap().collections =
            vec!["security-rules".to_string(), "nat-rules".to_string()];
        let text = yaml::emit(&m.to_value());
        assert!(
            text.contains("snippet_collections:\n  - security-rules\n  - nat-rules\n"),
            "{text}"
        );
        let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
        assert_eq!(back, m);
        assert_eq!(
            back.snippets.unwrap().held(),
            ["security-rules", "nat-rules"]
        );

        let bad = Manifest::from_value(
            &yaml::parse(
                "attached_snippets: []\nexported_at: \"2026-12-04T10:20:30Z\"\nfolders: []\n\
             snippet_collections: x\ntool_version: \"0\"\ntsg_id: \"1\"\n",
            )
            .unwrap(),
        );
        let err = format!("{:#}", bad.unwrap_err());
        assert!(
            err.contains("\"snippet_collections\" is not a list of strings"),
            "{err}"
        );

        // A name that is no collection a snippet holds is refused, and the
        // error gives its place and not its text.
        for unknown in ["future-rules", "nat-rules-post", "remote-networks"] {
            let text = format!(
                "attached_snippets: []\nexported_at: \"2026-12-04T10:20:30Z\"\nfolders: []\n\
                 snippet_collections:\n  - security-rules\n  - {unknown}\n\
                 tool_version: \"0\"\ntsg_id: \"1\"\n"
            );
            let err = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap_err();
            let err = format!("{err:#}");
            assert!(
                err.contains("snippet_collections[1] is not a collection this version"),
                "{unknown}: {err}"
            );
            assert!(!err.contains(unknown), "{err}");
        }
    }

    fn snippet_data() -> Snippets {
        Snippets {
            attached: BTreeMap::from([
                ("All".to_string(), vec!["default".to_string()]),
                (
                    "Shared".to_string(),
                    vec!["office365".to_string(), "rbi".to_string()],
                ),
            ]),
            exported: vec![
                SnippetEntry {
                    name: "office365".into(),
                    dir: "office365".into(),
                },
                SnippetEntry {
                    name: "a/b".into(),
                    dir: "a%2Fb".into(),
                },
            ],
            skipped: vec!["rbi".into()],
            collections: Vec::new(),
        }
    }

    #[test]
    fn manifest_snippet_data_round_trips_with_exact_bytes() {
        let mut m = manifest_with_folders(&["All"]);
        m.snippets = Some(snippet_data());
        let dir = scratch_dir("manifest-snippets");
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest(&dir).unwrap(), m);
        assert_eq!(
            std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
            "attached_snippets:\n  - folder: All\n    snippets:\n      - default\n  \
             - folder: Shared\n    snippets:\n      - office365\n      - rbi\n\
             exported_at: \"2026-12-04T10:20:30Z\"\nfolders:\n  - dir: All\n    name: All\n\
             skipped_snippets:\n  - rbi\n\
             snippets:\n  - dir: office365\n    name: office365\n  - dir: a%2Fb\n    name: a/b\n\
             tool_version: \"0.1.0\"\ntsg_id: \"1\"\n"
        );
    }

    #[test]
    fn a_manifest_with_no_attached_snippet_still_says_it_has_snippet_data() {
        let mut m = manifest_with_folders(&["All"]);
        m.snippets = Some(Snippets::default());
        let dir = scratch_dir("manifest-no-snippets");
        write_manifest(&dir, &m).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
            "attached_snippets: []\nexported_at: \"2026-12-04T10:20:30Z\"\n\
             folders:\n  - dir: All\n    name: All\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n"
        );
        assert_eq!(
            read_manifest(&dir).unwrap().snippets,
            Some(Snippets::default())
        );
        // An older manifest has no such key and no snippet data.
        write_manifest(&dir, &manifest_with_folders(&["All"])).unwrap();
        assert_eq!(read_manifest(&dir).unwrap().snippets, None);
    }

    #[test]
    fn bad_snippet_data_in_a_manifest_is_refused() {
        let base = "exported_at: x\nfolders:\n  - dir: All\n    name: All\ntool_version: x\n\
                    tsg_id: x\n";
        let cases = [
            ("attached_snippets: x\n", "attached_snippets"),
            (
                "attached_snippets:\n  - folder: All\n",
                "attached_snippets[0]",
            ),
            (
                "attached_snippets:\n  - folder: All\n    snippets: []\n  - folder: All\n    \
                 snippets: []\n",
                "attached_snippets[1] repeats",
            ),
            (
                "attached_snippets: []\nsnippets: x\n",
                "\"snippets\" is not a list",
            ),
            (
                "attached_snippets: []\nsnippets:\n  - name: a\n",
                "snippets[0]",
            ),
            (
                "attached_snippets: []\nsnippets:\n  - dir: \"../x\"\n    name: a\n",
                "snippets[0] has no plain directory name",
            ),
            (
                "attached_snippets: []\nsnippets:\n  - dir: a\n    name: a\n  - dir: A\n    \
                 name: b\n",
                "snippets[1] has the same directory",
            ),
            (
                "attached_snippets: []\nsnippets:\n  - dir: a\n    name: a\n  - dir: b\n    \
                 name: a\n",
                "snippets[1] has the same name",
            ),
            (
                "attached_snippets: []\nskipped_snippets: x\n",
                "skipped_snippets",
            ),
            (
                "attached_snippets: []\nsnippets:\n  - dir: a\n    name: \"\"\n",
                "snippets[0] has an empty name",
            ),
        ];
        for (extra, want) in cases {
            let dir = scratch_dir("manifest-bad-snippets");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("manifest.yaml"), format!("{extra}{base}")).unwrap();
            let err = format!("{:#}", read_manifest(&dir).unwrap_err());
            assert!(err.contains(want), "{extra:?}: {err}");
        }
    }

    #[test]
    fn snippet_keys_without_attached_snippets_are_not_read() {
        let dir = scratch_dir("manifest-snippets-only");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.yaml"),
            "exported_at: x\nfolders:\n  - dir: All\n    name: All\nskipped_snippets:\n  - b\n\
             snippets:\n  - dir: a\n    name: a\ntool_version: x\ntsg_id: x\n",
        )
        .unwrap();
        assert_eq!(read_manifest(&dir).unwrap().snippets, None);
    }

    #[test]
    fn a_folder_directory_named_snippets_is_refused_only_next_to_snippet_rules() {
        let mut m = manifest_with_folders(&["Snippets"]);
        let dir = scratch_dir("manifest-snippets-dir");
        write_manifest(&dir, &m).unwrap();
        m.snippets = Some(Snippets::default());
        write_manifest(&dir, &m).unwrap();
        m.snippets = Some(snippet_data());
        let err = format!("{:#}", write_manifest(&dir, &m).unwrap_err());
        assert!(
            err.contains("folders[0] uses the directory `snippets`"),
            "{err}"
        );
    }

    fn tenant_data() -> Vec<TenantEntry> {
        vec![TenantEntry {
            api: "airs".to_string(),
            collections: vec!["topics".to_string(), "profiles".to_string()],
            unavailable: vec!["profiles".to_string()],
        }]
    }

    #[test]
    fn manifest_tenant_data_round_trips_with_exact_bytes() {
        let mut m = manifest_with_folders(&["All"]);
        m.tenant = Some(tenant_data());
        let dir = scratch_dir("manifest-tenant");
        write_manifest(&dir, &m).unwrap();
        let text = std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
        assert!(
            text.contains(
                "tenant:\n  - api: airs\n    collections:\n      - topics\n      - profiles\n    \
                 unavailable:\n      - profiles\n"
            ),
            "{text}"
        );
        assert_eq!(read_manifest(&dir).unwrap(), m);
        let entry = m.tenant_entry("airs").unwrap();
        assert!(entry.holds("topics") && !entry.holds("profiles") && !entry.holds("other"));
        assert!(entry.has_dir());
        assert!(m.tenant_entry("other").is_none());
    }

    #[test]
    fn a_manifest_without_the_tenant_key_has_no_tenant_data_and_an_empty_list_has() {
        let mut m = manifest_with_folders(&["All"]);
        let dir = scratch_dir("manifest-tenant-none");
        write_manifest(&dir, &m).unwrap();
        let text = std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
        assert!(!text.contains("tenant"), "{text}");
        assert_eq!(read_manifest(&dir).unwrap().tenant, None);
        m.tenant = Some(Vec::new());
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest(&dir).unwrap().tenant, Some(Vec::new()));
    }

    #[test]
    fn bad_tenant_data_in_a_manifest_is_refused() {
        let base = "exported_at: x\nfolders:\n  - dir: All\n    name: All\ntool_version: x\n";
        let cases = [
            ("tenant: x\n", "\"tenant\" is not a list"),
            ("tenant:\n  - api: airs\n", "tenant[0] is not a mapping"),
            (
                "tenant:\n  - api: airs\n    collections: x\n",
                "tenant[0] is not a mapping",
            ),
            (
                "tenant:\n  - api: ../x\n    collections: []\n",
                "tenant[0] has an `api` that is not a plain name",
            ),
            (
                "tenant:\n  - api: Airs\n    collections: []\n",
                "tenant[0] has an `api` that is not a plain name",
            ),
            (
                "tenant:\n  - api: \"\"\n    collections: []\n",
                "tenant[0] has an `api` that is not a plain name",
            ),
            (
                "tenant:\n  - api: airs\n    collections: []\n  - api: airs\n    collections: []\n",
                "tenant[1] repeats the `api` of an earlier entry",
            ),
            (
                "tenant:\n  - api: airs\n    collections: []\n    unavailable: x\n",
                "tenant[0] is not a mapping",
            ),
        ];
        for (extra, want) in cases {
            let dir = scratch_dir("manifest-bad-tenant");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("manifest.yaml"),
                format!("{base}{extra}tsg_id: x\n"),
            )
            .unwrap();
            let err = format!("{:#}", read_manifest(&dir).unwrap_err());
            assert!(err.contains(want), "{extra:?}: {err}");
            assert!(!err.contains("../x"), "{err}");
        }
    }

    #[test]
    fn a_folder_directory_named_tenant_is_refused_only_next_to_tenant_files() {
        let mut m = manifest_with_folders(&["Tenant"]);
        let dir = scratch_dir("manifest-tenant-dir");
        write_manifest(&dir, &m).unwrap();
        let mut refused = tenant_data();
        refused[0].unavailable = refused[0].collections.clone();
        m.tenant = Some(refused);
        write_manifest(&dir, &m).unwrap();
        m.tenant = Some(tenant_data());
        let err = format!("{:#}", write_manifest(&dir, &m).unwrap_err());
        assert!(
            err.contains("folders[0] uses the directory `tenant`"),
            "{err}"
        );
    }

    #[test]
    fn the_id_map_keeps_every_revision_of_a_tenant_object_lowest_first() {
        let listed = |revision: u64| scope::Listed {
            name: "p".to_string(),
            id: format!("id-{revision}"),
            revision: Some(revision),
            names: Vec::new(),
        };
        let mut ids = IdMap::default();
        for revision in [3, 1, 2] {
            ids.record_tenant("airs", "profiles", listed(revision));
        }
        let found: Vec<&str> = ids
            .revisions("airs", "profiles", "p")
            .iter()
            .map(|l| l.id.as_str())
            .collect();
        assert_eq!(found, ["id-1", "id-2", "id-3"]);
        assert!(ids.revisions("airs", "topics", "p").is_empty());
        assert!(ids.revisions("other", "profiles", "p").is_empty());
        assert_eq!(ids.tenant_objects("airs", "profiles").count(), 1);
        assert_eq!(ids.tenant_objects("airs", "topics").count(), 0);
    }

    #[test]
    fn a_marker_is_an_item_with_marker_keys_named_after_an_attached_snippet() {
        let attached = snippet_data().attached;
        let marker = |v: Value, listed: &str| is_marker(&attached, &v, listed);
        assert!(marker(
            json!({"folder": "Shared", "id": "1", "name": "rbi", "policy_type": "Security",
                   "position": "pre"}),
            "Mobile Users"
        ));
        assert!(marker(
            json!({"folder": "All", "name": "default"}),
            "Shared"
        ));
        assert!(
            marker(json!({"name": "default"}), "All"),
            "no folder: the listed one"
        );
        // Every key a marker may carry, and one more.
        let mut full = json!({"folder": "Shared", "id": "1", "name": "rbi",
                              "policy_type": "Security", "position": "pre",
                              "snippet_ref": "yes", "loc": "Shared", "type": "container"});
        assert_eq!(full.as_object().unwrap().len(), MARKER_KEYS.len());
        assert!(marker(full.clone(), "Shared"));
        for extra in ["description", "disabled", "tag", "override_id"] {
            let fields = full.as_object_mut().unwrap();
            fields.insert(extra.to_string(), json!("x"));
            assert!(!marker(full.clone(), "Shared"), "{extra}");
            full.as_object_mut().unwrap().remove(extra);
        }
        // A snippet attached to another folder, an extra key, and odd types.
        assert!(!marker(json!({"folder": "All", "name": "rbi"}), "All"));
        assert!(!marker(json!({"folder": "Other", "name": "rbi"}), "Shared"));
        assert!(!marker(
            json!({"folder": "Shared", "name": "rbi", "action": "allow"}),
            "Shared"
        ));
        assert!(!marker(
            json!({"folder": "Shared", "name": "rbi", "snippet": "x"}),
            "Shared"
        ));
        assert!(!marker(json!({"folder": "Shared"}), "Shared"));
        assert!(!marker(json!({"folder": 1, "name": "rbi"}), "Shared"));
        assert!(!marker(json!("rbi"), "Shared"));

        let mut m = super::tests::manifest_with_folders(&["Shared"]);
        let item = json!({"folder": "Shared", "name": "rbi", "policy_type": "Security"});
        assert!(!m.is_marker(&item, "Shared"), "no snippet data, no marker");
        m.snippets = Some(snippet_data());
        assert!(m.is_marker(&item, "Shared"));
    }

    #[test]
    fn manifest_without_skips_has_no_optional_keys() {
        let dir = scratch_dir("manifest-minimal");
        write_manifest(&dir, &manifest_with_folders(&["All"])).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("manifest.yaml")).unwrap(),
            "exported_at: \"2026-12-04T10:20:30Z\"\nfolders:\n  - dir: All\n    name: All\n\
             tool_version: \"0.1.0\"\ntsg_id: \"1\"\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_from_before_item_8_lists_folders_as_strings() {
        let dir = scratch_dir("manifest-strings");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.yaml"),
            "exported_at: x\nfolders:\n  - Shared\n  - dir: m%2Fu\n    name: m/u\n\
             tool_version: x\ntsg_id: \"1\"\n",
        )
        .unwrap();
        let m = read_manifest(&dir).unwrap();
        assert_eq!(
            m.folders,
            [
                FolderEntry::plain("Shared"),
                FolderEntry {
                    name: "m/u".into(),
                    dir: "m%2Fu".into(),
                    listed_as: None,
                    unavailable: vec![]
                }
            ]
        );
        assert_eq!(m.folder("m/u").unwrap().dir, "m%2Fu");
        assert!(m.folder("m%2Fu").is_none());
        assert!(m.skipped_folders.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_folder_entries_must_be_well_formed_and_distinct() {
        let dir = scratch_dir("manifest-entries");
        std::fs::create_dir_all(&dir).unwrap();
        let head = "exported_at: x\ntool_version: x\ntsg_id: \"1\"\n";
        for (tail, needle) in [
            ("folders:\n  - name: a\n", "\"folders\" list"),
            ("folders:\n  - dir: a\n", "\"folders\" list"),
            ("folders:\n  - dir: a\n    name: 7\n", "\"folders\" list"),
            ("folders:\n  - dir: 7\n    name: a\n", "\"folders\" list"),
            ("folders:\n  - - a\n", "\"folders\" list"),
            (
                "folders:\n  - dir: a\n    name: a\n    unavailable: tags\n",
                "\"folders\" list",
            ),
            (
                "folders:\n  - dir: a\n    name: a\n    unavailable:\n      - 1\n",
                "\"folders\" list",
            ),
            (
                "folders:\n  - dir: a\n    name: \"\"\n",
                "folders[0] has an empty name",
            ),
            (
                "folders:\n  - dir: a/b\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"..\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: .git\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"C:x\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"a:b\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: a.\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"a \"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \" a\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: \"\"\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - dir: caf\u{e9}\n    name: x\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - \"a:b\"\n",
                "folders[0] has no plain directory name",
            ),
            (
                "folders:\n  - a\n  - dir: b\n    name: a\n",
                "folders[1] has the same name as folders[0]",
            ),
            (
                "folders:\n  - a\n  - x\n  - dir: a\n    name: b\n",
                "folders[2] has the same directory as folders[0]",
            ),
            (
                "folders:\n  - Shared\n  - dir: shared\n    name: other\n",
                "folders[1] has the same directory as folders[0]",
            ),
            ("folders: []\nskipped_folders: x\n", "skipped_folders"),
            ("folders: []\nfilter: x\n", "filter"),
            ("folders: []\nfilter:\n  - 1\n", "filter"),
            (
                "folders:\n  - dir: a\n    name: a\n    listed_as: 1\n",
                "listed_as",
            ),
            ("folders: []\nskipped_folders:\n  - 1\n", "skipped_folders"),
        ] {
            std::fs::write(dir.join("manifest.yaml"), format!("{head}{tail}")).unwrap();
            let e = read_manifest(&dir).unwrap_err();
            assert!(format!("{e:#}").contains(needle), "{tail}: {e:#}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_folder_name_may_hold_anything_when_its_directory_is_plain() {
        let dir = scratch_dir("manifest-odd-name");
        let mut m = manifest_with_folders(&["All"]);
        for (i, name) in ["../x", ".git", "a\u{1b}[2K", "manifest.yaml", "x\u{202e}y"]
            .iter()
            .enumerate()
        {
            m.folders.push(FolderEntry {
                name: name.to_string(),
                dir: format!("d{i}"),
                listed_as: None,
                unavailable: vec![],
            });
        }
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest(&dir).unwrap(), m);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_in_any_key_order_with_extra_keys_is_read() {
        let dir = scratch_dir("manifest-order");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.yaml"),
            "tsg_id: \"1\"\nfuture_field:\n  x: 1\nfolders:\n  - Shared\n  - All\n\
             tool_version: \"0.0.9\"\nexported_at: \"2026-12-04T10:20:30Z\"\n",
        )
        .unwrap();
        let m = read_manifest(&dir).unwrap();
        assert_eq!(m.tsg_id, "1");
        assert_eq!(
            m.folders,
            [FolderEntry::plain("Shared"), FolderEntry::plain("All")]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_with_missing_or_mistyped_fields_is_an_error() {
        let dir = scratch_dir("manifest-bad");
        std::fs::create_dir_all(&dir).unwrap();
        for (body, needle) in [
            ("exported_at: x\ntool_version: x\nfolders: []\n", "tsg_id"),
            (
                "tsg_id: 1\nexported_at: x\ntool_version: x\nfolders: []\n",
                "tsg_id",
            ),
            (
                "tsg_id: \"1\"\nexported_at: x\ntool_version: x\nfolders:\n  - 1\n",
                "folders",
            ),
            ("[]\n", "tsg_id"),
            ("tsg_id: \"1\n", "line 1, column 9"),
        ] {
            std::fs::write(dir.join("manifest.yaml"), body).unwrap();
            let e = read_manifest(&dir).unwrap_err();
            let path = dir.join("manifest.yaml");
            assert_eq!(e.to_string(), format!("parse {}", path.display()), "{body}");
            assert!(format!("{e:#}").contains(needle), "{body}: {e:#}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_collection_is_absent_but_a_corrupt_one_is_an_error() {
        let dir = scratch_dir("if-present");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_collection_if_present(&dir, "tags").unwrap(), None);
        std::fs::write(dir.join("tags.yaml"), "[]\n").unwrap();
        assert_eq!(
            read_collection_if_present(&dir, "tags").unwrap(),
            Some(vec![])
        );
        std::fs::write(dir.join("tags.yaml"), "- name: a\n- name: \"b\n").unwrap();
        let e = read_collection_if_present(&dir, "tags").unwrap_err();
        assert!(format!("{e:#}").contains("line 2, column 9"), "{e:#}");
        std::fs::write(dir.join("tags.yaml"), "{}\n").unwrap();
        assert!(read_collection_if_present(&dir, "tags").is_err());
        std::fs::write(dir.join("tags.yaml"), "").unwrap();
        let e = read_collection_if_present(&dir, "tags").unwrap_err();
        assert!(format!("{e:#}").contains("empty document"), "{e:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn json_collection_file_without_a_yaml_file_is_an_error_not_an_empty_collection() {
        let dir = scratch_dir("old-json-collection");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tags.json"), "[]\n").unwrap();
        let text = read_collection_if_present(&dir, "tags")
            .unwrap_err()
            .to_string();
        assert!(text.contains("tags.json"), "{text}");
        assert!(text.contains("export it again"), "{text}");
        assert_eq!(read_collection_if_present(&dir, "addresses").unwrap(), None);
        std::fs::write(dir.join("tags.yaml"), "[]\n").unwrap();
        assert_eq!(
            read_collection_if_present(&dir, "tags").unwrap(),
            Some(vec![])
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_manifest_error_names_the_file() {
        let dir = scratch_dir("manifest-missing");
        let e = read_manifest(&dir).unwrap_err();
        let path = dir.join("manifest.yaml");
        assert_eq!(e.to_string(), format!("read {}", path.display()));
    }

    #[test]
    fn json_snapshot_from_before_yaml_is_named_as_such() {
        let dir = scratch_dir("manifest-old-json");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            r#"{"tsg_id": "1", "exported_at": "unix:0", "tool_version": "0.1.0", "folders": ["Shared"]}"#,
        )
        .unwrap();
        let text = read_manifest(&dir).unwrap_err().to_string();
        assert!(text.contains("manifest.yaml"), "{text}");
        assert!(text.contains("JSON snapshot"), "{text}");
        assert!(text.contains("export it again"), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collection_read_error_other_than_missing_is_an_error() {
        let dir = scratch_dir("if-present-unreadable");
        std::fs::create_dir_all(dir.join("tags.yaml")).unwrap();
        let e = read_collection_if_present(&dir, "tags").unwrap_err();
        assert!(e.to_string().starts_with("read "), "{e}");
        assert!(e.to_string().contains("tags.yaml"), "{e}");
        std::fs::remove_dir(dir.join("tags.yaml")).unwrap();

        std::fs::write(dir.join("tags.yaml"), b"- name: \xff\n").unwrap();
        let e = read_collection_if_present(&dir, "tags").unwrap_err();
        assert!(e.to_string().starts_with("read "), "{e}");
        assert!(e.to_string().contains("tags.yaml"), "{e}");
        assert!(format!("{e:#}").contains("UTF-8"), "{e:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collection_that_is_not_a_sequence_is_an_error() {
        let dir = scratch_dir("not-array");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tags.yaml"), "name: x\n").unwrap();
        let e = read_collection(&dir, "tags").unwrap_err();
        assert!(e.to_string().contains("expected a YAML sequence"), "{e}");
        std::fs::write(dir.join("tags.yaml"), "- name: x\n   color: Red\n").unwrap();
        let e = read_collection(&dir, "tags").unwrap_err();
        assert!(format!("{e:#}").contains("line 2, column 4"), "{e:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collection_item_that_is_not_a_mapping_is_an_error() {
        let dir = scratch_dir("not-objects");
        std::fs::create_dir_all(&dir).unwrap();
        for (body, index) in [
            ("- oops\n", 0),
            ("- name: a\n- null\n", 1),
            ("- name: a\n- name: b\n- - name: c\n", 2),
            ("- name: a\n- 7\n- x\n", 1),
        ] {
            std::fs::write(dir.join("tags.yaml"), body).unwrap();
            for e in [
                read_collection(&dir, "tags").unwrap_err(),
                read_collection_if_present(&dir, "tags").unwrap_err(),
            ] {
                let text = e.to_string();
                assert!(text.contains("tags.yaml"), "{body}: {text}");
                assert!(text.contains(&format!("item {index} ")), "{body}: {text}");
                assert!(!text.contains("oops"), "{text}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    pub(super) fn manifest_with_folders(folders: &[&str]) -> Manifest {
        Manifest {
            tsg_id: "1".into(),
            exported_at: "2026-12-04T10:20:30Z".into(),
            tool_version: "0.1.0".into(),
            folders: folders.iter().map(|f| FolderEntry::plain(f)).collect(),
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: Vec::new(),
            collections: Vec::new(),
            before_discovery: false,
            snippets: None,
            tenant: None,
            converted_from: None,
            snippet_filter: Vec::new(),
            without_predefined: None,
            secrets_kept: false,
            tenant_secrets: false,
            files: None,
        }
    }

    #[test]
    fn the_source_of_a_converted_snapshot_round_trips_and_an_export_names_none() {
        let mut m = manifest_with_folders(&["Shared"]);
        let text = yaml::emit(&m.to_value());
        assert!(!text.contains("converted_from"), "{text}");
        m.converted_from = Some("panorama".into());
        let text = yaml::emit(&m.to_value());
        assert!(text.contains("converted_from: panorama\n"), "{text}");
        let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
        assert_eq!(back, m);
        let bad = text.replace("converted_from: panorama", "converted_from: []");
        let e = Manifest::from_value(&yaml::parse(&bad).unwrap()).unwrap_err();
        assert!(
            format!("{e:#}").contains("\"converted_from\" is not a string"),
            "{e:#}"
        );
    }

    /// A converted manifest carries the marker entry in `tenant`, which a
    /// reader without the special case refuses (its `api` is not a plain
    /// name), so an older scmuggler cannot read the snapshot without the
    /// guard of `converted_from`. Key and marker must come together.
    #[test]
    fn a_converted_manifest_holds_a_marker_that_an_older_reader_refuses() {
        let mut m = manifest_with_folders(&["Shared"]);
        m.converted_from = Some("panorama".into());
        m.tenant = Some(vec![TenantEntry {
            api: "setup".into(),
            collections: vec!["folders".into()],
            unavailable: Vec::new(),
        }]);
        let text = yaml::emit(&m.to_value());
        assert!(
            text.contains(&format!("  - api: {CONVERTED_MARKER}\n")),
            "{text}"
        );
        let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
        assert_eq!(back, m);
        // What a reader without the special case does with the marker.
        let mut old = m.clone();
        old.converted_from = None;
        old.tenant.as_mut().unwrap().push(TenantEntry {
            api: CONVERTED_MARKER.into(),
            collections: Vec::new(),
            unavailable: Vec::new(),
        });
        let e = check_tenant(&old).unwrap_err();
        assert!(e.to_string().contains("not a plain name"), "{e}");
        // The key without the marker, and the marker without the key.
        let no_marker: String = text
            .lines()
            .filter(|l| !l.contains(CONVERTED_MARKER))
            .map(|l| format!("{l}\n"))
            .collect();
        let no_marker = no_marker.replace("    collections: []\n", "");
        let e = Manifest::from_value(&yaml::parse(&no_marker).unwrap()).unwrap_err();
        assert!(
            format!("{e:#}").contains("has `converted_from` and lacks"),
            "{e:#}"
        );
        let no_key = text.replace("converted_from: panorama\n", "");
        let e = Manifest::from_value(&yaml::parse(&no_key).unwrap()).unwrap_err();
        assert!(format!("{e:#}").contains("lacks `converted_from`"), "{e:#}");
        let full = text.replace(
            &format!("  - api: {CONVERTED_MARKER}\n    collections: []\n"),
            &format!("  - api: {CONVERTED_MARKER}\n    collections:\n      - x\n"),
        );
        assert!(Manifest::from_value(&yaml::parse(&full).unwrap()).is_err());
    }

    /// The marker of an export limited with `--snippet` is one entry
    /// without collections, as the marker of a converted snapshot is.
    #[test]
    fn mut30_the_snippet_marker_appears_once_and_lists_nothing() {
        let mut m = manifest_with_folders(&[]);
        m.snippet_filter = vec!["branch".into()];
        let text = yaml::emit(&m.to_value());
        let entry = format!("  - api: {SNIPPET_MARKER}\n    collections: []\n");
        assert!(text.contains(&entry), "{text}");
        // A manifest whose `tenant` holds the marker alone has no
        // tenant-level data.
        let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
        assert_eq!(back.tenant, None);
        assert_eq!(back, m);
        let twice = text.replace(&entry, &format!("{entry}{entry}"));
        let e = Manifest::from_value(&yaml::parse(&twice).unwrap()).unwrap_err();
        assert!(
            format!("{e:#}").contains(&format!(
                "the `tenant` entry `{SNIPPET_MARKER}` appears more than once"
            )),
            "{e:#}"
        );
        let listing = text.replace(
            &entry,
            &format!("  - api: {SNIPPET_MARKER}\n    collections:\n      - snippets\n"),
        );
        let e = Manifest::from_value(&yaml::parse(&listing).unwrap()).unwrap_err();
        assert!(
            format!("{e:#}").contains(&format!(
                "the `tenant` entry `{SNIPPET_MARKER}` lists collections, which it never has"
            )),
            "{e:#}"
        );
    }

    /// An export limited with `--snippet` records the names and carries a
    /// marker entry that a reader from before `snippet_filter` refuses, so
    /// that reader cannot take the few definitions for the whole tenant's.
    #[test]
    fn a_snippet_filter_round_trips_with_a_marker_that_an_older_reader_refuses() {
        let mut m = manifest_with_folders(&[]);
        let text = yaml::emit(&m.to_value());
        assert!(!text.contains("snippet_filter"), "{text}");
        assert!(!text.contains(SNIPPET_MARKER), "{text}");
        m.snippet_filter = vec!["branch".into(), "hub".into()];
        m.snippets = Some(Snippets {
            exported: vec![SnippetEntry {
                name: "branch".into(),
                dir: "branch".into(),
            }],
            collections: vec!["tags".into(), "security-rules".into()],
            ..Snippets::default()
        });
        m.tenant = Some(vec![TenantEntry {
            api: "setup".into(),
            collections: vec!["snippets".into()],
            unavailable: Vec::new(),
        }]);
        let text = yaml::emit(&m.to_value());
        assert!(
            text.contains("snippet_filter:\n  - branch\n  - hub\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!("  - api: {SNIPPET_MARKER}\n    collections: []\n")),
            "{text}"
        );
        let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
        assert_eq!(back, m);
        // What a reader without the special case does with the marker.
        let mut old = m.clone();
        old.snippet_filter.clear();
        old.tenant.as_mut().unwrap().push(TenantEntry {
            api: SNIPPET_MARKER.into(),
            collections: Vec::new(),
            unavailable: Vec::new(),
        });
        let e = check_tenant(&old).unwrap_err();
        assert!(e.to_string().contains("not a plain name"), "{e}");
        // The key without the marker, the marker without the key, and a
        // key that names nothing.
        let no_marker = text.replace(
            &format!("  - api: {SNIPPET_MARKER}\n    collections: []\n"),
            "",
        );
        let e = Manifest::from_value(&yaml::parse(&no_marker).unwrap()).unwrap_err();
        assert!(
            format!("{e:#}").contains("has `snippet_filter` and lacks"),
            "{e:#}"
        );
        let no_key = text.replace("snippet_filter:\n  - branch\n  - hub\n", "");
        let e = Manifest::from_value(&yaml::parse(&no_key).unwrap()).unwrap_err();
        assert!(format!("{e:#}").contains("lacks `snippet_filter`"), "{e:#}");
        let empty = text.replace(
            "snippet_filter:\n  - branch\n  - hub\n",
            "snippet_filter: []\n",
        );
        let e = Manifest::from_value(&yaml::parse(&empty).unwrap()).unwrap_err();
        assert!(format!("{e:#}").contains("names no snippet"), "{e:#}");
        let bad = text.replace(
            "snippet_filter:\n  - branch\n  - hub\n",
            "snippet_filter: x\n",
        );
        let e = Manifest::from_value(&yaml::parse(&bad).unwrap()).unwrap_err();
        assert!(format!("{e:#}").contains("\"snippet_filter\""), "{e:#}");
        // A converted and limited manifest carries both markers.
        m.converted_from = Some("panorama".into());
        let both = yaml::emit(&m.to_value());
        assert!(both.contains(CONVERTED_MARKER) && both.contains(SNIPPET_MARKER));
        let back = Manifest::from_value(&yaml::parse(&both).unwrap()).unwrap();
        assert_eq!(back, m);
    }

    /// A snapshot without predefined content says so in `predefined` and
    /// names the locked snippets it left out. The marker entry makes a
    /// reader from before the key refuse the manifest: it would report the
    /// predefined objects of the other side as added or deleted.
    #[test]
    fn a_manifest_with_secrets_round_trips_with_its_key_and_marker() {
        let mut m = manifest_with_folders(&["Shared"]);
        let text = yaml::emit(&m.to_value());
        assert!(
            !text.contains("secrets:") && !text.contains(SECRETS_MARKER),
            "{text}"
        );
        m.secrets_kept = true;
        let text = yaml::emit(&m.to_value());
        assert!(text.contains("secrets: kept\n"), "{text}");
        let marker = format!("  - api: {SECRETS_MARKER}\n    collections: []\n");
        assert!(text.contains(&marker), "{text}");
        let parse = |t: &str| Manifest::from_value(&yaml::parse(t).unwrap());
        assert_eq!(parse(&text).unwrap(), m);
        let e = parse(&text.replace("secrets: kept\n", "")).unwrap_err();
        assert!(format!("{e:#}").contains(SECRETS_MARKER), "{e:#}");
        let e = parse(&text.replace(SECRETS_MARKER, "airs")).unwrap_err();
        assert!(format!("{e:#}").contains(SECRETS_MARKER), "{e:#}");
        let e = parse(&text.replace("secrets: kept", "secrets: some")).unwrap_err();
        assert!(format!("{e:#}").contains("secrets"), "{e:#}");
        // `all` says that the tenant-level files hold their secrets too.
        m.tenant_secrets = true;
        let text = yaml::emit(&m.to_value());
        assert!(
            text.contains("secrets: all\n") && text.contains(&marker),
            "{text}"
        );
        assert_eq!(parse(&text).unwrap(), m);
    }

    /// A password hash is kept at a secret path like the stored form, is
    /// never taken for something a write can send, and is masked wherever
    /// it is printed. A variable name and a short text are no hash.
    #[test]
    fn a_password_hash_is_kept_masked_and_never_sendable() {
        const HASH: &str = "$5$rounds=5000$abcdefgh$0123456789abcdefghijABCDEFGHIJ./0123456789a";
        let hash = Value::from(HASH);
        assert!(is_password_hash(&hash) && is_kept_secret(&hash) && !is_stored_secret(&hash));
        for no in [
            "$eth-internet",
            "$5$short",
            "$5$has a space in it and is long enough to count",
            "5$abc$0123456789abcdefghijABCDEFGHIJ",
            "$$0123456789abcdefghijABCDEFGHIJabcdef",
        ] {
            assert!(!is_password_hash(&Value::from(no)), "{no}");
        }
        let users = crate::client::collection_named("local-users").unwrap().1;
        let item = json!({"name": "u", "password": HASH});
        let kept = canonicalize_keeping(vec![item.clone()], users, true);
        assert_eq!(kept[0]["password"], HASH);
        let hidden = canonicalize(vec![item.clone()], users);
        assert_eq!(hidden[0]["password"], SECRET_PLACEHOLDER);
        assert!(has_secret_field(&kept[0], users.secrets));
        assert_eq!(masked(&kept[0])["password"], SECRET_SHOWN);
        let line = format!("x {HASH} y $var z");
        assert_eq!(masked_text(&line), format!("x {SECRET_SHOWN} y $var z"));
        let other = json!({"name": "u", "password": (HASH.replace("0123", "9999"))});
        let (before, after) = shown_pair(&kept[0], &other);
        assert_eq!(before["password"], SECRET_SHOWN);
        assert_eq!(after["password"], SECRET_SHOWN_CHANGED);
    }

    /// The private key of a certificate and the passphrase scmuggler made
    /// for it are secrets by their form: sendable, masked in an object
    /// and in raw text (also with the `\n` of a JSON string), and replaced
    /// by the placeholder on a side that keeps no secrets.
    #[test]
    fn a_private_key_and_its_passphrase_are_found_by_form() {
        const KEY: &str =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\nxyz=\n-----END ENCRYPTED PRIVATE KEY-----";
        let pass = key_passphrase(&[7u8; 12]);
        assert_eq!(pass.len(), 30);
        assert!(is_key_passphrase(&Value::from(pass.as_str())));
        assert!(!is_key_passphrase(&Value::from("scmk1-short")));
        assert!(!is_key_passphrase(&Value::from(format!("{pass}0"))));
        let key = Value::from(KEY);
        assert!(is_key_block(&key) && is_sendable_secret(&key) && is_kept_secret(&key));
        for no in [
            "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----",
            "text -----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY----- and more",
        ] {
            assert!(!is_key_block(&Value::from(no)), "{no}");
        }
        assert_eq!(
            key_block_in(&format!(
                "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n{KEY}\n"
            )),
            Some(KEY)
        );
        assert_eq!(key_block_in("-----BEGIN CERTIFICATE-----\nAA"), None);
        let cert = json!({"name": "c", "private_key": KEY, "passphrase": (pass.as_str())});
        let shown = masked(&cert);
        assert_eq!(shown["private_key"], SECRET_SHOWN);
        assert_eq!(shown["passphrase"], SECRET_SHOWN);
        assert!(holds_stored_secret(&cert));
        let line = format!("a {} b {pass} c -----BEGIN x", cert["private_key"]);
        let out = masked_text(&line);
        assert!(!out.contains("MIIB") && !out.contains(&pass), "{out}");
        assert!(out.ends_with(" c -----BEGIN x"), "{out}");
        let mut plain = cert.clone();
        // Without the secret paths these are texts in the form of a
        // secret outside a secret field, which get the marker.
        without_stored(&mut plain, &[]);
        assert_eq!(plain["private_key"], HIDDEN_TEXT);
        assert_eq!(plain["passphrase"], HIDDEN_TEXT);
    }

    /// Tenant-level secrets are found by place: a printed object shows
    /// neither value and still says that one changed. A `null`, the
    /// placeholder, and a field elsewhere stay as they are.
    #[test]
    fn a_secret_found_by_its_place_is_printed_as_a_changed_or_unchanged_token() {
        let secrets = &["auth.token", "list.value"];
        let old = json!({"name": "n", "auth": {"token": "plain one", "user": "kept"},
                         "list": [{"value": 7}, {"value": null}], "token": "elsewhere"});
        let new = json!({"name": "n", "auth": {"token": "plain two", "user": "kept"},
                         "list": [{"value": 7}, {"value": SECRET_PLACEHOLDER}], "token": "elsewhere"});
        let (a, b) = (disguised(&old, secrets), disguised(&new, secrets));
        assert_eq!(a["auth"]["user"], "kept");
        assert_eq!(a["token"], "elsewhere");
        assert_eq!(a["list"][1]["value"], Value::Null);
        assert_eq!(b["list"][1]["value"], SECRET_PLACEHOLDER);
        let (before, after) = shown_pair(&a, &b);
        let text = format!("{before} {after}");
        assert!(!text.contains("plain") && !text.contains(":7"), "{text}");
        assert_eq!(before["auth"]["token"], SECRET_SHOWN);
        assert_eq!(after["auth"]["token"], SECRET_SHOWN_CHANGED);
        assert_eq!(after["list"][0]["value"], SECRET_SHOWN);
        assert_eq!(disguised(&old, &[]), old);
    }

    #[test]
    fn only_the_stored_form_of_a_secret_is_kept_and_only_when_asked() {
        let (_, c) = crate::client::collection_named("bgp-auth-profiles").unwrap();
        let stored = format!("{STORED_SECRET_PREFIX}{}", "Ab+/".repeat(12));
        for (value, is_stored) in [
            (Value::from(stored.clone()), true),
            (Value::from("-AQ==short"), false),
            (
                Value::from(format!("{STORED_SECRET_PREFIX}{}", "a b ".repeat(12))),
                false,
            ),
            (Value::from(format!("x{stored}")), false),
            (Value::from("********"), false),
            (Value::from(SECRET_PLACEHOLDER), false),
            (Value::from(7), false),
        ] {
            assert_eq!(is_stored_secret(&value), is_stored, "{value:?}");
            let item = json!({"name": "p", "folder": "All", "secret": (value.clone())});
            let hidden = canonicalize(vec![item.clone()], c).remove(0);
            assert_eq!(
                hidden["secret"],
                Value::from(SECRET_PLACEHOLDER),
                "{value:?}"
            );
            let kept = canonicalize_keeping(vec![item.clone()], c, true).remove(0);
            let expected = if is_stored {
                value.clone()
            } else {
                Value::from(SECRET_PLACEHOLDER)
            };
            assert_eq!(kept["secret"], expected, "{value:?}");
            assert_eq!(has_secret_field(&item, c.secrets), !is_stored, "{value:?}");
            assert_eq!(
                stored_secrets(&item, c.secrets).len(),
                usize::from(is_stored)
            );
        }
        let null = json!({"name": "p", "secret": null});
        assert!(has_secret_field(&null, c.secrets));
        assert!(!has_secret_field(&json!({"name": "p"}), c.secrets));
    }

    #[test]
    fn a_printed_object_shows_no_stored_secret() {
        let one = format!("{STORED_SECRET_PREFIX}{}", "A".repeat(40));
        let two = format!("{STORED_SECRET_PREFIX}{}", "B".repeat(40));
        let v = json!({"name": "p", "note": (one.clone()), "server": [{"secret": (one.clone())}, {"secret": (two.clone())}]});
        let text = masked(&v).to_string();
        assert!(!text.contains(STORED_SECRET_PREFIX), "{text}");
        assert_eq!(text.matches(SECRET_SHOWN).count(), 3, "{text}");
        assert!(holds_stored_secret(&v) && !holds_stored_secret(&masked(&v)));
        let changed = json!({"name": "p", "note": (one.clone()), "server": [{"secret": (one.clone())}, {"secret": (one.clone())}]});
        let (before, after) = shown_pair(&v, &changed);
        assert_eq!(before, masked(&v));
        assert_eq!(after["server"][0]["secret"], Value::from(SECRET_SHOWN));
        assert_eq!(
            after["server"][1]["secret"],
            Value::from(SECRET_SHOWN_CHANGED)
        );
        let fewer = json!({"name": "p", "server": [{"secret": (one.clone())}]});
        let (_, after) = shown_pair(&v, &fewer);
        assert_eq!(after["server"][0]["secret"], Value::from(SECRET_SHOWN));
        let (_, same) = shown_pair(&v, &v);
        assert_eq!(same, masked(&v));
    }

    #[test]
    fn a_manifest_without_predefined_content_round_trips_with_its_key_and_marker() {
        let mut m = manifest_with_folders(&["Shared"]);
        let text = yaml::emit(&m.to_value());
        assert!(!text.contains("predefined"), "{text}");
        assert!(!text.contains(PREDEFINED_MARKER), "{text}");
        assert_eq!(
            Manifest::from_value(&yaml::parse(&text).unwrap())
                .unwrap()
                .without_predefined,
            None
        );
        m.without_predefined = Some(vec!["default".into(), "office365".into()]);
        let text = yaml::emit(&m.to_value());
        let key = "predefined: left_out\npredefined_snippets:\n  - default\n  - office365\n";
        let marker = format!("  - api: {PREDEFINED_MARKER}\n    collections: []\n");
        assert!(text.contains(key), "{text}");
        assert!(text.contains(&marker), "{text}");
        let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
        assert_eq!(back, m);
        // A manifest whose only `tenant` entry is the marker holds no
        // tenant-level data, as an export limited with --folder.
        assert_eq!(back.tenant, None);
        // What a reader without the special case does with the marker.
        let mut old = m.clone();
        old.without_predefined = None;
        old.tenant = Some(vec![TenantEntry {
            api: PREDEFINED_MARKER.into(),
            collections: Vec::new(),
            unavailable: Vec::new(),
        }]);
        let e = check_tenant(&old).unwrap_err();
        assert!(e.to_string().contains("not a plain name"), "{e}");
        // The key without the marker, the marker without the key, a value
        // this version does not know, and the key without its list.
        let parse = |text: &str| Manifest::from_value(&yaml::parse(text).unwrap());
        let e = parse(&text.replace(&format!("tenant:\n{marker}"), "")).unwrap_err();
        assert!(
            format!("{e:#}").contains("has `predefined` and lacks"),
            "{e:#}"
        );
        let e = parse(&text.replace(key, "")).unwrap_err();
        assert!(format!("{e:#}").contains("lacks `predefined`"), "{e:#}");
        let e = parse(&text.replace("predefined: left_out", "predefined: kept")).unwrap_err();
        assert!(format!("{e:#}").contains("does not know"), "{e:#}");
        let e = parse(&text.replace("predefined: left_out\n", "")).unwrap_err();
        assert!(format!("{e:#}").contains("lacks `predefined`"), "{e:#}");
        let no_list = text.replace("predefined_snippets:\n  - default\n  - office365\n", "");
        let e = parse(&no_list).unwrap_err();
        assert!(format!("{e:#}").contains("predefined_snippets"), "{e:#}");
        // An empty list is a tenant without a locked snippet.
        m.without_predefined = Some(Vec::new());
        let text = yaml::emit(&m.to_value());
        assert!(text.contains("predefined_snippets: []\n"), "{text}");
        assert_eq!(parse(&text).unwrap(), m);
        // With tenant-level data and the other markers.
        m.tenant = Some(vec![TenantEntry {
            api: "setup".into(),
            collections: vec!["snippets".into()],
            unavailable: Vec::new(),
        }]);
        m.snippet_filter = vec!["branch".into()];
        m.snippets = Some(Snippets::default());
        let all = yaml::emit(&m.to_value());
        assert!(all.contains(SNIPPET_MARKER) && all.contains(PREDEFINED_MARKER));
        assert_eq!(parse(&all).unwrap(), m);
    }

    /// Review of item 32: the keys of the tenant-level objects a snapshot
    /// left out round-trip through `left_out.yaml`, a missing file is
    /// `None`, and a file of another shape is an error. No collection of
    /// any tenant-level API has the file's name.
    #[test]
    fn the_left_out_keys_round_trip_and_a_missing_file_is_none() {
        let dir = scratch_dir("left-out");
        assert_eq!(read_left_out(&dir).unwrap(), None);
        let mut keys = LeftOutKeys::new();
        keys.insert("zones".into(), vec!["b".into(), "a".into(), "a".into()]);
        keys.insert("rules".into(), Vec::new());
        write_left_out(&dir, &keys).unwrap();
        let text = std::fs::read_to_string(dir.join("left_out.yaml")).unwrap();
        assert_eq!(text, "rules: []\nzones:\n  - a\n  - b\n");
        let back = read_left_out(&dir).unwrap().unwrap();
        assert_eq!(back["zones"], ["a", "b"].map(String::from).into());
        assert!(back["rules"].is_empty());
        std::fs::write(dir.join("left_out.yaml"), "- a\n").unwrap();
        assert!(read_left_out(&dir).is_err());
        std::fs::write(dir.join("left_out.yaml"), "zones:\n  - a: 1\n").unwrap();
        assert!(read_left_out(&dir).is_err());
        for api in crate::scope::TENANT_APIS {
            for c in api.collections {
                assert_ne!(c.name, LEFT_OUT_FILE, "{}", api.name);
            }
        }
    }

    /// Review of item 32 (**live**, a read-only export of the lab tenant on
    /// 2026-12-16): a folder's own object that overrides an object of the
    /// predefined catalog carries `override_loc: predefined-snippet` and
    /// `override_type: snippet` and no `snippet` field. It is the user's
    /// object and is kept. A copy of a locked snippet's object that
    /// overrides a predefined one carries `snippet` too and is left out.
    #[test]
    fn a_folder_object_that_overrides_a_predefined_one_is_kept() {
        let shipped = Shipped::with(["default".to_string()]);
        let own = crate::json::json!({
            "name": "tag", "folder": "All",
            "override_loc": "predefined-snippet", "override_type": "snippet"
        });
        assert!(!shipped.folder_item(&own));
        let above = crate::json::json!({
            "name": "tag", "folder": "Branch",
            "override_loc": "All", "override_type": "container"
        });
        assert!(!shipped.folder_item(&above));
        let copy = crate::json::json!({
            "name": "tag", "folder": "All", "snippet": "default",
            "override_loc": "predefined-snippet", "override_type": "snippet"
        });
        assert!(shipped.folder_item(&copy));
    }

    /// Review of item 32: a manifest that lists a snippet it holds under
    /// `predefined_snippets` is refused, on read and on write.
    #[test]
    fn a_manifest_that_left_out_a_snippet_it_holds_is_refused() {
        let mut m = manifest_with_folders(&["Shared"]);
        m.snippets = Some(Snippets {
            exported: vec![SnippetEntry {
                name: "mine".into(),
                dir: "mine".into(),
            }],
            ..Snippets::default()
        });
        m.without_predefined = Some(vec!["default".into()]);
        let text = yaml::emit(&m.to_value());
        assert!(Manifest::from_value(&yaml::parse(&text).unwrap()).is_ok());
        m.without_predefined = Some(vec!["default".into(), "mine".into()]);
        let text = yaml::emit(&m.to_value());
        let e = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap_err();
        assert!(format!("{e:#}").contains("predefined_snippets"), "{e:#}");
        assert!(write_manifest(&scratch_dir("locked-held"), &m).is_err());
    }

    #[test]
    fn manifest_folder_that_is_not_a_plain_name_is_rejected() {
        let dir = scratch_dir("manifest-folders");
        std::fs::create_dir_all(&dir).unwrap();
        for bad in [
            "",
            ".",
            "..",
            "/etc",
            "../other",
            "a/b",
            r"a\\b",
            r"C:\\x",
            r"a\u001b[2Kb",
            r"a\u0000b",
            r"a\u009bb",
            r"Sh\u202ederah",
            r"a\u2028b",
            r"a\u2029b",
            r"a\u2066b",
            r"a\u200fb",
            r"a\u061cb",
            ".git",
            ".gitignore",
            ".hidden",
            "manifest.yaml",
            "manifest.json",
        ] {
            let body = format!(
                "tsg_id: \"1\"\nexported_at: x\ntool_version: x\nfolders:\n  - Shared\n  - \"{bad}\"\n"
            );
            std::fs::write(dir.join("manifest.yaml"), body).unwrap();
            let e = read_manifest(&dir).unwrap_err();
            let text = format!("{e:#}");
            assert!(text.contains("folders[1]"), "{bad:?}: {text}");
            assert!(
                !text.chars().any(crate::text::is_unsafe_for_terminal),
                "{bad:?}: {text:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_folder_names_seen_live_are_accepted() {
        let dir = scratch_dir("manifest-folders-ok");
        let m = manifest_with_folders(&["Shared", "All", "ngfw-shared", "Mobile Users", "a.b_c"]);
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest(&dir).unwrap(), m);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_manifest_refuses_a_folder_that_is_not_a_plain_name() {
        let dir = scratch_dir("manifest-write-bad");
        for bad in ["..", "a/b", "/abs", "", ".git", "manifest.yaml"] {
            let e = write_manifest(&dir, &manifest_with_folders(&[bad])).unwrap_err();
            assert!(format!("{e:#}").contains("folders[0]"), "{bad:?}: {e:#}");
        }
        assert!(!dir.join("manifest.yaml").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_directory_name_the_export_writes_passes_the_manifest_check() {
        for name in [
            "Shared",
            "Mobile Users",
            "a/b",
            "..",
            ".git",
            "C:\\x",
            "a:b",
            "trailing.",
            " padded ",
            "caf\u{e9}",
            "100%",
            "v1.2_x-y",
        ] {
            let entry = FolderEntry {
                dir: crate::folders::dir_name(name).unwrap(),
                ..FolderEntry::plain(name)
            };
            check_folders(&[entry]).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    #[test]
    fn a_bare_string_folder_list_marks_a_manifest_from_before_folder_discovery() {
        let head = "tsg_id: \"1\"\nexported_at: x\ntool_version: x\n";
        let dir = scratch_dir("manifest-legacy");
        std::fs::create_dir_all(&dir).unwrap();
        for (folders, expected) in [
            ("folders:\n  - Shared\n", true),
            ("folders:\n  - Shared\n  - dir: All\n    name: All\n", true),
            ("folders:\n  - dir: Shared\n    name: Shared\n", false),
            ("folders: []\n", false),
        ] {
            std::fs::write(dir.join("manifest.yaml"), format!("{head}{folders}")).unwrap();
            let m = read_manifest(&dir).unwrap();
            assert_eq!(m.before_discovery, expected, "{folders}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_marker_id_is_kept_by_listed_folder_and_only_when_it_is_the_only_one() {
        let mut ids = IdMap::default();
        ids.record_markers(
            "security-rules",
            "Shared",
            &[json!({"id": "m1", "name": "s"})],
        );
        let key = |folder: &str| ObjectKey {
            name: Some("s".to_string()),
            folder: folder.to_string(),
            snippet: None,
        };
        assert_eq!(ids.marker("security-rules", &key("Shared")), Some("m1"));
        assert_eq!(ids.marker("security-rules", &key("")), None);
        assert_eq!(ids.marker("nat-rules", &key("Shared")), None);
        assert_eq!(ids.get("security-rules", &key("Shared")), IdLookup::Unknown);
        let again = json!({"id": "m2", "name": "s", "folder": "Shared"});
        ids.record_markers("security-rules", "Shared", &[again]);
        assert_eq!(ids.marker("security-rules", &key("Shared")), None);
    }

    #[test]
    fn audit_a_manifest_dir_that_dir_name_never_writes_is_refused() {
        // `is_plain_dir` says it accepts what `folders::dir_name` can write,
        // but `dir_name` encodes the first character of a Windows device name,
        // and a manifest with `dir: NUL` or `dir: con.txt` loads. On Windows
        // `root.join("NUL")` is the null device, not a directory.
        for dir in ["NUL", "con.txt", "COM1", "lpt9"] {
            assert_ne!(crate::folders::dir_name(dir).unwrap(), dir);
            let entry = FolderEntry {
                name: "x".to_string(),
                dir: dir.to_string(),
                listed_as: None,
                unavailable: Vec::new(),
            };
            assert!(
                check_folders(&[entry]).is_err(),
                "a manifest dir `{dir}` loads although dir_name never writes it"
            );
        }
    }

    #[test]
    fn the_filter_children_key_is_written_with_a_filter_and_read_back() {
        let dir = scratch_dir("manifest-filter-children");
        let mut m = Manifest {
            tsg_id: "1".into(),
            exported_at: "2026-12-04T00:00:00Z".into(),
            tool_version: "0.1.0".into(),
            folders: Vec::new(),
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: Vec::new(),
            collections: Vec::new(),
            before_discovery: false,
            snippets: None,
            tenant: None,
            converted_from: None,
            snippet_filter: Vec::new(),
            without_predefined: None,
            secrets_kept: false,
            tenant_secrets: false,
            files: None,
        };
        write_manifest_marked(&dir, &m, true).unwrap();
        assert_eq!(read_manifest_marked(&dir).unwrap(), (m.clone(), false));
        m.filter = vec!["Mid".into()];
        write_manifest_marked(&dir, &m, true).unwrap();
        let text = std::fs::read_to_string(dir.join(MANIFEST)).unwrap();
        assert!(text.contains("filter_children: true\n"), "{text}");
        assert_eq!(read_manifest_marked(&dir).unwrap(), (m.clone(), true));
        assert_eq!(read_manifest(&dir).unwrap(), m);
        write_manifest(&dir, &m).unwrap();
        assert_eq!(read_manifest_marked(&dir).unwrap(), (m.clone(), false));
        let head = "exported_at: \"2026-12-04T00:00:00Z\"\nfolders: []\n";
        let tail = "tool_version: \"0.1.0\"\ntsg_id: \"1\"\n";
        for bad in [
            "filter:\n  - Mid\nfilter_children: \"yes\"\n",
            "filter_children: true\n",
        ] {
            std::fs::write(dir.join(MANIFEST), format!("{head}{bad}{tail}")).unwrap();
            let e = format!("{:#}", read_manifest_marked(&dir).unwrap_err());
            assert!(e.contains("filter_children"), "{e}");
        }
    }

    #[test]
    fn a_repeated_name_or_directory_is_found_at_its_first_repeat() {
        let entry = |name: &str, dir: &str| FolderEntry {
            name: name.to_string(),
            dir: dir.to_string(),
            listed_as: None,
            unavailable: Vec::new(),
        };
        let err = |entries: &[FolderEntry]| format!("{:#}", check_folders(entries).unwrap_err());
        let names = [entry("a", "a"), entry("b", "b"), entry("a", "c")];
        assert!(err(&names).contains("folders[2] has the same name as folders[0]"));
        let dirs = [entry("a", "a"), entry("b", "Dir"), entry("c", "dIR")];
        assert!(err(&dirs).contains("folders[2] has the same directory as folders[1]"));
        assert!(check_folders(&[entry("a", "a"), entry("b", "b")]).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_directory_or_a_fifo_is_no_snapshot_part() {
        let root = scratch_dir("snapshot-linked-parts");
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::create_dir_all(root.join("snap")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("snap").join("Shared")).unwrap();
        let snap = root.join("snap");
        assert!(real_dir(&snap, "Shared").is_err());
        assert!(read_collection_in(&snap, "Shared", "tags").is_err());
        assert!(!real_dir(&snap, "Missing").unwrap());
        assert_eq!(read_collection_in(&snap, "Missing", "tags").unwrap(), None);
        std::fs::create_dir_all(snap.join("snippets")).unwrap();
        std::fs::create_dir_all(root.join("real").join("x")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), snap.join("tenant")).unwrap();
        assert!(real_dir(&snap, "tenant/x").is_err());
        let fifo = snap.join("snippets").join("tags.yaml");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if made.is_ok_and(|s| s.success()) {
            assert!(read_collection_if_present(&snap.join("snippets"), "tags").is_err());
        }
    }
}

#[cfg(test)]
mod audit_parsers_sec {
    use super::*;
    use crate::json::json;
    use std::time::{Duration, Instant};

    fn scratch(name: &str) -> crate::scratch::Scratch {
        crate::scratch::Scratch::new(name)
    }

    const HEAD: &str =
        "exported_at: \"2026-12-04T00:00:00Z\"\ntool_version: \"0.1.0\"\ntsg_id: \"1\"\n";

    /// A hostile manifest of 20,000 folders (about 1 MB) must not take
    /// minutes to load: `check_folders` compares every pair of entries and
    /// allocates two lower-case strings per pair.
    #[test]
    fn audit_a_manifest_with_many_folders_loads_in_linear_time() {
        let dir = scratch("audit-many-folders");
        std::fs::create_dir_all(&dir).unwrap();
        let mut text = String::from("exported_at: \"2026-12-04T00:00:00Z\"\nfolders:\n");
        for i in 0..20_000 {
            text.push_str(&format!("  - dir: d{i}\n    name: n{i}\n"));
        }
        text.push_str("tool_version: \"0.1.0\"\ntsg_id: \"1\"\n");
        std::fs::write(dir.join(MANIFEST), text).unwrap();
        let started = Instant::now();
        read_manifest(&dir).unwrap();
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "took {took:?}");
    }

    /// The same for `snippets`, which `check_snippets` compares pair by pair.
    #[test]
    fn audit_a_manifest_with_many_snippets_loads_in_linear_time() {
        let dir = scratch("audit-many-snippets");
        std::fs::create_dir_all(&dir).unwrap();
        let mut text = String::from(
            "attached_snippets: []\nexported_at: \"2026-12-04T00:00:00Z\"\nfolders: []\nsnippets:\n",
        );
        for i in 0..20_000 {
            text.push_str(&format!("  - dir: d{i}\n    name: n{i}\n"));
        }
        text.push_str("tool_version: \"0.1.0\"\ntsg_id: \"1\"\n");
        std::fs::write(dir.join(MANIFEST), text).unwrap();
        let started = Instant::now();
        read_manifest(&dir).unwrap();
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "took {took:?}");
    }

    /// A collection file of a hostile snapshot that is a symbolic link to a
    /// file outside the snapshot is read through the link, so `diff` and
    /// `import` take another directory's objects (or `/dev/zero`, or a
    /// FIFO) for this snapshot's.
    #[cfg(unix)]
    #[test]
    fn audit_a_collection_file_that_links_out_of_the_snapshot_is_refused() {
        let root = scratch("audit-link-out");
        let outside = root.join("outside");
        let snap = root.join("snap").join("Shared");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&snap).unwrap();
        write_collection(
            &outside,
            "tags",
            &[json!({"name": "foreign", "folder": "Shared"})],
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.join("tags.yaml"), snap.join("tags.yaml")).unwrap();
        let read = read_collection_if_present(&snap, "tags");
        assert!(
            read.is_err(),
            "the link was followed and read {:?}",
            read.unwrap()
        );
    }

    /// The manifest is read through a link in the same way.
    #[cfg(unix)]
    #[test]
    fn audit_a_manifest_that_links_out_of_the_snapshot_is_refused() {
        let root = scratch("audit-manifest-link");
        let outside = root.join("outside");
        let snap = root.join("snap");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(outside.join(MANIFEST), format!("{HEAD}folders: []\n")).unwrap();
        std::os::unix::fs::symlink(outside.join(MANIFEST), snap.join(MANIFEST)).unwrap();
        assert!(read_manifest(&snap).is_err(), "the link was followed");
    }

    /// No read of a snapshot file has a size limit: `read_to_string` takes
    /// the whole file into memory before the parser sees a byte, so a
    /// sparse file of several GiB (or a link to `/dev/zero`) exhausts
    /// memory. This test uses a sparse file one byte over the cap of 256 MiB
    /// (the review used 160 MiB, which is under the cap that was decided)
    /// and asks for a refusal that names the size.
    #[test]
    fn audit_a_huge_collection_file_is_refused_by_its_size() {
        let dir = scratch("audit-huge-file");
        std::fs::create_dir_all(&dir).unwrap();
        let f = std::fs::File::create(dir.join("tags.yaml")).unwrap();
        f.set_len(MAX_FILE_BYTES + 1).unwrap();
        drop(f);
        let err = format!(
            "{:#}",
            read_collection_if_present(&dir, "tags").unwrap_err()
        );
        assert!(
            err.contains("large") || err.contains("size") || err.contains("bytes"),
            "{err}"
        );
    }

    /// `is_plain_dir` accepts the device names Windows reserves, which
    /// `folders::dir_name` never writes. On Windows `CON\addresses.yaml` or
    /// `NUL` are no directories of the snapshot, and a re-export removes
    /// every `dir` the previous manifest lists.
    #[test]
    fn audit_a_windows_device_name_is_no_plain_dir() {
        for dir in ["CON", "nul", "Aux", "COM1", "lpt9", "con.yaml", "NUL.txt"] {
            assert!(!is_plain_dir(dir), "{dir} was accepted as a folder dir");
        }
    }
}

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec {
    use super::*;
    use crate::json::json;

    /// The fix pass hides a URL with a credential in its query in the
    /// tenant-level `secret_urls` fields and refuses such a URL in a
    /// Panorama list, but the folder-scoped `external-dynamic-lists` of an
    /// SCM tenant hide only `auth.password`. An export of a tenant whose
    /// list fetches `https://feed/list.txt?token=...` writes the token into
    /// the snapshot, and so does one with user info in the URL.
    #[test]
    fn fix34sec_a_folder_edl_url_with_a_credential_is_hidden_in_the_snapshot() {
        let (_, edls) = crate::client::collection_named("external-dynamic-lists").unwrap();
        let items = vec![
            json!({"id": "00000000-0000-4000-8000-000000000001", "name": "q",
                   "folder": "All", "type": {"ip": {"url":
                   "https://feeds.example/list.txt?token=feedsecret0123456789",
                   "recurring": {"hourly": {}}}}}),
            json!({"id": "00000000-0000-4000-8000-000000000002", "name": "u",
                   "folder": "All", "type": {"url": {"url":
                   "https://user:pwsecret0123456789@feeds.example/list.txt",
                   "recurring": {"hourly": {}}}}}),
        ];
        let text = json::to_string(&Value::Array(canonicalize(items, edls)));
        assert!(
            !text.contains("feedsecret0123456789") && !text.contains("pwsecret0123456789"),
            "a list URL credential is in the snapshot: {text}"
        );
    }
}

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec {
    use super::*;
    use crate::json::json;

    /// Every other secret path hides whatever value it finds (a list member
    /// by member, an object whole). The `@url` form of the second pass
    /// hides only a string that is a secret URL (`secret_here`), so a URL
    /// with a credential inside an object at that place is kept, and
    /// `hide_below` then walks into it, where no path matches (a list is
    /// walked member by member at the same path, so it is hidden). The
    /// registry gives `type.<kind>.url` a string; an answer of another
    /// shape fails open here where every other secret fails closed, and
    /// `has_secret_field` says the object holds no secret, so it would be
    /// written.
    #[test]
    fn fix34bsec_a_secret_url_in_a_list_or_object_at_an_url_place_is_hidden() {
        let c = crate::client::collection_named("external-dynamic-lists")
            .unwrap()
            .1;
        let mut leaked = Vec::new();
        for (shape, url) in [
            (
                "list",
                json!(["https://u:pw0123456789@feeds.example/l.txt"]),
            ),
            (
                "object",
                json!({"value": "https://feeds.example/l.txt?token=pw0123456789"}),
            ),
        ] {
            let item = json!({"name": "feed", "folder": "Shared", "type": {"ip": {"url": url}}});
            let out = canonicalize(vec![item.clone()], c);
            if crate::json::to_string(&out[0]).contains("pw0123456789")
                || !has_secret_field(&item, c.secrets)
            {
                leaked.push(shape);
            }
        }
        assert!(leaked.is_empty(), "a secret URL was kept as: {leaked:?}");
    }
}

#[cfg(test)]
mod files_list {
    use super::*;
    use crate::json::json;

    /// `from_value` checks the file list, so a manifest that names a file
    /// outside the snapshot does not load.
    #[test]
    fn mut35_a_manifest_whose_file_list_leaves_the_snapshot_does_not_load() {
        let good = listed(&["Shared/tags.yaml"]);
        let text = yaml::emit(&good.to_value());
        Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
        let bad = text.replace("  - Shared/tags.yaml\n", "  - ../tags.yaml\n");
        assert_ne!(bad, text);
        let e = Manifest::from_value(&yaml::parse(&bad).unwrap()).unwrap_err();
        assert!(format!("{e:#}").contains("files[0]"), "{e:#}");
    }

    /// A file directly in a directory counts only when a `/` follows the
    /// directory name: `tenant/airsx.yaml` is no file of `tenant/airs`.
    #[test]
    fn mut35_a_file_list_names_a_file_in_a_directory_only_after_a_slash() {
        let m = listed(&["tenant/airsx.yaml"]);
        check_files(&m).unwrap();
        assert!(m.lists_files_in("tenant"));
        assert!(!m.lists_files_in("tenant/airs"));
    }

    fn listed(files: &[&str]) -> Manifest {
        let mut m = super::tests::manifest_with_folders(&["Shared"]);
        m.collections = vec!["addresses".into(), "tags".into()];
        m.files = Some(files.iter().map(|f| f.to_string()).collect());
        m
    }

    /// The file list goes with a marker entry that an older reader
    /// refuses, and key and marker must come together.
    #[test]
    fn a_file_list_round_trips_with_a_marker_that_an_older_reader_refuses() {
        let m = listed(&["Shared/tags.yaml"]);
        let text = yaml::emit(&m.to_value());
        assert!(text.contains("files:\n  - Shared/tags.yaml\n"), "{text}");
        let marker = format!("  - api: {FILES_MARKER}\n    collections: []\n");
        assert!(text.contains(&marker), "{text}");
        let back = Manifest::from_value(&yaml::parse(&text).unwrap()).unwrap();
        assert_eq!(back, m);
        assert!(
            back.tenant.is_none(),
            "a list of markers alone is no tenant data"
        );

        let mut old = m.clone();
        old.files = None;
        old.tenant = Some(vec![TenantEntry {
            api: FILES_MARKER.into(),
            collections: Vec::new(),
            unavailable: Vec::new(),
        }]);
        let e = check_tenant(&old).unwrap_err();
        assert!(e.to_string().contains("not a plain name"), "{e}");

        let no_marker = text.replace(&format!("tenant:\n{marker}"), "");
        let e = Manifest::from_value(&yaml::parse(&no_marker).unwrap()).unwrap_err();
        assert!(format!("{e:#}").contains("has `files` and lacks"), "{e:#}");
        let no_key = text.replace("files:\n  - Shared/tags.yaml\n", "");
        let e = Manifest::from_value(&yaml::parse(&no_key).unwrap()).unwrap_err();
        assert!(format!("{e:#}").contains("lacks `files`"), "{e:#}");
    }

    /// An entry can name only a collection file inside the snapshot.
    #[test]
    fn a_file_list_names_only_collection_files_inside_the_snapshot() {
        for good in [
            &["Shared/tags.yaml"][..],
            &["Shared/addresses.yaml", "Shared/tags.yaml"],
            &["snippets/s/tags.yaml", "tenant/airs/topics.yaml"],
            &[],
        ] {
            check_files(&listed(good)).unwrap();
        }
        for bad in [
            &["../x.yaml"][..],
            &["Shared/../tags.yaml"],
            &["/etc/x.yaml"],
            &["tags.yaml"],
            &["Shared/tags.json"],
            &["Shared/.yaml"],
            &["Shared/x/tags.yaml"],
            &["snippets/s/x/tags.yaml"],
            &["Shared//tags.yaml"],
            &["Shared/tags.yaml", "Shared/addresses.yaml"],
            &["Shared/tags.yaml", "Shared/tags.yaml"],
            &["Shared\\tags.yaml"],
        ] {
            assert!(check_files(&listed(bad)).is_err(), "{bad:?}");
        }
    }

    /// A listed file must exist, an unlisted one must not, and an
    /// unlisted missing file is empty only where the manifest holds
    /// the collection.
    #[test]
    fn a_listed_file_must_exist_and_an_unlisted_one_reads_as_empty_or_absent() {
        let base = crate::scratch::Scratch::new("files-list-read");
        write_collection(&base.join("Shared"), "tags", &[json!({"name": "t"})]).unwrap();
        let files = vec!["Shared/tags.yaml".to_string()];
        let read = |name: &str, held: bool| read_listed(&base, "Shared", name, Some(&files), held);
        assert_eq!(read("tags", true).unwrap().unwrap().len(), 1);
        assert_eq!(read("addresses", true).unwrap(), Some(Vec::new()));
        assert_eq!(read("addresses", false).unwrap(), None);
        assert_eq!(
            read_listed(&base, "Other", "addresses", Some(&files), true).unwrap(),
            Some(Vec::new()),
            "a folder without a directory holds nothing"
        );

        write_collection(&base.join("Shared"), "addresses", &[]).unwrap();
        let e = read("addresses", true).unwrap_err().to_string();
        assert!(e.contains("does not name this file"), "{e}");
        assert!(read_listed(&base, "Shared", "addresses", None, true)
            .unwrap()
            .is_some());

        std::fs::remove_file(base.join("Shared/tags.yaml")).unwrap();
        let e = read("tags", true).unwrap_err().to_string();
        assert!(
            e.contains("lists this file, and the snapshot does not have it"),
            "{e}"
        );
    }

    /// `expects_files_in` follows the file list, so a folder whose
    /// collections are all empty needs no directory.
    #[test]
    fn a_folder_needs_a_directory_only_when_the_list_names_a_file_in_it() {
        let m = listed(&["Shared/tags.yaml", "snippets/s/tags.yaml"]);
        assert!(m.expects_files_in(&m.folders[0]));
        assert!(m.lists_files_in("snippets/s"));
        assert!(!m.lists_files_in("snippets"));
        assert!(!m.lists_files_in("Share"));
        let none = listed(&[]);
        assert!(!none.expects_files_in(&none.folders[0]));
    }
}

#[cfg(test)]
mod rev35sec {
    use super::*;

    fn with_list() -> Manifest {
        let mut m = super::tests::manifest_with_folders(&["Shared"]);
        m.collections = vec!["tags".into()];
        m.files = Some(Vec::new());
        m
    }

    /// Security review of the file list: `Snapshot::open` checked every
    /// `tenant/<api>` directory with `real_dir` before it read
    /// `left_out.yaml` there. With a file list it checks only a directory
    /// the list names a file in, so an API whose collections are all
    /// empty gets no check, and `read_left_out` follows a symbolic link
    /// put in the place of `tenant/<api>` to a file outside the snapshot.
    /// Rule: every directory inside a snapshot is checked with `real_dir`
    /// before a file in it is read.
    #[cfg(unix)]
    #[test]
    fn rev35sec_left_out_is_not_read_through_a_linked_tenant_directory() {
        let base = crate::scratch::Scratch::new("rev35sec-left-out-link");
        let root = base.join("snap");
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("left_out.yaml"), "topics:\n  - forged\n").unwrap();
        let mut m = with_list();
        m.without_predefined = Some(Vec::new());
        m.tenant = Some(vec![TenantEntry {
            api: "airs".into(),
            collections: vec!["topics".into(), "profiles".into()],
            unavailable: Vec::new(),
        }]);
        std::fs::create_dir_all(root.join("tenant")).unwrap();
        write_manifest(&root, &m).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("tenant/airs")).unwrap();
        let opened = crate::diff::Snapshot::open(&root);
        assert!(
            opened.is_err(),
            "a linked tenant/airs was accepted and its left_out.yaml read from outside the snapshot"
        );
    }

    /// Security review of the file list: a manifest with `files` and no
    /// `collections` (the form of a snapshot from before item 11) reads
    /// every missing file of the seven first collections as an empty
    /// collection, where without `files` such a file is a `?` line and
    /// never a delete. No export writes `files` without `collections`, so
    /// such a manifest is a hand edit, and an ordinary import of it plans
    /// the delete of every address, tag, and rule of every folder. The
    /// combination should not load.
    #[test]
    fn rev35sec_a_file_list_without_collections_is_refused() {
        let mut m = with_list();
        m.collections = Vec::new();
        let text = yaml::emit(&m.to_value());
        let loaded = Manifest::from_value(&yaml::parse(&text).unwrap());
        assert!(
            loaded.is_err(),
            "a file list without `collections` loads, so every missing file reads as empty"
        );
    }
}

/// Bug review of item 52.
#[cfg(test)]
mod rev52_bugs {
    use super::*;
    use crate::json::json;

    /// A secret that did not change is not marked as changed because
    /// another entry with a secret was added or removed next to it.
    #[test]
    fn rev52_an_unchanged_secret_is_not_marked_changed_when_an_entry_is_added() {
        let one = format!("{STORED_SECRET_PREFIX}{}", "A".repeat(40));
        let two = format!("{STORED_SECRET_PREFIX}{}", "B".repeat(40));
        let before = json!({"name": "r", "server": [{"name": "s1", "secret": (one.clone())}]});
        let after = json!({"name": "r", "server": [
            {"name": "s1", "secret": (one.clone())},
            {"name": "s2", "secret": (two.clone())}]});
        let (old, new) = shown_pair(&before, &after);
        assert_eq!(old["server"][0]["secret"], Value::from(SECRET_SHOWN));
        // The secret of s1 is the same on both sides.
        assert_eq!(new["server"][0]["secret"], Value::from(SECRET_SHOWN));
        let text = crate::linediff::unified(&crate::yaml::emit(&old), &crate::yaml::emit(&new), 3);
        assert!(!text.contains("-    secret: <secret>"), "{text}");
        // And the other way round, when an entry goes.
        let (_, new) = shown_pair(&after, &before);
        assert_eq!(new["server"][0]["secret"], Value::from(SECRET_SHOWN));
    }
}

/// Security review of item 52 (stored secrets). Each test fails as long as
/// the finding it names stands.
#[cfg(test)]
mod rev52_sec {
    use super::*;

    /// A snapshot that `convert` made holds no secret SCM stored: a
    /// Panorama config encrypts its secrets under its own master key, in
    /// the same `-AQ==` form, and `convert` writes the placeholder. A
    /// manifest with `converted_from` and `secrets: kept` (both with their
    /// markers) is a contradiction that loads all the same, and an import
    /// of it sends every `-AQ==` text at a secret path of its files, which
    /// can only be Panorama's or typed by hand.
    #[test]
    fn rev52_sec_a_converted_manifest_that_claims_stored_secrets_does_not_load() {
        let m = Manifest {
            tsg_id: "panorama".to_string(),
            exported_at: "2026-12-23T00:00:00Z".to_string(),
            tool_version: "0".to_string(),
            folders: vec![FolderEntry {
                name: "DG".to_string(),
                dir: "DG".to_string(),
                listed_as: None,
                unavailable: Vec::new(),
            }],
            skipped_folders: Vec::new(),
            filter: vec!["DG".to_string()],
            ordered_collections: Vec::new(),
            collections: vec!["ike-gateways".to_string()],
            before_discovery: false,
            snippets: None,
            tenant: Some(Vec::new()),
            converted_from: Some("panorama".to_string()),
            snippet_filter: Vec::new(),
            without_predefined: None,
            secrets_kept: false,
            tenant_secrets: false,
            files: None,
        };
        let plain = m.to_value();
        assert!(Manifest::from_value(&plain).is_ok(), "the control");
        let claims = Manifest {
            secrets_kept: true,
            tenant_secrets: false,
            ..m
        };
        let loaded = Manifest::from_value(&claims.to_value());
        assert!(
            loaded.is_err(),
            "a converted manifest with `secrets: kept` loads, so its import would send the \
             `-AQ==` texts of a Panorama config"
        );
    }
}

/// Mutation review of item 52 (stored secrets): the cases the tests of the
/// change did not tell from a mutant.
#[cfg(test)]
mod rev52_mut {
    use super::*;
    use crate::json::json;

    fn stored(len: usize) -> String {
        format!("{STORED_SECRET_PREFIX}{}", "A".repeat(len))
    }

    /// The bounds of the stored form: 28 to 4096 characters after the
    /// prefix.
    #[test]
    fn rev52_mut_the_stored_form_has_28_to_4096_characters_after_its_prefix() {
        for (len, is_stored) in [(27, false), (28, true), (4096, true), (4097, false)] {
            assert_eq!(
                is_stored_secret(&Value::from(stored(len))),
                is_stored,
                "{len} characters after the prefix"
            );
        }
    }

    /// A list at a secret path is handled member by member: a stored form
    /// stays when secrets are kept, a `null` always, and nothing else.
    #[test]
    fn rev52_mut_the_members_of_a_list_at_a_secret_path_are_kept_one_by_one() {
        let secrets = &["keys"];
        let item = json!({"name": "p", "keys": [(stored(40)), "typed", null]});
        let mut kept = item.clone();
        hide_below(
            &mut kept,
            &mut Vec::new(),
            secrets,
            None,
            Some(&is_kept_secret),
        );
        assert_eq!(
            kept["keys"],
            json!([(stored(40)), SECRET_PLACEHOLDER, null])
        );
        let mut hidden = item.clone();
        hide_below(&mut hidden, &mut Vec::new(), secrets, None, None);
        assert_eq!(
            hidden["keys"],
            json!([SECRET_PLACEHOLDER, SECRET_PLACEHOLDER, null])
        );
        // The stored member alone does not make the object writable.
        assert!(has_secret_field(&item, secrets));
        assert_eq!(stored_secrets(&item, secrets), [stored(40).as_str()]);
    }

    /// An empty list at a secret path is still a value there, as it was
    /// before stored secrets were kept, so the object is not written.
    #[test]
    fn rev52_mut_an_empty_list_at_a_secret_path_still_counts_as_a_secret_field() {
        let secrets = &["keys"];
        assert!(has_secret_field(&json!({"name": "p", "keys": []}), secrets));
        assert!(stored_secrets(&json!({"name": "p", "keys": []}), secrets).is_empty());
    }

    /// One value that is no stored form is enough, wherever it sits among
    /// the stored ones.
    #[test]
    fn rev52_mut_one_secret_that_is_no_stored_form_counts_wherever_it_sits() {
        let secrets = &["server.secret"];
        let object = |first: &str, second: &str| json!({"name": "r", "server": [{"name": "a", "secret": first}, {"name": "b", "secret": second}]});
        let one = stored(40);
        assert!(has_secret_field(&object("typed", &one), secrets));
        assert!(has_secret_field(&object(&one, "typed"), secrets));
        assert!(!has_secret_field(&object(&one, &one), secrets));
        assert_eq!(stored_secrets(&object(&one, "typed"), secrets).len(), 1);
    }
}

/// Security review of item 53 (password hashes and tenant-level secrets).
#[cfg(test)]
mod rev53_sec {
    use super::*;

    /// `masked_text` runs over every quoted server answer and every trace
    /// line, so it must stay linear in a text of many `$`.
    #[test]
    fn rev53_sec_masking_a_text_of_many_dollar_signs_takes_linear_time() {
        let text = "$a".repeat(100_000);
        let started = std::time::Instant::now();
        let out = masked_text(&text);
        let took = started.elapsed();
        assert!(!out.is_empty());
        assert!(
            took < std::time::Duration::from_secs(2),
            "masking 200 KB took {took:?}"
        );
    }
}

#[cfg(test)]
mod rev53_bugs {
    use super::*;

    /// `masked_text` reads every server answer that an error quotes and
    /// every trace line, so it must be linear in the text.
    #[test]
    fn rev53_bug_masking_a_text_of_many_dollar_signs_is_linear() {
        let text = "$1".repeat(30_000);
        let start = std::time::Instant::now();
        let out = masked_text(&text);
        let took = start.elapsed();
        assert_eq!(out.len(), text.len());
        assert!(
            took < std::time::Duration::from_secs(2),
            "60 KB took {took:?}"
        );
    }

    /// A side that keeps no secrets must not rewrite ordinary config: a
    /// text outside every secret path that only looks like a crypt string
    /// stays as it is.
    #[test]
    fn rev53_bug_a_text_outside_a_secret_path_is_never_replaced_as_a_hash() {
        for text in [
            "$USD$1,000,000.00/year,billed=monthly",
            "$1$2$3$4$5$6$7$8$9$10$11$12$13$14$15",
        ] {
            let mut v = crate::json::parse(r#"{"name":"n","password":"x"}"#).unwrap();
            v.as_object_mut()
                .unwrap()
                .insert("description".to_string(), Value::from(text));
            without_stored(&mut v, &["password"]);
            assert_eq!(v["password"], SECRET_PLACEHOLDER);
            assert_eq!(v["description"], text);
        }
    }
}

#[cfg(test)]
mod rev53_mut {
    use super::*;
    use crate::json::json;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    /// The scheme of a hash is one to three letters or digits, its body
    /// may hold a comma, the whole is 30 to 512 characters, and a text
    /// that goes on after the hash is no hash.
    #[test]
    fn rev53_mut_the_bounds_of_a_password_hash() {
        let body = |n: usize| "a".repeat(n);
        let is = |text: String| is_password_hash(&Value::from(text));
        assert!(is(format!("$y${}", body(40))), "a letter as the scheme");
        assert!(is(format!("$2a${}", body(40))), "letters and digits");
        assert!(is(format!("$abc${}", body(40))), "three characters");
        assert!(!is(format!("$abcd${}", body(40))), "four characters");
        assert!(
            is(format!("$7$m=65536,t=3,p=4${}", body(30))),
            "a comma in the parameters"
        );
        assert!(!is(format!("$5${}", body(26))), "29 characters");
        assert!(is(format!("$5${}", body(27))), "30 characters");
        assert!(is(format!("$5${}", body(509))), "512 characters");
        assert!(!is(format!("$5${}", body(510))), "513 characters");
        assert!(!is(format!("$5${} and more", body(40))), "text after it");
        assert!(!is(format!("$5${}\n", body(40))), "a line end after it");
    }

    /// A value that is already in a kept form stays as it is, and a list
    /// at a secret path stays a list with a token per member.
    #[test]
    fn rev53_mut_a_disguise_leaves_a_kept_form_and_keeps_a_list_a_list() {
        let hash = format!("$5$salt${}", "b".repeat(43));
        let v = json!({"name": "n", "key": STORED, "hash": (hash.clone()),
                       "keys": ["one", null, "two", "one"]});
        let d = disguised(&v, &["key", "hash", "keys"]);
        assert_eq!(d["key"], STORED);
        assert_eq!(d["hash"], hash.as_str());
        let keys = d["keys"].as_array().expect("still a list");
        assert_eq!(keys.len(), 4, "{d}");
        assert_eq!(keys[1], Value::Null);
        assert!(
            is_stored_secret(&keys[0]) && is_stored_secret(&keys[2]),
            "{d}"
        );
        assert_ne!(keys[0], keys[2]);
        assert_eq!(keys[0], keys[3]);
        assert!(!d.to_string().contains("one") && !d.to_string().contains("two"));
    }
}

#[cfg(test)]
mod rev54_sec {
    use super::*;

    /// `without_keys` searches the whole rest of the text for a key and
    /// for a passphrase prefix at every candidate, and `key_block`
    /// searches the whole rest for `PRIVATE KEY-----`, so a text of many
    /// `-----BEGIN ` that holds no key costs the square of its length.
    /// `masked_text` runs over every trace line (a level-3 body of up to
    /// 64 MiB) and every quoted server answer.
    #[test]
    fn rev54_sec_masking_a_text_of_many_begin_lines_is_linear() {
        let text = "-----BEGIN CERTIFICATE-----\\nAAAA\\n".repeat(20_000);
        let started = std::time::Instant::now();
        let out = masked_text(&text);
        let took = started.elapsed();
        assert_eq!(out, text);
        assert!(
            took < std::time::Duration::from_secs(2),
            "masking {} bytes took {took:?}",
            text.len()
        );
    }

    /// The export answer as a level-3 trace line holds it (control).
    #[test]
    fn rev54_sec_ok_a_key_block_in_a_json_line_is_masked() {
        let line = r#"{"response_body":{"certificate":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBBKEY\n-----END ENCRYPTED PRIVATE KEY-----\n"}}"#;
        let out = masked_text(line);
        assert!(!out.contains("BBBBKEY") && out.contains("AAAA"), "{out}");
        let multi = "é-----BEGIN é PRIVATE KEY-----é scmk1-é -----BEGIN ";
        assert_eq!(masked_text(multi), multi);
    }
}

/// Bug review of item 54 (certificates with private keys).
#[cfg(test)]
mod rev54_bugs {
    use super::*;

    /// `masked_text` runs over every trace line and every quoted server
    /// answer. A text with many PEM begin lines and no key in it (a
    /// listing of certificates, or a hostile answer) must be masked in
    /// time linear in its length: each begin line may not cost a scan of
    /// the rest of the text.
    #[test]
    fn rev54_bug_masking_a_text_with_many_begin_lines_is_linear() {
        let text =
            "-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n".repeat(10_000);
        let started = std::time::Instant::now();
        let out = masked_text(&text);
        let took = started.elapsed();
        assert_eq!(out, text);
        assert!(
            took < std::time::Duration::from_secs(1),
            "{} bytes took {took:?}",
            text.len()
        );
    }
}

// Goes at the end of src/snapshot.rs, as a new top-level module after `mod rev53_mut`.
#[cfg(test)]
mod rev54_mut {
    use super::*;
    use crate::json::json;

    const KEY: &str =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\nxyz=\n-----END ENCRYPTED PRIVATE KEY-----";

    fn is(text: &str) -> bool {
        is_key_block(&Value::from(text))
    }

    /// The words before `PRIVATE KEY` are upper-case letters and spaces,
    /// at most 32 characters of them.
    #[test]
    fn rev54_mut_the_label_of_a_key_block_is_short_and_upper_case() {
        let block = |label: &str| {
            format!("-----BEGIN {label}PRIVATE KEY-----\nAA\n-----END {label}PRIVATE KEY-----")
        };
        assert!(is(&block("")));
        assert!(is(&block("RSA ")));
        assert!(is(&block(&format!("{} ", "A".repeat(31)))), "32 characters");
        assert!(
            !is(&block(&format!("{} ", "A".repeat(32)))),
            "33 characters"
        );
        assert!(!is(&block("rsa ")), "lower case");
        assert!(!is(&block("EC-")), "a dash");
        assert!(!is(&block("X\n")), "a line end");
        // A certificate right before a key is no part of the key's label.
        let both = "-----BEGIN A-----\n-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----";
        assert!(!is(both));
        assert_eq!(key_block_in(both), Some(&both[18..]));
    }

    /// A block without its end line, or with an end line that is cut off,
    /// reaches to the end of the text, so a key that was cut short is
    /// still a secret. Whitespace around a block is no part of it, and a
    /// block is at most 64 KiB.
    #[test]
    fn rev54_mut_a_cut_key_block_reaches_to_the_end_and_a_block_has_a_size() {
        let open = "-----BEGIN PRIVATE KEY-----\nMIIBsecretbody";
        assert!(is(open));
        assert_eq!(key_block_in(&format!("cert\n{open}")), Some(open));
        let out = masked_text(&format!("a {open}"));
        assert_eq!(out, format!("a {SECRET_SHOWN}"));
        let cut = "-----BEGIN PRIVATE KEY-----\nMIIBsecretbody\n-----END PRIVATE KEY";
        assert!(is(cut));
        assert_eq!(masked_text(cut), SECRET_SHOWN);

        assert!(is(&format!("  {KEY}\n")), "a file ends with a line end");
        assert!(!is(&format!("x {KEY}")));

        let sized = |len: usize| {
            let (head, tail) = (
                "-----BEGIN PRIVATE KEY-----\n",
                "\n-----END PRIVATE KEY-----",
            );
            format!("{head}{}{tail}", "A".repeat(len - head.len() - tail.len()))
        };
        assert_eq!(sized(65_536).len(), 65_536);
        assert!(is(&sized(65_536)));
        assert!(!is(&sized(65_537)));
    }

    /// A passphrase of scmuggler is the prefix and exactly 24 lower-case
    /// hex digits: no other letter, no more digits, and nothing after it.
    #[test]
    fn rev54_mut_the_form_of_a_key_passphrase_is_exact() {
        let pass = key_passphrase(&[0xab; 12]);
        assert_eq!(pass, format!("{PASSPHRASE_PREFIX}{}", "ab".repeat(12)));
        let is = |text: &str| is_key_passphrase(&Value::from(text));
        assert!(is(&pass));
        assert!(!is(&format!("{pass} and more")), "text after it");
        assert!(!is(&format!("{pass}\n")), "a line end after it");
        assert!(!is(&pass.replace("ab", "AB")), "upper case");
        assert!(!is(&pass.replace("ab", "zg")), "other letters");
        assert!(!is(&pass[..pass.len() - 1]), "23 digits");
        // In a text the first 24 digits are masked whatever follows, so a
        // passphrase next to another hex digit is not shown.
        assert_eq!(
            masked_text(&format!("p={pass}, next")),
            format!("p={SECRET_SHOWN}, next")
        );
        let longer = format!("p={pass}0 next");
        assert_eq!(masked_text(&longer), format!("p={SECRET_SHOWN}0 next"));
        let other = format!("p={} next", pass.replace("ab", "zg"));
        assert_eq!(masked_text(&other), other);
    }

    /// A side that hands out only what can be sent keeps a key block and a
    /// passphrase at a secret path. Whether a write may carry them is the
    /// collection's rule: at a secret path of any collection only the
    /// stored form passes `has_secret_field`, and a certificate carries
    /// its key and passphrase in their own two places.
    #[test]
    fn rev54_mut_a_key_and_a_passphrase_at_a_secret_path_are_sendable() {
        let pass = key_passphrase(&[1; 12]);
        let secrets = &["key", "pass", "typed"];
        let v = json!({"name": "n", "key": KEY, "pass": (pass.as_str())});
        assert!(has_secret_field(&v, secrets));
        let certs = crate::client::collection_named("certificates").unwrap().1;
        let cert = json!({"name": "n", "private_key": KEY, "passphrase": (pass.as_str())});
        assert!(!certs.holds_unsendable_secret(&cert));
        let swapped = json!({"name": "n", "private_key": (pass.as_str()), "passphrase": KEY});
        assert!(certs.holds_unsendable_secret(&swapped));
        let radius = crate::client::collection_named("radius-server-profiles")
            .unwrap()
            .1;
        let typed_key = json!({"name": "r", "server": [{"name": "s", "secret": (pass.as_str())}]});
        assert!(radius.holds_unsendable_secret(&typed_key));
        let typed = json!({"name": "n", "key": KEY, "typed": "by hand"});
        assert!(has_secret_field(&typed, secrets));
        let mut out = json!({"name": "n", "key": KEY, "pass": (pass.as_str()), "typed": "by hand"});
        keep_sendable_only(&mut out, secrets);
        assert_eq!(out["key"], KEY);
        assert_eq!(out["pass"], pass.as_str());
        assert_eq!(out["typed"], SECRET_PLACEHOLDER);
    }
}

/// Mutation review of items 55 and 56.
#[cfg(test)]
mod rev56_mut {
    use super::*;
    use crate::json::json;

    const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----";

    /// A made password is the prefix and exactly 32 lower-case hex digits
    /// from the 16 bytes, with nothing after them.
    #[test]
    fn rev56_mut_the_form_of_a_made_password_is_exact() {
        let made = new_password(&[0xab; 16]);
        assert_eq!(made, format!("scmp1-{}", "ab".repeat(16)));
        assert_eq!(made.len(), 38);
        let is = |text: &str| is_new_password(&Value::from(text));
        assert!(is(&made));
        assert!(is(&new_password(&[0x09; 16])), "digits alone");
        assert!(!is(&format!("{made} and more")), "text after it");
        assert!(!is(&format!("{made}0")), "33 digits");
        assert!(!is(&made[..made.len() - 1]), "31 digits");
        assert!(!is(&made.replace("ab", "AB")), "upper case");
        assert!(!is(&made.replace("ab", "zg")), "other letters");
        assert!(!is(&format!(" {made}")), "a space before it");
        assert!(!is(&key_passphrase(&[0xab; 12])), "a key passphrase");
        assert!(!is_new_password(&json!(7)));
        assert!(!is_key_passphrase(&Value::from(made.as_str())));
    }

    /// A made password inside a text (a server answer, a trace line) is
    /// masked whole, whatever follows it, and a text that only starts like
    /// one is left as it is.
    #[test]
    fn rev56_mut_a_made_password_in_a_text_is_masked() {
        let made = new_password(&[0xab; 16]);
        assert_eq!(
            masked_text(&format!("p={made}, next")),
            format!("p={SECRET_SHOWN}, next")
        );
        assert_eq!(
            masked_text(&format!("{{\"password\":\"{made}\"}}")),
            format!("{{\"password\":\"{SECRET_SHOWN}\"}}")
        );
        assert_eq!(
            masked_text(&format!("p={made}0 next")),
            format!("p={SECRET_SHOWN}0 next")
        );
        let two = format!("{made} {}", new_password(&[1; 16]));
        assert_eq!(masked_text(&two), format!("{SECRET_SHOWN} {SECRET_SHOWN}"));
        let short = format!("p={} next", &made[..made.len() - 1]);
        assert_eq!(masked_text(&short), short);
        let other = format!("p={} next", made.replace("ab", "zg"));
        assert_eq!(masked_text(&other), other);
        assert_eq!(masked_text("scmp1- and scmp1"), "scmp1- and scmp1");
    }

    /// A printed object shows neither a made password nor a text with a
    /// private key inside, wherever they sit.
    #[test]
    fn rev56_mut_a_printed_object_masks_a_made_password_and_a_text_with_a_key() {
        let made = new_password(&[3; 16]);
        let with_key = format!("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n{KEY}");
        assert!(!is_kept_secret(&Value::from(with_key.as_str())));
        assert!(!is_kept_secret(&Value::from(made.as_str())));
        let v = json!({"name": "n", "description": (made.as_str()),
                       "nested": [{"public_key": (with_key.as_str())}], "plain": "text"});
        assert_eq!(
            masked(&v),
            json!({"name": "n", "description": SECRET_SHOWN,
                   "nested": [{"public_key": SECRET_SHOWN}], "plain": "text"})
        );
        let (before, after) = shown_pair(&json!({"name": "n"}), &v);
        assert_eq!(before, json!({"name": "n"}));
        let text = after.to_string();
        assert!(!text.contains(&made) && !text.contains("MIIB"), "{text}");
    }

    /// A side that keeps no secrets hands out the placeholder for a text
    /// with a private key inside, and leaves a made password where it is:
    /// a made password is no secret of a snapshot.
    #[test]
    fn rev56_mut_a_text_with_a_key_is_guarded_and_a_made_password_is_not() {
        let made = new_password(&[3; 16]);
        let with_key = format!("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n{KEY}");
        let mut v = json!({"name": "n", "public_key": (with_key.as_str()),
                           "description": (made.as_str())});
        without_stored(&mut v, &[]);
        assert_eq!(
            v,
            json!({"name": "n", "public_key": HIDDEN_TEXT,
                   "description": (made.as_str())})
        );
        assert!(holds_stored_secret(&json!({"k": (with_key.as_str())})));
        assert!(!holds_stored_secret(&json!({"k": (made.as_str())})));
    }

    /// Only the stored form passes at a secret path: a made password, a
    /// key block, and a passphrase there are for the collection to allow.
    #[test]
    fn rev56_mut_only_the_stored_form_is_no_secret_field() {
        let stored =
            "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
        assert!(is_stored_secret(&Value::from(stored)));
        let secrets = &["secret"];
        assert!(!has_secret_field(&json!({"secret": stored}), secrets));
        assert!(!has_secret_field(&json!({"other": "typed"}), secrets));
        for value in [
            new_password(&[1; 16]),
            key_passphrase(&[1; 12]),
            KEY.to_string(),
            SECRET_PLACEHOLDER.to_string(),
        ] {
            assert!(
                has_secret_field(&json!({"secret": (value.as_str())}), secrets),
                "{value}"
            );
        }
    }
}

/// Mutation review of item 58: the plain form in printed text, what a
/// converted snapshot hands out, and a plain secret outside a secret path.
#[cfg(test)]
mod rev58_mut {
    use super::*;
    use crate::json::json;

    const SECRETS: &[&str] = &["server.secret"];

    /// A text that holds a secret in the plain form shows none of its hex.
    #[test]
    fn rev58_mut_a_plain_secret_in_a_text_is_masked_with_its_hex() {
        let secret = plain("hunter2-hunter2");
        let hex = secret.strip_prefix(PLAIN_PREFIX).unwrap();
        let shown = masked_text(&format!("value {secret} is invalid"));
        assert!(!shown.contains(hex) && !shown.contains("scmx1"), "{shown}");
        assert_eq!(shown, format!("value {SECRET_SHOWN} is invalid"));
    }

    /// At a secret path of a converted snapshot only what `convert` writes
    /// stays: a typed text, a password hash, and a stored form go.
    #[test]
    fn rev58_mut_a_converted_side_keeps_only_what_convert_writes_at_a_secret_path() {
        let kept = plain("fine");
        let hash = format!("$5$salt${}", "b".repeat(43));
        let mut v = json!({"name": "x", "server": [
            {"name": "a", "secret": (kept.clone())},
            {"name": "b", "secret": "typed-by-hand"},
            {"name": "c", "secret": (hash)},
            {"name": "d", "secret": (format!("-AQ=={}", "A".repeat(72)))}]});
        converted_only(&mut v, SECRETS);
        assert_eq!(v["server"][0]["secret"], kept.as_str());
        for i in 1..4 {
            assert_eq!(v["server"][i]["secret"], SECRET_PLACEHOLDER, "{i}");
        }
    }

    /// A passphrase in the runtime form of a key file is no content of a
    /// converted snapshot, wherever it sits.
    #[test]
    fn rev58_mut_a_converted_side_hands_out_no_supplied_passphrase() {
        let typed = supplied("typed");
        let mut v = json!({"name": "x", "description": (typed.clone()),
            "server": [{"name": "a", "secret": (typed)}]});
        converted_only(&mut v, SECRETS);
        assert_eq!(v["description"], HIDDEN_TEXT);
        assert_eq!(v["server"][0]["secret"], SECRET_PLACEHOLDER);
        let mut bare = json!({"description": (supplied("typed"))});
        converted_only(&mut bare, &[]);
        assert_eq!(bare["description"], HIDDEN_TEXT);
    }

    /// A plain secret in a list outside the secret paths is found, and one
    /// at a secret path inside a list is none.
    #[test]
    fn rev58_mut_a_plain_secret_in_a_list_outside_the_secret_paths_is_found() {
        let outside = json!({"name": "x", "tag": ["a", (plain("oops"))]});
        assert!(plain_outside_secrets(&outside, SECRETS));
        let placed = json!({"name": "x", "tag": ["a"],
            "server": [{"name": "a", "secret": (plain("fine"))}]});
        assert!(!plain_outside_secrets(&placed, SECRETS));
    }
}

/// Security review of item 59: texts the API lists at a secret path.
#[cfg(test)]
mod rev59_sec {
    use super::*;
    use crate::json::json;

    const SECRETS: &[&str] = &["format.*.headers.value"];

    fn profile(value: &str) -> Value {
        json!({"name": "hook", "format": {"system": {
            "headers": [{"name": "X-Key", "value": value}]}}})
    }

    /// A listed text that happens to have the plain form (`scmx1-` and an
    /// even run of hex of UTF-8 bytes) is left as it is, so the snapshot
    /// holds it as the plain form of ANOTHER text, and a write sends that
    /// other text (`decode_plain`): here `hi` for the listed `scmx1-6869`.
    /// The plan shows `<secret>` either way.
    #[test]
    fn rev59_sec_a_listed_text_in_the_plain_form_is_sent_back_as_it_was_listed() {
        for listed in ["scmx1-6869", "scmx1-00", "scmx1-c3bc"] {
            let mut v = profile(listed);
            encode_listed_secrets(&mut v, SECRETS);
            let kept = &v["format"]["system"]["headers"][0]["value"];
            let mut wire = v.clone();
            decode_plain(&mut wire, &mut Vec::new());
            assert_eq!(
                wire["format"]["system"]["headers"][0]["value"], listed,
                "a write would send another text than the tenant listed (kept as {kept:?})"
            );
        }
    }

    /// A mask of asterisks is the only mask that is not taken for the
    /// secret. Bullets, which is how a UI masks a password, are kept and
    /// would be sent to another tenant as the secret, with `<secret>` in
    /// the plan and no word about it.
    #[test]
    fn rev59_sec_a_mask_of_bullets_is_not_kept_as_the_secret() {
        for mask in [
            "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}",
            "\u{25cf}\u{25cf}\u{25cf}\u{25cf}",
        ] {
            let mut v = profile(mask);
            encode_listed_secrets(&mut v, SECRETS);
            let kept = canonicalize_keeping(
                vec![v],
                crate::client::collection_named("http-server-profiles")
                    .unwrap()
                    .1,
                true,
            );
            assert_eq!(
                kept[0]["format"]["system"]["headers"][0]["value"], SECRET_PLACEHOLDER,
                "the mask {mask:?} is kept as a secret"
            );
        }
    }

    /// `shown_pair` looks every masked string of the new side up in a list
    /// of the old side's. Until item 59 an object held a handful of stored
    /// secrets; now every listed header value or app setting is one, so an
    /// update of an object with many of them prints in quadratic time
    /// (20,000 entries: 2.4 s in a debug build, 100,000: about a minute).
    #[test]
    fn rev59_sec_a_printed_update_with_many_listed_secrets_is_linear() {
        let headers: Vec<Value> = (0..40_000)
            .map(|i| json!({"name": (format!("h{i}")), "value": (plain(&format!("v{i}")))}))
            .collect();
        let v = json!({"name": "x", "format": {"system": {"headers": (Value::Array(headers))}}});
        let started = std::time::Instant::now();
        let _ = shown_pair(&v, &v);
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(2), "took {took:?}");
    }
}

/// Mutation review of item 59 (texts the API lists at a secret field):
/// what `encode_listed_secrets` puts into the plain form and what it
/// leaves alone.
#[cfg(test)]
mod rev59_mut {
    use super::*;
    use crate::json::json;

    /// A URL with a credential at an `@url` path is kept in the plain
    /// form, and the place still counts as a secret place afterwards. A
    /// URL without a credential stays as it is.
    #[test]
    fn rev59_mut_a_kept_url_is_still_a_secret_place() {
        const SECRETS: &[&str] = &["type.*.url@url"];
        let url = "https://user:invented-pw@lists.example/a.txt";
        let mut v = json!({"name": "l", "type": {"ip": {"url": url}}});
        encode_listed_secrets(&mut v, SECRETS);
        let kept = v["type"]["ip"]["url"].clone();
        assert_eq!(plain_text(&kept).as_deref(), Some(url));
        assert_eq!(secret_values(&v, SECRETS), vec![kept]);
        assert!(!plain_outside_secrets(&v, SECRETS));
        hide_secret_values(&mut v, SECRETS);
        assert_eq!(v["type"]["ip"]["url"], Value::from(SECRET_PLACEHOLDER));

        let harmless = "https://lists.example/a.txt";
        let mut v = json!({"name": "l", "type": {"ip": {"url": harmless}}});
        encode_listed_secrets(&mut v, SECRETS);
        assert_eq!(v["type"]["ip"]["url"], Value::from(harmless));
    }

    /// The placeholder, a mask, and anything that is no text are left as
    /// they are. Since the reviews of item 59 an empty text and a text
    /// that looks like one of scmuggler's own forms are texts like any
    /// other and are wrapped.
    #[test]
    fn rev59_mut_only_a_listed_text_is_put_into_the_plain_form() {
        const SECRETS: &[&str] = &["secret"];
        let made = new_password(&[7; 16]);
        let typed = supplied("invented passphrase");
        let left = [
            Value::from(SECRET_PLACEHOLDER),
            Value::from("***"),
            Value::from("********"),
            Value::Null,
            json!(5),
            json!(true),
            json!({"k": "text"}),
        ];
        for value in left {
            let mut v = json!({"name": "n", "secret": (value.clone())});
            encode_listed_secrets(&mut v, SECRETS);
            assert_eq!(v["secret"], value, "{value:?}");
        }
        for text in [
            "a*b",
            "*x",
            "x*",
            "*",
            "listed text",
            "",
            made.as_str(),
            typed.as_str(),
        ] {
            let mut v = json!({"name": "n", "secret": text});
            encode_listed_secrets(&mut v, SECRETS);
            assert_eq!(v["secret"], Value::from(plain(text)), "{text}");
            assert_eq!(v["name"], Value::from("n"));
        }
    }

    /// Each text of a list at a secret path is put into the plain form on
    /// its own, and a mask among them stays.
    #[test]
    fn rev59_mut_the_texts_of_a_list_at_a_secret_path_are_kept_one_by_one() {
        let mut v = json!({"name": "n", "keys": ["one", "********", "two"]});
        encode_listed_secrets(&mut v, &["keys"]);
        assert_eq!(
            v["keys"],
            json!([(plain("one")), "********", (plain("two"))])
        );
    }

    /// In a list of name and value pairs with allowed names, the value of
    /// an allowed entry and every name stay as listed, and the value of
    /// any other entry is put into the plain form.
    #[test]
    fn rev59_mut_an_allowed_entry_of_a_name_and_value_list_stays_as_listed() {
        const SECRETS: &[&str] = &["gp_app_config.config.value@!connect-method,tunnel-mtu"];
        let mut v = json!({"name": "p", "gp_app_config": {"config": [
            {"name": "connect-method", "value": "user-logon"},
            {"name": "uninstall", "value": "allowed"}
        ]}});
        encode_listed_secrets(&mut v, SECRETS);
        assert_eq!(
            v["gp_app_config"]["config"],
            json!([
                {"name": "connect-method", "value": "user-logon"},
                {"name": "uninstall", "value": (plain("allowed"))}
            ])
        );
    }
}

/// Mutation review of item 66 (`each_secret_mut`).
#[cfg(test)]
mod rev66_mut {
    use super::*;
    use crate::json::json;

    /// Every string at a secret path is given with its place, a list
    /// member by its name or its index, and what `f` returns takes its
    /// place. A value that is no string and a skipped top-level key are
    /// never given.
    #[test]
    fn rev66_mut_each_secret_is_given_once_with_its_place() {
        let mut item = json!({
            "name": "x",
            "password": "top",
            "keys": ["first", 7, "third"],
            "count": 5,
            "server": [{"name": "s1", "secret": "one"}, {"secret": "two"}],
            "auth": {"md5": {"key": "deep"}},
        });
        let secrets = ["password", "keys", "count", "server.secret", "auth.md5.key"];
        let mut seen = Vec::new();
        each_secret_mut(&mut item, &secrets, &["password"], &mut |place, value| {
            seen.push((place.to_string(), value.clone()));
            Some(Value::from("new"))
        });
        seen.sort_by(|a, b| a.0.cmp(&b.0));
        let places: Vec<(&str, &str)> = seen
            .iter()
            .map(|(place, value)| (place.as_str(), value.as_str().expect("a string")))
            .collect();
        assert_eq!(
            places,
            [
                ("auth.md5.key", "deep"),
                ("keys[0]", "first"),
                ("keys[2]", "third"),
                ("server[1].secret", "two"),
                ("server[s1].secret", "one"),
            ]
        );
        assert_eq!(
            item,
            json!({
                "name": "x",
                "password": "top",
                "keys": ["new", 7, "new"],
                "count": 5,
                "server": [{"name": "s1", "secret": "new"}, {"secret": "new"}],
                "auth": {"md5": {"key": "new"}},
            })
        );
        // Nothing is changed when `f` gives nothing.
        let before = item.clone();
        each_secret_mut(&mut item, &secrets, &[], &mut |_, _| None);
        assert_eq!(item, before);
    }

    /// Test review of item 71: a listed text is wrapped at any depth, a
    /// mask and an encrypted or hashed copy become the placeholder, and
    /// what is no text stays.
    #[test]
    fn rev71_mut_the_listed_form_wraps_texts_and_drops_masks_and_copies() {
        let mut v = json!({
            "name": "x",
            "secret": "text",
            "masked": "********",
            "secret_encrypted": "copy",
            "secret_hash": {"value": "copy"},
            "conf": {"psk": "deep", "list": ["one", {"two": "three"}], "n": 5, "none": null},
            "other": "kept",
        });
        let secrets = [
            "secret",
            "masked",
            "secret_encrypted",
            "secret_hash",
            "conf",
        ];
        listed_form(&mut v, &secrets);
        assert_eq!(
            v,
            json!({
                "name": "x",
                "secret": (plain("text")),
                "masked": SECRET_PLACEHOLDER,
                "secret_encrypted": SECRET_PLACEHOLDER,
                "secret_hash": {"value": SECRET_PLACEHOLDER},
                "conf": {
                    "psk": (plain("deep")),
                    "list": [(plain("one")), {"two": (plain("three"))}],
                    "n": 5,
                    "none": null,
                },
                "other": "kept",
            })
        );
    }

    /// Test review of item 71: a text goes out only in the plain form, a
    /// `null` alone only when the caller takes it, and a list or object
    /// when every member of it can go.
    #[test]
    fn rev71_mut_only_plain_texts_numbers_and_flags_are_sendable_as_listed() {
        let given = plain("a");
        let given = given.as_str();
        let cases = [
            (json!(given), true, true),
            (json!("a"), false, false),
            (json!(SECRET_PLACEHOLDER), false, false),
            (json!(null), false, true),
            (json!(5), true, true),
            (json!(false), true, true),
            (json!([given, null, 1]), true, true),
            (json!([given, "a"]), false, false),
            (json!({"x": given, "y": null}), true, true),
            (json!({"x": given, "y": "a"}), false, false),
        ];
        for (v, strict, with_null) in cases {
            assert_eq!(sendable_as_listed(&v, false), strict, "{v}");
            assert_eq!(sendable_as_listed(&v, true), with_null, "{v}");
        }
    }

    /// Test review of item 71: a secret that is an object names each of
    /// its texts by the keys below it.
    #[test]
    fn rev71_mut_the_texts_of_a_secret_object_are_told_by_their_keys() {
        let mut item = json!({"conf": {"a": {"b": ["one", "two"]}, "c": "three", "n": 1}});
        let mut seen = Vec::new();
        each_secret_mut(&mut item, &["conf"], &[], &mut |place, value| {
            seen.push((place.to_string(), value.clone()));
            Some(Value::from("new"))
        });
        assert_eq!(
            seen,
            [
                ("conf.a.b[0]".to_string(), json!("one")),
                ("conf.a.b[1]".to_string(), json!("two")),
                ("conf.c".to_string(), json!("three")),
            ]
        );
        assert_eq!(
            item,
            json!({"conf": {"a": {"b": ["new", "new"]}, "c": "new", "n": 1}})
        );
    }

    /// Test review of item 71: one collection is forgotten, and the others
    /// of its API and its namesake in another API stay.
    #[test]
    fn rev71_mut_only_the_named_collection_is_forgotten() {
        let mut ids = IdMap::default();
        for (api, collection) in [("a", "one"), ("a", "two"), ("b", "one")] {
            let listed = scope::Listed {
                name: "x".to_string(),
                id: "1".to_string(),
                revision: None,
                names: Vec::new(),
            };
            ids.record_tenant(api, collection, listed);
        }
        ids.forget_tenant("a", "one");
        assert!(ids.revisions("a", "one", "x").is_empty());
        assert_eq!(ids.revisions("a", "two", "x").len(), 1);
        assert_eq!(ids.revisions("b", "one", "x").len(), 1);
    }
}
