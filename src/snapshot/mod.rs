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
mod tests;

#[cfg(test)]
mod audit_parsers_sec;

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec;

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec;

#[cfg(test)]
mod files_list;

#[cfg(test)]
mod rev35sec;

/// Bug review of item 52.
#[cfg(test)]
mod rev52_bugs;

/// Security review of item 52 (stored secrets). Each test fails as long as
/// the finding it names stands.
#[cfg(test)]
mod rev52_sec;

/// Mutation review of item 52 (stored secrets): the cases the tests of the
/// change did not tell from a mutant.
#[cfg(test)]
mod rev52_mut;

/// Security review of item 53 (password hashes and tenant-level secrets).
#[cfg(test)]
mod rev53_sec;

#[cfg(test)]
mod rev53_bugs;

#[cfg(test)]
mod rev53_mut;

#[cfg(test)]
mod rev54_sec;

/// Bug review of item 54 (certificates with private keys).
#[cfg(test)]
mod rev54_bugs;

// Goes at the end of src/snapshot.rs, as a new top-level module after `mod rev53_mut`.
#[cfg(test)]
mod rev54_mut;

/// Mutation review of items 55 and 56.
#[cfg(test)]
mod rev56_mut;

/// Mutation review of item 58: the plain form in printed text, what a
/// converted snapshot hands out, and a plain secret outside a secret path.
#[cfg(test)]
mod rev58_mut;

/// Security review of item 59: texts the API lists at a secret path.
#[cfg(test)]
mod rev59_sec;

/// Mutation review of item 59 (texts the API lists at a secret field):
/// what `encode_listed_secrets` puts into the plain form and what it
/// leaves alone.
#[cfg(test)]
mod rev59_mut;

/// Mutation review of item 66 (`each_secret_mut`).
#[cfg(test)]
mod rev66_mut;
