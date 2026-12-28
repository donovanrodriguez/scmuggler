//! Config scopes.
//!
//! SCM config lives in three kinds of place, and a snapshot has one area for
//! each:
//!
//! - a folder: the collections in `client::EXPORT_PATHS`, listed with
//!   `folder=<name>` and written to `<dir>/<collection>.yaml`
//! - a snippet: every collection that is not bound to folders
//!   (`client::snippet_collections`), listed with `snippet=<name>` and
//!   written to `snippets/<dir>/<collection>.yaml`
//! - the tenant: the collections of a `TenantApi`, which belong to no folder
//!   and are written to `tenant/<api>/<collection>.yaml`
//!
//! A tenant API has its own host, list shape, paging, and write paths, so
//! each one is described here as data and the client, the export, `diff`,
//! and the import planner work from that description. Adding an API means
//! adding a `TenantApi` to `TENANT_APIS`.
//!
//! `SETUP` describes the labels, the snippet definitions, and the folder
//! tree of the SCM config API the same way (roadmap item 20). Its entries
//! also say what an import never does: which objects are locked, which
//! collections are never deleted from, and which fields an update changes.
//!
//! The AI Security (Prisma AIRS) entries follow the management API spec
//! (`prisma-airs/management/mgmt-service_latest.yaml` in the pan.dev repo)
//! and a live check on 2026-12-06; see "AI Security API facts" in CLAUDE.md.

use crate::browser;
use crate::json::{self, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A place inside an object that names an object of another collection of
/// the same API and carries that object's server id next to the name. The
/// id means nothing in another tenant, so a snapshot keeps only the name
/// and a write puts the target tenant's id back.
#[derive(Debug)]
pub struct IdRef {
    /// Object keys from the item down to the referring objects, joined with
    /// `.`; an array on the way adds no part.
    pub path: &'static str,
    /// Name of the collection the reference points into.
    pub to: &'static str,
    pub name_key: &'static str,
    pub id_key: &'static str,
    /// The referring object also repeats the revision of its target here.
    pub revision_key: Option<&'static str>,
    pub form: RefForm,
    /// More collections the named object can be in, besides `to` (a rule
    /// names a global or a local prefix filter by one key). The id belongs
    /// to one of them, and a name must be in exactly one of them: a name
    /// that two of them hold says nothing, so the id stays in a snapshot and
    /// a write is never planned.
    pub or: &'static [&'static str],
}

/// How a reference holds the object it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefForm {
    /// The listing gives the name under `name_key` and the id under
    /// `id_key`. A snapshot keeps the name, and a write sends both.
    Pair,
    /// As `Pair`, and a write sends the id alone: the request schema has
    /// no name there.
    SendId,
    /// The listing gives only ids under `id_key`, as one string or an
    /// array of strings. A snapshot holds the names of those objects under
    /// the same key, and a write puts the ids of the target tenant back. An
    /// id the listing of `to` does not hold stays as it is, and a write of
    /// that object is never planned.
    Id,
    /// As `Id`, with the ids in one string, separated by commas.
    IdsWithCommas,
    /// As `Id`, with ids the listing gives as numbers.
    Number,
}

impl IdRef {
    /// A reference of the `RefForm::Id` form.
    pub const fn id(path: &'static str, key: &'static str, to: &'static str) -> Self {
        IdRef {
            path,
            to,
            name_key: key,
            id_key: key,
            revision_key: None,
            form: RefForm::Id,
            or: &[],
        }
    }

    /// A reference of the `RefForm::Number` form.
    pub const fn number(path: &'static str, key: &'static str, to: &'static str) -> Self {
        let id = IdRef::id(path, key, to);
        IdRef {
            path: id.path,
            to: id.to,
            name_key: id.name_key,
            id_key: id.id_key,
            revision_key: None,
            form: RefForm::Number,
            or: &[],
        }
    }

    /// The same reference, whose object may also be in one of `or`.
    pub const fn or(self, or: &'static [&'static str]) -> Self {
        IdRef {
            path: self.path,
            to: self.to,
            name_key: self.name_key,
            id_key: self.id_key,
            revision_key: self.revision_key,
            form: self.form,
            or,
        }
    }

    /// The collections the named object can be in, `to` first.
    pub fn targets(&self) -> impl Iterator<Item = &'static str> + '_ {
        std::iter::once(self.to).chain(self.or.iter().copied())
    }

    /// The collections and names a value of this reference can mean. A
    /// name that objects of two of its collections have is stored with the
    /// collection in front (`data-patterns/Name`), so it means one.
    pub fn points<'n>(&self, name: &'n str) -> Vec<(&'static str, &'n str)> {
        if !self.or.is_empty() {
            let told = self
                .targets()
                .find_map(|to| Some((to, name.strip_prefix(to)?.strip_prefix('/')?)));
            if let Some(told) = told {
                return vec![told];
            }
        }
        self.targets().map(|to| (to, name)).collect()
    }

    /// True when the reference can name an object of `collection`.
    pub fn names(&self, collection: &str) -> bool {
        self.targets().any(|t| t == collection)
    }

    /// True when the snapshot holds names where the listing held ids.
    pub fn swaps(&self) -> bool {
        matches!(
            self.form,
            RefForm::Id | RefForm::IdsWithCommas | RefForm::Number
        )
    }
}

/// The names or ids a `RefForm::Id` or `IdsWithCommas` key holds.
fn swap_values(form: RefForm, v: Option<&Value>) -> Vec<&str> {
    match (form, v) {
        (RefForm::IdsWithCommas, Some(Value::String(s))) => s
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect(),
        (_, Some(Value::String(s))) if !s.is_empty() => vec![s.as_str()],
        (_, Some(Value::Array(members))) => members.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Replaces each string a swap key holds with what `change` gives for it.
///
/// `naming` is true when ids become names, and false when names become ids.
fn swap_each(
    form: RefForm,
    naming: bool,
    holder: &mut json::Map,
    key: &str,
    change: &mut dyn FnMut(&str) -> Result<String, String>,
) -> Result<(), String> {
    // A number the listing gives becomes a name (a text, also when the
    // name is made of digits), or stays when no listing has it; an id that
    // goes out for a name becomes a number again.
    let mut number = |v: &mut Value| -> Result<(), String> {
        match (&*v, naming) {
            (Value::Number(n), true) => {
                let was = n.to_string();
                let now = change(&was)?;
                if now != was {
                    *v = Value::from(now);
                }
            }
            (Value::String(s), false) if !s.is_empty() => {
                let now = change(s)?;
                *v = match now.parse::<u64>() {
                    Ok(id) => Value::from(id),
                    Err(_) => Value::from(now),
                };
            }
            _ => {}
        }
        Ok(())
    };
    if form == RefForm::Number {
        return match holder.get_mut(key) {
            Some(Value::Array(members)) => members.iter_mut().try_for_each(number),
            Some(v) => number(v),
            None => Ok(()),
        };
    }
    match (form, holder.get_mut(key)) {
        (RefForm::IdsWithCommas, Some(Value::String(s))) => {
            let parts: Vec<&str> = s
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            let changed: Result<Vec<String>, String> =
                parts.into_iter().map(&mut *change).collect();
            *s = changed?.join(",");
        }
        (_, Some(Value::String(s))) if !s.is_empty() => *s = change(s)?,
        (_, Some(Value::Array(members))) => {
            for member in members.iter_mut() {
                if let Value::String(s) = member {
                    *s = change(s)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// How a write request names the object it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// `<path>/<id>`.
    IdInPath,
    /// `<path>` alone, which names the one object there is (the ciphers of
    /// a site, the enterprise prefix set).
    Path,
    /// `<path>/<name>`, the name percent-encoded.
    NameInPath,
    /// `<path>?<param>=<id>`.
    IdInQuery(&'static str),
    /// `<path>?<param>=<name>`.
    NameInQuery(&'static str),
    /// `<path>` alone. An update adds these keys to the object it sends; a
    /// delete sends a body of these keys alone.
    Body(&'static [(&'static str, Part)]),
}

/// An id that an update adds to its body (`TenantCollection::update_adds`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// The id of the object this one belongs to.
    Parent,
    /// The id of the tenant service group.
    Tenant,
}

/// How an object goes out as `multipart/form-data`. The file is built from
/// the object, so a snapshot holds what is in it as ordinary YAML.
#[derive(Debug, Clone, Copy)]
pub struct Upload {
    /// The part that holds the other keys as one JSON object; without it
    /// each key is a part of its own.
    pub json: Option<&'static str>,
    /// The part that holds the file.
    pub file: &'static str,
    /// The file name, unless the object holds one under this key of `json`.
    pub file_name: &'static str,
    /// The content type of the file; the API checks it (seen live).
    pub kind: &'static str,
    pub named_by: Option<&'static str>,
    /// The path of what the file holds: a text, a list of texts, or a list
    /// of objects with the text under the last key. One line each.
    pub from: &'static str,
    /// Set when the file is one the API never gives back (the documents a
    /// document type was trained with): the parts a create needs for the
    /// object, whose files the user names. An update sends no file.
    pub training: Option<fn(&Value) -> &'static [&'static str]>,
}

impl Upload {
    /// What the file holds: the text at `from`, or one line per entry of
    /// the list there. An entry is a text, or an object with the text under
    /// the last key of `from`. A file without text, an entry of another
    /// form, and an entry with a line break are errors, because the file
    /// would say something else than the snapshot.
    pub fn text(&self, body: &Value) -> Result<String, String> {
        fn lines(v: &Value, path: &[&str], out: &mut Vec<String>) -> Result<(), ()> {
            match (v, path) {
                (Value::Array(members), _) => members.iter().try_for_each(|m| lines(m, path, out)),
                (Value::Object(map), [key, rest @ ..]) => match map.get(*key) {
                    Some(child) => lines(child, rest, out),
                    None => Err(()),
                },
                (Value::String(text), [] | [_]) => {
                    out.push(text.clone());
                    Ok(())
                }
                _ => Err(()),
            }
        }
        let path: Vec<&str> = self.from.split('.').collect();
        let mut found = Vec::new();
        let read = lines(body, &path, &mut found);
        if read.is_err() || found.iter().all(|line| line.trim().is_empty()) {
            return Err(format!(
                "the snapshot does not hold the text of `{}` that the upload needs",
                path[0]
            ));
        }
        // A list is one line per entry; a certificate is one text.
        let list = matches!(body.get(path[0]), Some(Value::Array(_) | Value::Object(_)));
        if list && found.iter().any(|line| line.contains(['\n', '\r'])) {
            return Err(format!(
                "an entry of `{}` holds a line break, which would make two entries of it",
                path[0]
            ));
        }
        let mut text = found.join("\n");
        if !text.ends_with('\n') {
            text.push('\n');
        }
        Ok(text)
    }
}

/// A value that `At::Body` puts into a request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Name,
    Id,
    /// An array that holds the id.
    IdList,
    /// An array that holds the name.
    NameList,
}

/// What a server id of a collection looks like. It becomes a path segment
/// or a body value, so anything else is refused before a request is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdShape {
    Uuid,
    /// 1 to 128 ASCII letters, digits, `-`, `_`, and `.`, not starting with
    /// `.` (the numeric and hexadecimal ids some products use).
    Token,
}

/// What the answer to a create or update holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// The stored object, with its id.
    Object,
    /// The stored object under this key of the answer (`{"item": {...}}`).
    Under(&'static str),
    /// The id of the new object, as a JSON string or as plain text.
    Id,
    /// A list `results` with the outcome of each part: one that failed fails
    /// the request. Nothing else in it is used.
    Results,
    /// Nothing scmuggler uses (a count or a status message).
    Ignored,
}

/// A key whose value is the server id of an object of another collection
/// of the same API, which a snapshot replaces with that object's name.
#[derive(Debug)]
pub struct IdName {
    /// The key the listing holds the id under. It is removed.
    pub key: &'static str,
    /// The key the name is written to, which a write sends.
    pub into: &'static str,
    /// The collection whose objects the id belongs to; it is listed first.
    pub from: &'static str,
}

/// A key whose values are server ids of objects of other collections of
/// the same API, as listed (a data profile names its patterns by id).
#[derive(Debug)]
pub struct IdLink {
    /// The top-level key below which `key` is looked for, at any depth;
    /// empty for the whole object.
    pub under: &'static str,
    pub key: &'static str,
    /// The collections whose objects the ids can belong to.
    pub to: &'static [&'static str],
}

/// Where the objects of a collection live when they belong to an object of
/// another collection of the same API (the rules of a policy set). The
/// paths of such a collection hold `PARENT` where the id of that object
/// goes, and it is listed once per object of `parent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Within {
    /// The collection whose objects hold the items; it is listed first and
    /// is keyed by its name alone.
    pub parent: &'static str,
    /// The key a snapshot item holds the name of its parent under. The
    /// listing does not have it: the client adds it. It is part of what
    /// identifies the item (`key_also`), a name of another collection
    /// (`names`), and no key a write sends.
    pub key: &'static str,
}

/// A list that the answer by id of an object holds as one page of it: the
/// detail key `key` is an object with the entries under `items` and their
/// number under `total`, and the request takes the page size and the offset
/// as query parameters. The client reads page after page until the total
/// is reached, and a snapshot holds the entries and the total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetailPages {
    pub key: &'static str,
    pub items: &'static str,
    pub total: &'static str,
    /// The query parameter of the page size, and the size to ask for (the
    /// spec's maximum).
    pub limit: (&'static str, usize),
    pub offset: &'static str,
}

/// The part of a path that depends on what the object is (`KIND`): the key
/// that says so, and the segment for each of its values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub key: &'static str,
    pub segments: &'static [(&'static str, &'static str)],
    /// Whether the request body holds the key as well.
    pub sent: bool,
}

impl Kind {
    /// The segment for the object `body`, or for the one with the key
    /// `name` (`TenantCollection::key_of` ends in the value, in
    /// parentheses, when it is a part of the key).
    pub fn segment(&self, body: Option<&Value>, name: &str) -> Option<&'static str> {
        let told = body.and_then(|b| b.get(self.key)?.as_str());
        let name = without_copy(name);
        self.segments
            .iter()
            .find(|(value, _)| match told {
                Some(told) => told == *value,
                None => name.ends_with(&format!("({value})")),
            })
            .map(|(_, segment)| *segment)
    }
}

/// The key a snapshot holds the number of an object under that has the name
/// of another one (`TenantCollection::number_copies`). No request holds it.
pub const COPY: &str = "copy";

/// `key` without the number `TenantCollection::key_of` ends it in.
pub fn without_copy(key: &str) -> &str {
    let Some((name, number)) = key.rsplit_once(" (copy ") else {
        return key;
    };
    let digits = number.strip_suffix(')').unwrap_or_default();
    match !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        true => name,
        false => key,
    }
}

/// The key a planned create holds the paths of its training files under.
pub const TRAINING: &str = "training_files";

/// What a place of the file of missing secrets is called when it takes
/// the path of a file an object names by an id (`Asset`).
pub const UPLOADED: &str = "uploaded_files";

/// A file an object names by the id its upload gave it (a logo, a PAC
/// file). The API takes such a file and never gives it back, so the id
/// means nothing in another tenant: the user names the file, and it is
/// uploaded again there.
#[derive(Debug)]
pub struct Asset {
    /// The key that holds the id, at any depth of the object.
    pub key: &'static str,
    /// The path the file is sent to. Without one the API has no upload
    /// request for the file, and another tenant gets the object without
    /// it.
    pub path: &'static str,
    /// The key of the answer that holds the new id.
    pub reply: &'static str,
    /// What the file is, for a question and a note.
    pub what: &'static str,
    pub headers: &'static [(&'static str, &'static str)],
}

/// What stands in a create path for the text of `path_name`.
pub const NAMED: &str = "{named}";

/// What stands for that segment in a path.
pub const KIND: &str = "{kind}";

/// The API and the collection of a reference's target. A target in another
/// API is written `<api>:<collection>` (the DLP profile a browser rule
/// names); that API is read and planned first.
pub fn home_of<'a>(api: &'a str, target: &'a str) -> (&'a str, &'a str) {
    target.split_once(':').unwrap_or((api, target))
}

/// What stands for the parent's id in the paths of a `Within` collection.
pub const PARENT: &str = "{parent}";

/// `TenantCollection::gather`.
pub type Gather = fn(Vec<Value>) -> Result<Vec<Value>, String>;

/// The name a tenant-level settings object gets (`Paging::Object`).
pub const SINGLE_NAME: &str = "settings";

/// The key `TenantCollection::own_tenant` writes for an object that
/// belongs to another tenant service group, with that group's id.
pub const INHERITED_FROM: &str = "inherited_from";

/// A secret a new object gets afresh (`TenantCollection::new_secret`): its
/// dotted path through objects, and the path and value that say the object
/// uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewSecret {
    pub path: &'static str,
    pub when: (&'static str, &'static str),
    /// True when the request wants the secret encoded in base64.
    pub base64: bool,
    /// Paths that say the object uses another secret too, which scmuggler
    /// cannot make (`true`, or a text other than `none`). Such an object
    /// is handled like any object with a secret.
    pub others: &'static [&'static str],
}

impl NewSecret {
    fn at<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
        path.split('.').try_fold(v, |v, key| v.get(key))
    }

    /// True when `v` is an object that uses the secret.
    pub fn applies(&self, v: &Value) -> bool {
        let other = self.others.iter().any(|path| match Self::at(v, path) {
            Some(Value::Bool(on)) => *on,
            Some(Value::String(kind)) => !kind.is_empty() && kind != "none",
            _ => false,
        });
        Self::at(v, self.when.0).and_then(Value::as_str) == Some(self.when.1) && !other
    }

    /// The made secret `body` carries at the path, if it does.
    pub fn made<'a>(&self, body: &'a Value) -> Option<&'a Value> {
        Self::at(body, self.path).filter(|v| crate::snapshot::is_new_password(v))
    }

    /// Puts `secret` at the path of `body`, whose parent objects exist
    /// when the object uses the secret.
    pub fn set(&self, body: &mut Value, secret: Value) {
        let mut parts: Vec<&str> = self.path.split('.').collect();
        let Some(last) = parts.pop() else { return };
        let mut holder = body;
        for key in parts {
            match holder.as_object_mut().and_then(|f| f.get_mut(key)) {
                Some(next) => holder = next,
                None => return,
            }
        }
        if let Some(fields) = holder.as_object_mut() {
            fields.insert(last.to_string(), secret);
        }
    }
}

/// One tenant-level collection.
#[derive(Debug)]
pub struct TenantCollection {
    /// Snapshot file name; unique within the API.
    pub name: &'static str,
    pub list_path: &'static str,
    /// Key of the item array in a list response; empty when the answer is
    /// the array itself.
    pub list_key: &'static str,
    /// The key of the object's name. A `.` walks into an object
    /// (`destination.displayName`).
    pub name_key: &'static str,
    /// Empty when the listing gives no id.
    pub id_key: &'static str,
    /// Key of the revision counter the server keeps per object.
    pub revision_key: Option<&'static str>,
    /// True when a listing holds one item per stored revision of an object,
    /// each with its own id. A snapshot keeps the highest revision.
    pub every_revision_listed: bool,
    /// Top-level keys the server assigns; a snapshot does not hold them and
    /// a write does not send them. A key with a `.` is a path into the
    /// item (an array on the way adds no part).
    pub strip: &'static [&'static str],
    pub refs: &'static [IdRef],
    /// `POST <create_path>`.
    pub create_path: &'static str,
    /// `PUT <update_path>/<id>`.
    pub update_path: &'static str,
    /// `DELETE <delete_path>/<id>`.
    pub delete_path: &'static str,
    /// When set, only the items for which it is true are config of this
    /// collection; the rest of a listing is left out. The folders listing
    /// also holds the tenant's devices (`folders::is_config_folder`).
    pub only: Option<fn(&Value) -> bool>,
    /// An item is locked when one of these rules holds for it. A locked
    /// item is exported and compared and never written, and neither is the
    /// config inside it (a predefined snippet).
    pub locked: &'static [Lock],
    /// False when `import` never deletes an object of this collection. The
    /// client then refuses a delete before anything is sent.
    pub deletes: bool,
    /// The fields that `GET <list_path>/<id>` has and the listing leaves
    /// out (a folder's `description`). When the list is not empty each item
    /// is read by id as well, and only these keys are taken from the answer.
    pub detail: &'static [&'static str],
    /// When set, the only top-level keys a snapshot keeps of an item. A key
    /// the server adds later, or one that describes a device, then never
    /// reaches a file.
    pub keep: Option<&'static [&'static str]>,
    /// Fields that hold names of objects of other collections of the API,
    /// as a string or an array of strings: the field and the collection.
    pub names: &'static [(&'static str, &'static str)],
    /// A field that names an object of the same collection which must
    /// exist first (a folder's `parent`).
    pub parent_key: Option<&'static str>,
    /// Fields an update may change. `None` means the whole object is
    /// sent; with a list, a difference in any other field is noted and
    /// not written (a folder is never moved or renamed).
    pub updates: Option<&'static [&'static str]>,
    /// The keys a create or update sends. `None` means every key the
    /// canonical object has.
    pub sends: Option<&'static [&'static str]>,
    /// What one object is called in a note (`folder`, `snippet`).
    pub noun: &'static str,
    /// True for the collection whose objects are the config folders. Its
    /// names follow a `--map-folder` rename.
    pub is_folders: bool,
    /// The list shape when it differs from the API's.
    pub paging: Option<Paging>,
    /// Fixed query pairs of a list request.
    pub query: &'static [(&'static str, &'static str)],
    /// Paths of fields that hold a secret, written as in
    /// `client::Collection::secrets`. A snapshot holds the placeholder
    /// there, and an object with a value at one is never written.
    pub secrets: &'static [&'static str],
    /// Keys that hold, at any depth, the server id of another object (a
    /// data profile, an EDM dataset). Such an id means nothing in another
    /// tenant, so an object with a value under one is written only into the
    /// tenant it was exported from.
    pub id_keys: &'static [&'static str],
    pub id_shape: IdShape,
    /// False when `import` never creates an object of this collection.
    pub creates: bool,
    /// False when `import` never updates an object of this collection.
    pub changes: bool,
    /// Why some write is never planned; part of the note.
    pub reason: &'static str,
    /// The keys an update sends when they differ from `sends`.
    pub update_sends: Option<&'static [&'static str]>,
    /// A create or update sends an array of the one object.
    pub wrap: bool,
    /// How an update names its object (`PUT <update_path>...`).
    pub update_at: At,
    /// How a delete names its object (`DELETE <delete_path>...`).
    pub delete_at: At,
    pub create_reply: Reply,
    pub update_reply: Reply,
    /// The response header of `GET <list_path>/<id>` whose value an update
    /// sends back in a request header of the same name.
    pub etag: Option<&'static str>,
    /// Two items of one name are one object when their canonical forms are
    /// equal (a subnet listed once per network segment).
    pub same_name_twice: bool,
    /// A `parent_key` value that names no listed item names the top of the
    /// tree, which every tenant names differently; it is removed.
    pub top_parent: bool,
    pub id_names: &'static [IdName],
    /// Keys whose values identify an object together with its name, for a
    /// collection whose names repeat (a posture check per platform).
    pub key_also: &'static [&'static str],
    /// Ids of other objects this collection's objects hold, which a delete
    /// of such an object must not leave dangling.
    pub id_links: &'static [IdLink],
    /// Items the server keeps after a delete (`status: deleted`): they are
    /// no config and are left out.
    pub archived: Option<fn(&Value) -> bool>,
    /// A key that holds the id of the tenant (service group) an item
    /// belongs to. An item of another one gets `INHERITED_FROM`.
    pub tenant_key: Option<&'static str>,
    /// Values a write grants that deserve a note: a path (an array on the
    /// way adds no part) and the start of a string value there.
    pub grants: &'static [(&'static str, &'static str)],
    /// A listed flag that says the object has a secret the listing leaves
    /// out (`has_password`), and the path of that secret. The flag is
    /// removed, and a snapshot holds the placeholder at the path when the
    /// flag was set, so the object is never written.
    pub secret_flags: &'static [(&'static str, &'static str)],
    /// `Some` for a secret the API never gives out and refuses a new
    /// object without (seen live for the pre-shared key of a Prisma SD-WAN
    /// IPsec profile): a create gets a fresh one, which an apply writes to
    /// the passwords file. An update leaves the key as the tenant has it.
    pub new_secret: Option<NewSecret>,
    /// The method of an update request.
    pub update_verb: Verb,
    /// A key whose listed value is an object and whose request value is
    /// one field of that object (a language as `{code, name}` and as its
    /// code): the key and the field. A snapshot holds the field's value.
    /// An array of such objects becomes an array of the field's values.
    pub flatten: &'static [(&'static str, &'static str)],
    /// Request headers every request of this collection carries (a
    /// preview header the spec requires).
    pub headers: &'static [(&'static str, &'static str)],
    /// A key of the stored object that an update must send back with the
    /// object's id (`_etag`). The object is read by id right before the
    /// update, and the body is that object without its other `_` keys,
    /// with the keys a write sends replaced by the snapshot's.
    pub body_etag: Option<&'static str>,
    /// A create must hold every attribute the API lists for an object of
    /// the collection (Prisma SD-WAN answers HTTP 400 for a body that
    /// lacks one, seen live). Before a create the client lists the
    /// collection and adds the keys of a listed object that the body
    /// lacks: `false` for a lock flag, `null` for any other.
    pub whole_schema: bool,
    /// True when the server makes objects of this collection itself, with
    /// the object they belong to (the default hub cluster of a site, its
    /// ciphers). A create first looks whether the server made one under
    /// the name and then updates that one.
    pub server_made: bool,
    /// Lists whose order says nothing (a path like one of `refs`): the API
    /// gives them in another order each time (seen live), so a snapshot
    /// sorts them.
    pub sets: &'static [&'static str],
    /// The object is written as a form with a file (`Upload`).
    pub upload: Option<Upload>,
    /// The key that takes the text of `GET <list_path>/<id>/<segment>`:
    /// the segment and the key (a certificate the listing only names).
    pub download: Option<(&'static str, &'static str)>,
    /// Attributes a create sends as `null` when the body lacks them: the
    /// API refuses a create without them, and a snapshot does not hold
    /// them (they name devices, or the listing never shows them).
    pub create_nulls: &'static [&'static str],
    /// Keys an update adds: the id of the object this one belongs to, or
    /// of the tenant service group.
    pub update_adds: &'static [(&'static str, Added)],
    /// The flag of the objects that are written before the others of the
    /// collection (the default cluster of a hub holds every spoke until
    /// its update gives them up).
    pub first: Option<&'static str>,
    /// Changes a listed item before its ids become names, for an answer
    /// whose form differs from the request's in more than keys.
    pub from_listing: Option<fn(&mut Value)>,
    /// Turns the body with its references filled in into what the request
    /// takes.
    pub to_request: Option<fn(&mut Value)>,
    /// Makes the items of this collection from the listing (the order of a
    /// policy from the list of its rules). An answer it cannot read is an
    /// error, never an empty listing.
    pub gather: Option<Gather>,
    /// The collection before this one whose raw listing this one uses, in
    /// place of a request of its own.
    pub reuse: Option<&'static str>,
    /// The listing answers only for the names it is asked about: the query
    /// parameter that takes one, and the collection before this one that
    /// holds them.
    pub asks_for: Option<(&'static str, &'static str)>,
    pub kind: Option<Kind>,
    /// The method of a create request.
    pub create_verb: Verb,
    /// A delete is a `PUT` to the delete path with the body this gives for
    /// the id (a member is taken out of a group).
    pub delete_put: Option<fn(&str) -> Value>,
    /// Secrets the API never lists: the placeholder is put at each path
    /// whose object is there, so that the value is asked for in the file
    /// of missing secrets.
    pub unlisted_secrets: &'static [&'static str],
    /// Keys an update takes from the tenant's own listing right before it
    /// is sent: a snapshot leaves them out (they name devices), and the
    /// request would remove them.
    pub carried: &'static [&'static str],
    /// The files objects of this collection name by an id.
    pub assets: &'static [Asset],
    /// Fixed query pairs of a create and an update.
    pub write_query: &'static [(&'static str, &'static str)],
    /// The key a request holds the id of the parent under, next to the one
    /// in its path.
    pub parent_in_body: Option<&'static str>,
    /// The key whose text goes into the create path in place of `{named}`
    /// and not into the body.
    pub path_name: Option<&'static str>,
    /// Keys an update sends as `null` when the tenant holds a value and the
    /// snapshot none: without the key the API leaves the value.
    pub update_nulls: &'static [&'static str],
    /// What an object that only the tenant changed goes back to (the tags
    /// and the classification of an application of the vendor's).
    pub reset: Option<fn(&Value) -> Value>,
    /// The number that gives the order of the objects: they are written
    /// in that order, because the request inserts one at its number.
    pub ranked: Option<&'static str>,
    /// Names of objects of another API that the request must find: a path
    /// to each and `<api>:<collection>`. That API is written first, and an
    /// object that names one the tenant will not have is left out.
    pub needs: &'static [(&'static str, &'static str)],
    /// A list whose members belong to one object of the collection at a
    /// time (the spokes of a hub): an object that gets a member is written
    /// after the ones that give one up.
    pub exclusive: Option<&'static str>,
    /// The flag of an object that every place has and that is changed and
    /// never deleted (the default cluster of a hub, the baseline rule of a
    /// browser policy).
    pub standing: Option<&'static str>,
    /// The first version whose exports hold objects of this collection
    /// whole. An older snapshot lacks a part of them (or holds ids in place
    /// of names), so it is neither compared nor imported.
    pub whole_since: (u32, u32),
    /// With `detail`: only the items that are not locked are read by id
    /// (a predefined posture check is kept as listed).
    pub detail_unlocked: bool,
    /// Paths of URLs. A URL with user info (`https://user:password@host`)
    /// is a secret: a snapshot holds the placeholder in its place, and the
    /// object is never written.
    pub secret_urls: &'static [&'static str],
    /// Paths among `secrets` that hold no secret of the config and are
    /// there to stay out of every snapshot (the serial numbers of devices).
    /// A snapshot holds the placeholder there also when it keeps secrets.
    pub never_kept: &'static [&'static str],
    /// Paths among `secrets` whose value decides what the object does
    /// (where logs are sent) and so never comes from the file of missing
    /// secrets, where the plan could not show it.
    pub not_given: &'static [&'static str],
    /// The only keys kept inside the object under a top-level key, for an
    /// object the server may fill with more than the spec lists.
    pub keep_in: &'static [(&'static str, &'static [&'static str])],
    /// An object of secret flags and the path of a secret: when the object
    /// still holds a flag that is set after the known `secret_flags` were
    /// read, the placeholder goes to that path, so a flag this version
    /// does not know also keeps the object from being written.
    pub secret_flag_objects: &'static [(&'static str, &'static str)],
    /// What a write of this collection opens (who can reach an
    /// application): a planned create or update gets a note with it.
    pub opens: &'static str,
    /// Set for a collection whose objects belong to an object of another
    /// collection, and whose paths hold that object's id (see `Within`).
    pub within: Option<Within>,
    /// True for a collection that is listed only for the ids and names of
    /// its objects, so that another collection's references to them can be
    /// names in a snapshot (a catalog of thousands of application
    /// definitions). It has no snapshot file, is not in the manifest, is
    /// not compared, and is never written. A name two of its objects share
    /// stands for neither.
    pub lookup: bool,
    /// Set for a second view of the objects of another collection: the
    /// same listing path and the same ids, with other keys kept (the rule
    /// order of a policy set, which can be written only after the rules
    /// exist). An object the snapshot holds and the tenant's view lacks is
    /// updated by the id of the object of that collection, which the plan
    /// may create; it is never created or deleted through the view.
    pub view_of: Option<&'static str>,
    /// An update of this collection is sent after the deletes of the plan,
    /// because it lists objects of a collection that comes before it and
    /// must not leave out one that still exists.
    pub after_deletes: bool,
    /// The API refuses the delete of an object that a list of this view
    /// names (seen live for the rules of a NAT policy set). An update of
    /// such a view is sent with the other writes, so before every delete,
    /// and when the plan deletes an object the tenant's list names and
    /// holds no update of the view (the viewed object goes too), an update
    /// that takes those names out of the lists is sent right before the
    /// deletes. Never set together with `after_deletes`.
    pub blocks_deletes: bool,
    /// Paths of values an update cannot change, written like a `refs` path
    /// (an array on the way adds no part), because the update request
    /// marks them read-only inside a key it does send (the `fqdn` of each
    /// `spec` entry of a ZTNA application). A difference at one of them
    /// gets a note, and no update of the object is planned.
    pub update_fixed: &'static [&'static str],
    /// Top-level keys an update must hold a value for: the API lists
    /// `null` there for something that was never set and refuses `null`
    /// in a write (seen live on 2026-12-25 for `ocr_enablement` of a DLP
    /// OCR setting, HTTP 400 `ocrEnablement must not be null`).
    pub update_needs: &'static [&'static str],
    /// What a plan with more than one delete of this collection is told,
    /// once (the vendor's guide asks for time between two deletes).
    pub many_deletes: &'static str,
    /// What a create or a delete of an object of this collection sets off
    /// elsewhere; a planned one gets a note with it.
    pub side_effect: &'static str,
    /// What a plan that both creates and deletes objects of this
    /// collection is told, once: an object under a new name is a delete
    /// and a create, and what that costs.
    pub no_rename: &'static str,
    /// An object is never written when everything it holds under a key is
    /// an object of another collection with a given value (see
    /// `MemberLock`).
    pub member_lock: Option<MemberLock>,
    /// The only keys kept of an item whose `key` holds one of `values`
    /// (see `KeepBy`); every other item keeps what `keep` says.
    pub keep_by: Option<KeepBy>,
    /// Keys a write sends under another name than a listing gives them: a
    /// path to the listed key and the name the request has for it. The
    /// snapshot holds the listed name.
    pub send_as: &'static [(&'static str, &'static str)],
    /// True for a collection that no tenant was seen to answer although its
    /// API was (the config below a Prisma SD-WAN site, built from the
    /// spec). A listing of it that fails for a reason other than the
    /// connection, the token, or the rate limit, or that scmuggler cannot
    /// read, is left out of the snapshot with a warning and does not fail
    /// the export of everything else, as for an API with `unseen`.
    pub unseen: bool,
    /// The path the answer by id is read from for `detail` (`GET
    /// <detail_path>/<id>`), when it is not the list path (a rule of a
    /// browser policy is listed with the policy and read below `rules`).
    pub detail_path: &'static str,
    /// When set, only an item whose key holds this value is read by id (a
    /// browser policy lists rules and sections, and only a rule has an
    /// answer with a scope).
    pub detail_when: Option<(&'static str, &'static str)>,
    /// The key the answer by id holds the object under (`item` for the
    /// resolver).
    pub detail_under: Option<&'static str>,
    /// A list inside the answer by id that the API gives in pages (the
    /// FQDNs of a resolver custom FQDN list); see `DetailPages`.
    pub detail_pages: Option<DetailPages>,
    /// An update of an object that an object of another collection lists
    /// gets a note (see `Membership`).
    pub membership: Option<Membership>,
    /// For `Paging::Offset`: the `total` of an answer may count the items of
    /// that page alone (the spec of the Device Security network segments
    /// says "returned"). When the first page is full and its total equals
    /// its item count, the listing goes on to a short page, and a later
    /// total must equal that page's count or the first total.
    pub page_total: bool,
}

/// The version since which the collections that item 71 made writable are
/// held whole.
pub const WHOLE_71: (u32, u32) = (0, 3);
/// The same for the collections of roadmap item 72.
pub const WHOLE_72: (u32, u32) = (0, 4);

/// The `type` values of a browser application that a tenant can create;
/// every other application is shipped content.
const BROWSER_OWN_APPLICATIONS: &[&str] = browser::OWN_APPLICATIONS;

/// A lock that depends on what an object holds: an object whose `key` is a
/// list of names of objects of `of`, all of which have one of `values`
/// under `field`, is never created, changed, or deleted. An empty list
/// locks nothing, and neither does a name `of` does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberLock {
    pub key: &'static str,
    pub of: &'static str,
    pub field: &'static str,
    /// The values of `field` that do not lock. Any other value, and a
    /// member without the field, locks, so a value this version does not
    /// know locks (second review of item 45).
    pub open: &'static [&'static str],
    /// Why such an object is not written; part of the note.
    pub why: &'static str,
}

/// Items that keep fewer keys than the rest of their collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepBy {
    pub key: &'static str,
    pub values: &'static [&'static str],
    pub keep: &'static [&'static str],
}

/// A collection whose objects list objects of this one by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Membership {
    /// The collection that lists them, and the key of the list.
    pub by: &'static str,
    pub key: &'static str,
    /// What an update of a listed object may do; part of the note.
    pub note: &'static str,
}

/// The method an update is sent with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Post,
    Put,
    Patch,
}

/// One rule that locks an item of a collection.
#[derive(Debug)]
pub enum Lock {
    /// The field holds one of the values.
    In(&'static str, &'static [&'static str]),
    /// The field is present and holds something other than these values, so
    /// a value this version does not know locks the item.
    Other(&'static str, &'static [&'static str]),
    /// The field is missing, is no string, or is empty.
    Empty(&'static str),
    /// The field is present and is neither `false` nor `null` (a flag such
    /// as `is_parent_managed`; a value of another type locks too).
    Flag(&'static str),
}

/// What a write to an API does to the running config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// The API has no candidate config and no push (seen for AIRS).
    AtOnce,
    /// The write changes a draft or candidate config, which someone
    /// publishes or pushes later; scmuggler never does.
    Candidate,
    /// It was never verified which of the two holds.
    Unknown,
    /// The write changes who can do what in the tenant (custom roles), and
    /// whether it waits for a push was never verified.
    Access,
}

/// How a list request of an API pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paging {
    /// `offset` and `limit` in the query; the answer holds
    /// `pagination: {limit, skip, total_items}` and, while more items
    /// remain, `next_offset`.
    OffsetWithTotalItems,
    /// The list shape of the SCM config API: `limit` and `offset` in the
    /// query, and an answer of `{data, limit, offset, total}`.
    OffsetWithTotal,
    /// One request. The items are under `list_key` or are the answer
    /// itself. With `size`, that query parameter caps the answer at the page
    /// size, and a full answer is an error because it may be cut off. With
    /// `count`, a number under that key must equal the number of items.
    Single {
        size: Option<&'static str>,
        count: Option<&'static str>,
    },
    /// `page` (from 0) and `size` in the query, and a Spring page in the
    /// answer: `content`, `total_elements` (or `totalElements`), `number`.
    SpringPage,
    /// `offset` and the page size under `limit` in the query; paging goes
    /// on until a page holds fewer items than were asked for.
    Offset { limit: &'static str },
    /// As `Offset`, with the offset under `skip` and the page size under
    /// `limit`; the total, when the answer has one, is
    /// `pagination.total_items`.
    Skip,
    /// One request whose answer is `{count, items}` and may also hold
    /// `total_count` and `next_query` (the `ListQueryResponse` of Prisma
    /// SD-WAN). `count` and `total_count` must equal the number of items,
    /// and a `next_query` that is not empty says more exist: both are
    /// errors, because scmuggler sends no query that pages.
    Whole,
    /// One request whose answer is one JSON object, which is the only item
    /// (a settings object of the tenant). The item gets the name
    /// `SINGLE_NAME` under the collection's `name_key`, because it has
    /// none; an empty object means the tenant has no such settings.
    Object,
    /// `limit` and, after the first page, `cursor` in the query. The
    /// answer holds `pageInfo: {hasNextPage, cursor}`, and paging goes on
    /// with that cursor while `hasNextPage` is true.
    Cursor,
}

/// A config API whose objects belong to the tenant and to no folder.
#[derive(Debug)]
pub struct TenantApi {
    /// Directory name under `tenant/` and the name in the manifest. Only
    /// lower-case ASCII letters, digits, and `-`.
    pub name: &'static str,
    /// What the API is called in messages.
    pub title: &'static str,
    /// The `app_id`s of the subscription's instance listing
    /// (`GET /subscription/v1/instances`) that mean the tenant has this
    /// product. When that listing was read and holds none of them, the API
    /// is recorded as not available without a request. Empty for an API no
    /// `app_id` was matched to on a tenant (see "Licensed products" under
    /// "Item 38 facts" in CLAUDE.md), which is always asked.
    pub licensed_by: &'static [&'static str],
    /// Scheme and host; the paths of the collections follow it.
    pub base_url: &'static str,
    /// The start every path of the API has. Two APIs can share a host
    /// (`api.strata` serves the config API, Device Security, and posture
    /// checks), and the path tells them apart.
    #[cfg_attr(not(test), allow(dead_code))]
    pub prefix: &'static str,
    /// The statuses that, on the first page of a listing, mean the tenant
    /// does not have the product (or the service account lacks a role for
    /// it). Any other status, and these on a later page, is a failure.
    pub absent_when: &'static [u16],
    /// True for an API that was never seen to answer on any tenant (item
    /// 27). Nothing says what its refusals look like, so every status but
    /// 401 and 429 on the first page of a listing counts as not available,
    /// and the warning holds the status.
    pub unseen: bool,
    /// True when the first collection answers for the whole product: a
    /// first listing that is not available (a status of `absent`) means
    /// the tenant does not have the product, and the other collections are
    /// recorded as unavailable without a request. A later collection that
    /// is not available is only that collection's own (a feature of the
    /// product the tenant lacks). Every API that no tenant was seen to
    /// answer and every API with a session call is asked this way.
    pub asked_once: bool,
    /// What else a refusal of the first listing can mean, besides a tenant
    /// without the product (a role the service account lacks). The
    /// warning about that refusal ends with it.
    pub refusal_hint: &'static str,
    /// A request header that must carry the tenant's region, which only
    /// the config file knows (`region` of the tenant). Without it the API
    /// is not asked and counts as not available.
    pub region_header: Option<&'static str>,
    /// A path that must be read once with each access token before any
    /// other request of the API (the profile call of Prisma SD-WAN).
    pub session_path: Option<&'static str>,
    pub paging: Paging,
    pub page_size: usize,
    /// Whether a write is in effect at once or waits for a push.
    pub effect: Effect,
    /// In dependency order: a collection comes after the ones its objects
    /// refer to.
    pub collections: &'static [TenantCollection],
}

/// The fields most collections leave at these values.
pub(crate) const PLAIN: TenantCollection = TenantCollection {
    name: "",
    list_path: "",
    list_key: "",
    name_key: "name",
    id_key: "id",
    revision_key: None,
    every_revision_listed: false,
    strip: &[],
    refs: &[],
    create_path: "",
    update_path: "",
    delete_path: "",
    only: None,
    locked: &[],
    deletes: true,
    detail: &[],
    keep: None,
    names: &[],
    parent_key: None,
    updates: None,
    sends: None,
    noun: "object",
    is_folders: false,
    paging: None,
    query: &[],
    secrets: &[],
    id_keys: &[],
    id_shape: IdShape::Uuid,
    creates: true,
    changes: true,
    reason: "",
    update_sends: None,
    wrap: false,
    update_at: At::IdInPath,
    delete_at: At::IdInPath,
    create_reply: Reply::Object,
    update_reply: Reply::Object,
    etag: None,
    same_name_twice: false,
    top_parent: false,
    id_names: &[],
    key_also: &[],
    id_links: &[],
    archived: None,
    tenant_key: None,
    grants: &[],
    secret_flags: &[],
    new_secret: None,
    update_verb: Verb::Put,
    flatten: &[],
    headers: &[],
    body_etag: None,
    whole_schema: false,
    server_made: false,
    sets: &[],
    upload: None,
    download: None,
    create_nulls: &[],
    update_adds: &[],
    first: None,
    from_listing: None,
    to_request: None,
    gather: None,
    reuse: None,
    asks_for: None,
    kind: None,
    create_verb: Verb::Post,
    delete_put: None,
    unlisted_secrets: &[],
    carried: &[],
    assets: &[],
    write_query: &[],
    parent_in_body: None,
    path_name: None,
    update_nulls: &[],
    reset: None,
    ranked: None,
    needs: &[],
    exclusive: None,
    standing: None,
    whole_since: (0, 0),
    detail_unlocked: false,
    secret_urls: &[],
    never_kept: &[],
    not_given: &[],
    keep_in: &[],
    secret_flag_objects: &[],
    opens: "",
    within: None,
    lookup: false,
    view_of: None,
    after_deletes: false,
    blocks_deletes: false,
    update_fixed: &[],
    update_needs: &[],
    many_deletes: "",
    side_effect: "",
    no_rename: "",
    member_lock: None,
    keep_by: None,
    send_as: &[],
    unseen: false,
    detail_path: "",
    detail_when: None,
    detail_under: None,
    detail_pages: None,
    membership: None,
    page_total: false,
};

/// A collection that is exported and compared and never written.
const READ_ONLY: TenantCollection = TenantCollection {
    creates: false,
    changes: false,
    deletes: false,
    ..PLAIN
};

/// A product that answers 403 or 404 when the tenant does not have it.
pub(crate) const OPTIONAL: &[u16] = &[403, 404];

const AIRS_TOPIC_REF: IdRef = IdRef {
    path: "policy.ai-security-profiles.model-configuration.model-protection.topic-list.topic",
    to: "topics",
    name_key: "topic_name",
    id_key: "topic_id",
    revision_key: Some("revision"),
    form: RefForm::Pair,
    or: &[],
};

/// AI Security (Prisma AIRS) management config: custom topics and the
/// security profiles that can name them. API keys are secrets and are
/// never read. Customer apps, DLP profiles, and deployment profiles are not
/// exported (see CLAUDE.md for the reasons).
pub static AIRS: TenantApi = TenantApi {
    name: "airs",
    title: "AI Security (Prisma AIRS)",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/aisec",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &["airs_api", "airs_gw"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::OffsetWithTotalItems,
    page_size: 100,
    effect: Effect::AtOnce,
    collections: &[
        TenantCollection {
            name: "topics",
            list_path: "/aisec/v1/mgmt/topics",
            list_key: "custom_topics",
            name_key: "topic_name",
            id_key: "topic_id",
            revision_key: Some("revision"),
            every_revision_listed: false,
            strip: &[
                "topic_id",
                "revision",
                "last_modified_ts",
                "created_ts",
                "created_by",
                "updated_by",
                "csp_id",
                "tsg_id",
            ],
            refs: &[],
            keep: Some(&["topic_name", "active", "description", "examples"]),
            create_path: "/aisec/v1/mgmt/topic",
            update_path: "/aisec/v1/mgmt/topic/uuid",
            delete_path: "/aisec/v1/mgmt/topic",
            ..PLAIN
        },
        TenantCollection {
            name: "profiles",
            list_path: "/aisec/v1/mgmt/profiles",
            list_key: "ai_profiles",
            name_key: "profile_name",
            id_key: "profile_id",
            revision_key: Some("revision"),
            every_revision_listed: true,
            strip: &[
                "profile_id",
                "revision",
                "last_modified_ts",
                "created_by",
                "updated_by",
                "csp_id",
                "tsg_id",
            ],
            refs: &[AIRS_TOPIC_REF],
            keep: Some(&["profile_name", "active", "policy"]),
            from_listing: Some(airs_profile_listed),
            whole_since: WHOLE_72,
            to_request: Some(airs_profile_request),
            needs: &[(
                "policy.ai-security-profiles.model-configuration.data-protection.\
                 data-leak-detection.member.text",
                "dlp:data-profiles",
            )],
            create_path: "/aisec/v1/mgmt/profile",
            update_path: "/aisec/v1/mgmt/profile/uuid",
            delete_path: "/aisec/v1/mgmt/profile",
            ..PLAIN
        },
    ],
};

/// Names of the collections of `SETUP` that other modules ask for.
pub const SETUP_SNIPPETS: &str = "snippets";
pub const SETUP_FOLDERS: &str = "folders";

const LABELS_PATH: &str = "/config/setup/v1/labels";
const SNIPPETS_PATH: &str = "/config/setup/v1/snippets";
const FOLDERS_PATH: &str = "/config/setup/v1/folders";

/// The name of the snippet that holds the predefined objects. The snippets
/// listing gives it no `type` (seen live), so it is locked by name.
pub const PREDEFINED_SNIPPET: &str = "predefined-snippet";

/// The container folders every tenant is taken to have next to the root
/// and the cloud folders. The API does not mark a default folder, so they
/// are locked by name; the names are from the lab tenant's listing.
const DEFAULT_CONTAINERS: &[&str] = &["Prisma Access", "Mobile Users Container", "ngfw-shared"];

/// A folder keeps its description when the request has an empty one or none,
/// and a blank clears it (seen live).
fn folder_request(v: &mut Value) {
    if let Some(text) = v.get_mut("description") {
        if text.as_str() == Some("") {
            *text = Value::from(" ");
        }
    }
}

/// The API refuses a label with an empty description, and a request without
/// one clears it (seen live).
fn label_request(v: &mut Value) {
    if v.get("description").and_then(Value::as_str) == Some("") {
        if let Some(fields) = v.as_object_mut() {
            fields.remove("description");
        }
    }
}

/// The setup API of the SCM config service (item 20): labels, the snippet
/// definitions, and the folder tree. A folder names its parent, its labels,
/// and the snippets attached to it, so the collections are in that order.
/// See "Item 20 API facts" in CLAUDE.md for what was seen live.
pub static SETUP: TenantApi = TenantApi {
    name: "setup",
    title: "setup (labels, snippets, and folders)",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/config/setup/v1",
    // The setup API is part of every tenant, so a 403 or 404 is a failure.
    absent_when: &[],
    unseen: false,
    asked_once: false,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::OffsetWithTotal,
    page_size: 200,
    // A created folder, snippet, and label were listed at once, as candidate
    // objects are too, so the listing does not settle it.
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "labels",
            list_path: LABELS_PATH,
            to_request: Some(label_request),
            list_key: "data",
            strip: &["id"],
            keep: Some(&["name", "description"]),
            create_path: LABELS_PATH,
            update_path: LABELS_PATH,
            // The API does not mark the labels a tenant comes with, so a
            // label the snapshot lacks is left alone.
            deletes: false,
            noun: "label",
            ..PLAIN
        },
        TenantCollection {
            name: SETUP_SNIPPETS,
            list_path: SNIPPETS_PATH,
            list_key: "data",
            // `folders` repeats what the folders say, and the other three
            // are set by the server.
            strip: &["id", "last_update", "created_in", "shared_in", "folders"],
            create_path: SNIPPETS_PATH,
            update_path: SNIPPETS_PATH,
            // A custom snippet is listed without a `type` (seen live), and
            // the spec's value for one is `custom`. Any other value locks.
            locked: &[
                Lock::Other("type", &["custom"]),
                Lock::In("name", &[PREDEFINED_SNIPPET]),
            ],
            deletes: false,
            keep: Some(&[
                "name",
                "display_name",
                "description",
                "type",
                "enable_prefix",
                "labels",
            ]),
            names: &[("labels", "labels")],
            sends: Some(&["name", "description", "labels"]),
            noun: "snippet",
            ..PLAIN
        },
        TenantCollection {
            name: SETUP_FOLDERS,
            list_path: FOLDERS_PATH,
            list_key: "data",
            strip: &["id"],
            create_path: FOLDERS_PATH,
            update_path: FOLDERS_PATH,
            only: Some(crate::folders::is_config_folder),
            // A cloud folder is part of Prisma Access, the root has no
            // parent, and three containers come with the tenant; none of
            // them is ever made or changed by an import.
            locked: &[
                Lock::In("type", &["cloud"]),
                Lock::Empty("parent"),
                Lock::In("name", DEFAULT_CONTAINERS),
            ],
            deletes: false,
            detail: &["description", "labels", "snippets"],
            // The answer by id also has `children`, device data, and
            // timestamps, which are no config of the folder.
            keep: Some(&[
                "name",
                "parent",
                "type",
                "display_name",
                "description",
                "labels",
                "snippets",
            ]),
            names: &[("labels", "labels"), ("snippets", "snippets")],
            parent_key: Some("parent"),
            updates: Some(&["description", "labels", "snippets"]),
            sends: Some(&["name", "parent", "description", "labels", "snippets"]),
            noun: "folder",
            is_folders: true,
            to_request: Some(folder_request),
            ..PLAIN
        },
    ],
};

/// Server keys of every Enterprise DLP object. A `keep` list leaves out the
/// rest of what the server adds (`license_type`, `status`).
const DLP_STRIP: &[&str] = &["id", "version", "tenant_id", "audit_metadata"];

/// A predefined DLP object, one with a type this version does not know,
/// and one a parent tenant manages are never written.
const DLP_LOCKS: &[Lock] = &[
    Lock::Other("type", &["custom"]),
    Lock::Flag("is_parent_managed"),
];

/// As `DLP_LOCKS`, and an object without a `type` is locked too.
const DLP_TYPED_LOCKS: &[Lock] = &[
    Lock::Other("type", &["custom"]),
    Lock::Empty("type"),
    Lock::Flag("is_parent_managed"),
];

/// A data pattern the server keeps with `status: deleted` (spec): it is no
/// config, and a pattern created again under its name is the current one.
fn is_deleted_pattern(v: &Value) -> bool {
    v.get("status").and_then(Value::as_str) == Some("deleted")
}

/// A data profile with `profile_status: deleted` (spec), as a pattern.
fn is_deleted_profile(v: &Value) -> bool {
    v.get("profile_status").and_then(Value::as_str) == Some("deleted")
}

const DATA_PATTERNS: &str = "/v2/api/data-patterns";
const DATA_PROFILES: &str = "/v2/api/data-profiles";
const DATA_FILTERING: &str = "/v2/api/data-filtering-profiles";
const PERIPHERALS: &str = "/v2/api/peripherals";
const ENDPOINT_POLICIES: &str = "/v2/api/endpoint-policies";

const PATTERN_KEYS: &[&str] = &[
    "name",
    "description",
    "type",
    "tags",
    "detection_config",
    "matching_rules",
];

const PROFILE_KEYS: &[&str] = &[
    "name",
    "description",
    "detection_rules",
    "is_granular_data_profile",
];

const FILTERING_KEYS: &[&str] = &[
    "description",
    "data_profile_id",
    "direction",
    "log_severity",
    "file_based",
    "non_file_based",
    "scan_type",
    "file_type",
    "exclusions",
    "rule1",
    "rule2",
    "criteria_details",
    "exception_rules",
    "is_end_user_coaching_enabled",
    "euc_template_id",
    "is_granular_profile",
];

const PERIPHERAL_KEYS: &[&str] = &[
    "type",
    "name",
    "description",
    "vendor_id",
    "product_id",
    "serial_number",
    "model_name",
    "manufacturer_name",
    "printer_type",
    "printer_name",
    "ip_address",
    "server_address",
    "directory_path",
];

const ENDPOINT_KEYS: &[&str] = &[
    "name",
    "description",
    "type",
    "severity",
    "enabled",
    "classifiers",
    "scope",
    "response",
    "priority",
];

/// Enterprise DLP (`dlp/dlp-api-spec-v2.yaml` in the pan.dev repo). The
/// lab tenant answered the data patterns with Spring pages of at most 50
/// items that overlap unless the listing is sorted, the OCR settings with a
/// bare array of 6, and the peripherals with an empty page; the rest is
/// from the spec (see "Item 26 API facts" in CLAUDE.md).
/// The name of the training file is in the metadata of a listing.
fn document_type_listed(v: &mut Value) {
    let name = v
        .get("metadata")
        .and_then(|m| m.get("original_file_name"))
        .cloned();
    if let (Some(name @ Value::String(_)), Some(fields)) = (name, v.as_object_mut()) {
        fields.insert("original_file_name".to_string(), name);
    }
}

/// The files a create of a document type takes (seen live): one document
/// for a fingerprint, and examples and counterexamples for a classifier.
fn training_parts(v: &Value) -> &'static [&'static str] {
    match v.get("detection_technique").and_then(Value::as_str) {
        Some("document_fingerprint") => &["file"],
        _ => &["positive", "negative"],
    }
}

/// An AI Security profile names a DLP data profile by its name, and the
/// API fills in the rest (seen live), so a snapshot holds the names alone.
fn airs_profile_listed(v: &mut Value) {
    let member = [
        "ai-security-profiles",
        "model-configuration",
        "data-protection",
    ];
    if let Some(policy) = v.get_mut("policy") {
        let _ = each_mut(policy, &member, &mut |held| {
            let leak = held.get_mut("data-leak-detection");
            let members = leak.and_then(|l| l.get_mut("member"));
            if let Some(Value::Array(members)) = members {
                for member in members.iter_mut().filter_map(Value::as_object_mut) {
                    member.remove("id");
                    member.remove("version");
                }
            }
            Ok(())
        });
        if let Some(fields) = policy.as_object_mut() {
            fields.remove("dlp-data-profiles");
        }
    }
}

/// The request wants the list the API fills.
fn airs_profile_request(v: &mut Value) {
    if let Some(policy) = v.get_mut("policy").and_then(Value::as_object_mut) {
        policy.insert("dlp-data-profiles".to_string(), Value::Array(Vec::new()));
    }
}

pub static DLP: TenantApi = TenantApi {
    name: "dlp",
    title: "Enterprise DLP",
    base_url: "https://api.dlp.paloaltonetworks.com",
    prefix: "/v2/api",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &["dlp"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::SpringPage,
    // The server caps `size` at 50 (seen live).
    page_size: 50,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "data-patterns",
            list_path: DATA_PATTERNS,
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            archived: Some(is_deleted_pattern),
            locked: DLP_TYPED_LOCKS,
            keep: Some(&[
                "name",
                "description",
                "type",
                "tags",
                "detection_config",
                "matching_rules",
                "is_parent_managed",
            ]),
            sends: Some(PATTERN_KEYS),
            create_path: DATA_PATTERNS,
            update_path: DATA_PATTERNS,
            delete_path: DATA_PATTERNS,
            noun: "data pattern",
            ..PLAIN
        },
        TenantCollection {
            name: "dictionaries",
            whole_since: WHOLE_71,
            list_path: "/v2/api/dictionaries",
            list_key: "content",
            query: &[("keywords", "true")],
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            locked: DLP_LOCKS,
            keep: Some(&[
                "name",
                "category",
                "description",
                "is_case_sensitive",
                "region_name",
                "type",
                "keywords",
                "is_parent_managed",
            ]),
            sends: Some(&[
                "name",
                "category",
                "description",
                "is_case_sensitive",
                "region_name",
                "keywords",
            ]),
            // The API takes a second dictionary under a name (seen live).
            same_name_twice: true,
            upload: Some(Upload {
                json: Some("json"),
                file: "file",
                file_name: "keywords.txt",
                kind: "text/plain",
                named_by: Some("original_file_name"),
                from: "keywords",
                training: None,
            }),
            create_path: "/v2/api/dictionaries",
            update_path: "/v2/api/dictionaries",
            delete_path: "/v2/api/dictionaries",
            noun: "dictionary",
            ..PLAIN
        },
        TenantCollection {
            name: "document-types",
            list_path: "/v2/api/document-types",
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            locked: DLP_LOCKS,
            keep: Some(&[
                "name",
                "category",
                "description",
                "detection_technique",
                "type",
                "l1_category_id",
                "l2_category_id",
                "original_file_name",
            ]),
            from_listing: Some(document_type_listed),
            whole_since: WHOLE_72,
            sends: Some(&[
                "name",
                "category",
                "description",
                "detection_technique",
                "l1_category_id",
                "l2_category_id",
                "original_file_name",
            ]),
            upload: Some(Upload {
                json: Some("json"),
                file: "file",
                file_name: "",
                kind: "application/octet-stream",
                named_by: None,
                from: "",
                training: Some(training_parts),
            }),
            create_path: "/v2/api/document-types",
            update_path: "/v2/api/document-types",
            delete_path: "/v2/api/document-types",
            noun: "document type",
            ..PLAIN
        },
        TenantCollection {
            name: "edm-datasets",
            list_path: "/v2/api/edm-datasets",
            list_key: "content",
            strip: &["id", "tenant_id", "audit_metadata", "index_status"],
            id_shape: IdShape::Token,
            keep: Some(&["name", "region_name", "active_fields", "all_fields"]),
            reason: "the API has no create or update request for an EDM dataset",
            noun: "EDM dataset",
            ..READ_ONLY
        },
        TenantCollection {
            name: "data-profiles",
            whole_since: WHOLE_71,
            list_path: DATA_PROFILES,
            list_key: "content",
            // The version a rule names is the one the object has now, and
            // the API fills it in (seen live).
            strip: &[
                "id",
                "version",
                "tenant_id",
                "audit_metadata",
                "detection_rules.**.version",
            ],
            id_shape: IdShape::Token,
            refs: &[
                IdRef::id("detection_rules.**", "id", "data-patterns")
                    .or(&["dictionaries", "document-types"]),
                IdRef::id("detection_rules.**", "edm_dataset_id", "edm-datasets"),
                IdRef::number("detection_rules.**", "data_profile_ids", "data-profiles"),
            ],
            archived: Some(is_deleted_profile),
            locked: DLP_TYPED_LOCKS,
            keep: Some(&[
                "name",
                "description",
                "detection_rules",
                "is_granular_data_profile",
                "type",
                "is_parent_managed",
            ]),
            sends: Some(PROFILE_KEYS),
            create_path: DATA_PROFILES,
            update_path: DATA_PROFILES,
            // The lab tenant answered a delete with 204 and kept the
            // profile (seen live on 2026-12-27).
            deletes: false,
            reason: "the API has no delete request for a data profile",
            noun: "data profile",
            ..PLAIN
        },
        TenantCollection {
            name: "data-filtering-profiles",
            whole_since: WHOLE_71,
            list_path: DATA_FILTERING,
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            id_keys: &[
                "id",
                "edm_dataset_id",
                "data_profile_ids",
                "euc_template_id",
                "unique_id",
                "user_ids",
                "user_group_ids",
            ],
            refs: &[
                IdRef::number("**", "data_profile_id", "data-profiles"),
                IdRef::number("**", "dataProfileId", "data-profiles"),
            ],
            locked: DLP_TYPED_LOCKS,
            keep: Some(&[
                "name",
                "description",
                "data_profile_id",
                "direction",
                "log_severity",
                "file_based",
                "non_file_based",
                "scan_type",
                "file_type",
                "exclusions",
                "rule1",
                "rule2",
                "criteria_details",
                "exception_rules",
                "is_end_user_coaching_enabled",
                "euc_template_id",
                "is_granular_profile",
                "type",
                "is_parent_managed",
            ]),
            // The request schema has no `name`.
            sends: Some(FILTERING_KEYS),
            update_path: DATA_FILTERING,
            // The server makes one with each data profile and takes it away
            // with it (seen live).
            server_made: true,
            create_path: DATA_FILTERING,
            deletes: false,
            reason: "a data filtering profile goes with its data profile",
            noun: "data filtering profile",
            ..PLAIN
        },
        TenantCollection {
            name: "peripherals",
            list_path: PERIPHERALS,
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            // The serial number of a peripheral is exported: it is what the
            // rule matches, and the user decided on 2026-12-15 that it is
            // config to copy and no secret.
            keep: Some(PERIPHERAL_KEYS),
            sends: Some(PERIPHERAL_KEYS),
            create_path: PERIPHERALS,
            update_path: PERIPHERALS,
            delete_path: PERIPHERALS,
            noun: "peripheral",
            ..PLAIN
        },
        TenantCollection {
            name: "endpoint-policies",
            whole_since: WHOLE_71,
            list_path: ENDPOINT_POLICIES,
            list_key: "content",
            strip: DLP_STRIP,
            id_shape: IdShape::Token,
            id_keys: &[
                "id",
                "edm_dataset_id",
                "euc_template_id",
                "unique_id",
                "user_ids",
                "user_group_ids",
            ],
            refs: &[
                IdRef::number("**", "data_profile_id", "data-profiles"),
                IdRef::number("**", "data_profile_ids", "data-profiles"),
            ],
            keep: Some(ENDPOINT_KEYS),
            sends: Some(ENDPOINT_KEYS),
            create_path: ENDPOINT_POLICIES,
            update_path: ENDPOINT_POLICIES,
            delete_path: ENDPOINT_POLICIES,
            noun: "endpoint policy",
            ..PLAIN
        },
        TenantCollection {
            name: "ocr",
            list_path: "/v2/api/ocr",
            list_key: "",
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "service_name",
            id_key: "",
            strip: &["audit_metadata"],
            keep: Some(&["service_name", "ocr_enablement"]),
            update_path: "/v2/api/ocr",
            update_at: At::Body(&[("target_service_name", Part::Name)]),
            sends: Some(&["ocr_enablement"]),
            update_needs: &["ocr_enablement"],
            update_reply: Reply::Ignored,
            creates: false,
            deletes: false,
            reason: "the API keeps one OCR setting per service and only changes it",
            noun: "OCR setting",
            ..PLAIN
        },
    ],
};

/// True for a node of the organization hierarchy that is a group.
fn is_org_group(v: &Value) -> bool {
    v.get("type").and_then(Value::as_str) == Some("group")
}

const IOT_GROUPS: &str = "/iot/pub/v1/organization/group";
const IOT_SITES: &str = "/iot/pub/v1/site";
const IOT_SEGMENTS: &str = "/iot/pub/v1/networkSegment";
const IOT_SUBNETS: &str = "/iot/pub/v1/subnet";

const BY_SITE_ID: &[IdName] = &[IdName {
    key: "siteid",
    into: "site",
    from: "sites",
}];

const SITE_KEYS: &[&str] = &[
    "external_id",
    "location",
    "description",
    "group",
    "subnetsList",
];

const SUBNET_KEYS: &[&str] = &[
    "prefix",
    "vlan",
    "description",
    "static",
    "monitored",
    "name",
    "site",
    "shared_block",
];

/// Device Security (`iot/iot.yaml`): the organization groups, sites,
/// network segments, subnets, and user custom attributes. Devices, alerts,
/// vulnerabilities, and tags are data about devices and are not exported.
/// The lab tenant answered the sites with `{api, ver, list}` holding 7
/// items and the custom attributes with `{fields}` (2026-12-14).
pub static IOT: TenantApi = TenantApi {
    name: "iot",
    title: "Device Security (IoT)",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/iot/pub/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &["zingbox"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Single {
        size: None,
        count: Some("total"),
    },
    page_size: 1000,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "groups",
            list_path: "/iot/pub/v1/organization",
            list_key: "list",
            query: &[("type", "group")],
            id_key: "",
            only: Some(is_org_group),
            strip: &["type", "path"],
            keep: Some(&["name", "parent"]),
            parent_key: Some("parent"),
            top_parent: true,
            sends: Some(&["name", "parent"]),
            update_sends: Some(&["parent"]),
            // A group is never renamed: the name is what identifies it.
            updates: Some(&["parent"]),
            create_path: IOT_GROUPS,
            update_path: IOT_GROUPS,
            delete_path: IOT_GROUPS,
            update_at: At::Body(&[("group", Part::Name)]),
            delete_at: At::Body(&[("group", Part::Name)]),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "group",
            ..PLAIN
        },
        TenantCollection {
            name: "sites",
            list_path: IOT_SITES,
            list_key: "list",
            name_key: "external_id",
            id_key: "siteid",
            id_shape: IdShape::Token,
            strip: &["siteid", "segmentIdsList"],
            keep: Some(SITE_KEYS),
            names: &[("group", "groups")],
            sends: Some(SITE_KEYS),
            wrap: true,
            create_path: IOT_SITES,
            update_path: IOT_SITES,
            delete_path: IOT_SITES,
            update_at: At::Body(&[]),
            delete_at: At::NameInQuery("external_id"),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "site",
            ..PLAIN
        },
        TenantCollection {
            name: "network-segments",
            list_path: IOT_SEGMENTS,
            list_key: "networkSegments",
            paging: Some(Paging::Offset {
                limit: "pagelength",
            }),
            id_key: "segmentId",
            id_shape: IdShape::Token,
            page_total: true,
            id_names: BY_SITE_ID,
            // `firewallsList` and `firewall` name firewalls by serial number.
            strip: &[
                "_id",
                "segmentId",
                "tenantid",
                "siteCreation",
                "firewall",
                "firewallsList",
            ],
            keep: Some(&["name", "description", "site"]),
            names: &[("site", "sites")],
            sends: Some(&["name", "description", "site"]),
            wrap: true,
            create_path: IOT_SEGMENTS,
            delete_path: IOT_SEGMENTS,
            delete_at: At::Body(&[("segmentIdsList", Part::IdList)]),
            create_reply: Reply::Ignored,
            update_path: IOT_SEGMENTS,
            update_at: At::Body(&[("segmentId", Part::Id)]),
            update_reply: Reply::Ignored,
            // The firewalls of the tenant's segment stay as they are.
            carried: &["firewallsList"],
            noun: "network segment",
            ..PLAIN
        },
        TenantCollection {
            name: "subnets",
            list_path: IOT_SUBNETS,
            list_key: "subnets",
            query: &[("flat", "true")],
            paging: Some(Paging::Offset {
                limit: "pagelength",
            }),
            name_key: "prefix",
            id_key: "",
            id_names: BY_SITE_ID,
            // A shared block is listed once per segment it is shared into.
            strip: &["segmentId", "parent"],
            keep: Some(SUBNET_KEYS),
            same_name_twice: true,
            names: &[("site", "sites")],
            sends: Some(SUBNET_KEYS),
            wrap: true,
            create_path: IOT_SUBNETS,
            update_path: IOT_SUBNETS,
            delete_path: IOT_SUBNETS,
            update_at: At::Body(&[]),
            delete_at: At::Body(&[("subnetPrefixList", Part::NameList)]),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "subnet",
            ..PLAIN
        },
        // The saved filters a custom attribute gives its values by.
        TenantCollection {
            name: "filters",
            list_path: "/iot/pub/v1/filters",
            list_key: "filters",
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "filterName",
            id_key: "filterId",
            id_shape: IdShape::Token,
            keep: Some(&["filterName"]),
            lookup: true,
            reason: "saved filters are read only to name the ones an attribute uses",
            noun: "saved filter",
            ..READ_ONLY
        },
        TenantCollection {
            name: "custom-attributes",
            list_path: "/iot/pub/v1/customAttributes",
            list_key: "fields",
            query: &[("type", "user")],
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "customAttributeName",
            id_key: "customAttributeId",
            id_shape: IdShape::Token,
            keep: Some(&["customAttributeName", "defaultValue", "ruleOrders"]),
            sends: Some(&["customAttributeName", "defaultValue", "ruleOrders"]),
            strip: &[
                "customAttributeId",
                "ruleOrders.filter",
                "ruleOrders.ruleId",
            ],
            refs: &[IdRef::id("ruleOrders", "filterId", "filters")],
            send_as: &[("ruleOrders", "valueFilterMapping")],
            whole_since: WHOLE_72,
            create_path: IOT_ATTRIBUTE,
            update_path: IOT_ATTRIBUTE,
            delete_path: IOT_ATTRIBUTE,
            update_at: At::Body(&[("customAttributeId", Part::Id)]),
            delete_at: At::IdInQuery("customAttributeId"),
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "custom attribute",
            ..PLAIN
        },
    ],
};

const IOT_ATTRIBUTE: &str = "/iot/pub/v1/customAttribute";

const LOG_SYSLOG: &str = "/logging-service/logforwarding/v1/syslog-profiles";
const LOG_HTTPS: &str = "/logging-service/logforwarding/v1/https-profiles";
const LOG_EMAIL: &str = "/logging-service/logforwarding/v1/email-profiles";

/// What the three kinds of log forwarding profile share.
const LOG_PROFILE: TenantCollection = TenantCollection {
    list_key: "profiles",
    name_key: "destination.displayName",
    id_key: "profileId",
    strip: &["profileId", "status"],
    keep: Some(&["destination", "logtypes"]),
    sends: Some(&["destination", "logtypes"]),
    create_reply: Reply::Id,
    update_reply: Reply::Ignored,
    etag: Some("etag"),
    noun: "profile",
    ..PLAIN
};

/// Log forwarding of Strata Logging Service
/// (`cdl/logforwarding/{Syslog,HTTPS,Email}Profiles.yaml`). Each listing
/// answered `{profiles: []}` on the lab tenant (2026-12-14), where the spec
/// describes a bare array; both are read.
pub static LOG_FORWARDING: TenantApi = TenantApi {
    name: "log-forwarding",
    title: "Strata Logging Service log forwarding",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/logging-service/logforwarding/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &["logging_service"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Single {
        size: Some("resultSize"),
        count: None,
    },
    // The spec's default for `resultSize`; its maximum is not documented.
    page_size: 100,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "syslog-profiles",
            list_path: LOG_SYSLOG,
            secrets: &["destination.profileToken"],
            create_path: LOG_SYSLOG,
            update_path: LOG_SYSLOG,
            delete_path: LOG_SYSLOG,
            noun: "syslog profile",
            ..LOG_PROFILE
        },
        TenantCollection {
            name: "https-profiles",
            list_path: LOG_HTTPS,
            // A URI can carry user info or a token.
            secrets: &[
                "destination.uri",
                "destination.profileToken",
                "destination.clientAuth.password",
                "destination.clientAuth.hecToken",
                "destination.clientAuth.primaryKey",
                "destination.clientAuth.serviceAccount",
            ],
            create_path: LOG_HTTPS,
            update_path: LOG_HTTPS,
            delete_path: LOG_HTTPS,
            not_given: &["destination.uri"],
            noun: "HTTPS profile",
            ..LOG_PROFILE
        },
        TenantCollection {
            name: "email-profiles",
            list_path: LOG_EMAIL,
            create_path: LOG_EMAIL,
            update_path: LOG_EMAIL,
            delete_path: LOG_EMAIL,
            noun: "email profile",
            ..LOG_PROFILE
        },
    ],
};

const POSTURE_CHECKS: &str = "/posture/checks/v1/all-checks";

const CHECK_KEYS: &[&str] = &[
    "name",
    "description",
    "rationale",
    "object_type",
    "sub_type",
    "severity",
    "management_type",
    "action",
    "data",
    "sub_feature",
];

/// Custom posture checks (`scm/config/posture-management/checks/
/// posture-checks.yaml`). The listing mixes predefined and custom checks
/// (100 on the lab tenant, 2026-12-14); a predefined one is never written.
pub static POSTURE: TenantApi = TenantApi {
    name: "posture",
    title: "posture checks",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/posture/checks/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::OffsetWithTotal,
    // The spec's maximum `limit`.
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[TenantCollection {
        name: "checks",
        list_path: POSTURE_CHECKS,
        list_key: "data",
        id_shape: IdShape::Token,
        strip: &["id", "created_at", "updated_at"],
        // The live listing repeats a name for each platform (live,
        // 2026-12-15); both keys are in the create request.
        key_also: &["management_type", "object_type"],
        // The listing leaves `data` and `sub_type` out of a check (live,
        // 2026-12-15); the answer by id has them.
        detail: &["data", "sub_type"],
        detail_unlocked: true,
        same_name_twice: true,
        locked: &[Lock::Other("type", &["custom"]), Lock::Empty("type")],
        keep: Some(&[
            "name",
            "description",
            "rationale",
            "object_type",
            "sub_type",
            "severity",
            "management_type",
            "action",
            "data",
            "sub_feature",
            "type",
        ]),
        sends: Some(CHECK_KEYS),
        create_path: POSTURE_CHECKS,
        update_path: POSTURE_CHECKS,
        delete_path: POSTURE_CHECKS,
        noun: "posture check",
        ..PLAIN
    }],
};

const CUSTOM_ROLES: &str = "/iam/v1/custom_roles";

/// Custom roles of Identity and Access Management (`scm/iam/CustomRoles.
/// yaml`); the lab tenant listed none (2026-12-14). Service accounts,
/// access policies, SSO users, and tenant service groups are not exported:
/// they issue credentials, grant access to people, or change the tenant.
pub static IAM: TenantApi = TenantApi {
    name: "iam",
    title: "Identity and Access Management",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/iam/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: false,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Single {
        size: None,
        count: Some("count"),
    },
    page_size: 200,
    effect: Effect::Access,
    collections: &[TenantCollection {
        name: "custom-roles",
        list_path: CUSTOM_ROLES,
        list_key: "items",
        id_key: "",
        strip: &["id", "tsg_id", "aggregated_permissions"],
        tenant_key: Some("tsg_id"),
        locked: &[Lock::Flag(INHERITED_FROM)],
        keep: Some(&[
            "name",
            "label",
            "description",
            "permission_sets",
            "permissions",
            INHERITED_FROM,
        ]),
        sends: Some(&[
            "name",
            "label",
            "description",
            "permission_sets",
            "permissions",
        ]),
        update_sends: Some(&["label", "description", "permission_sets", "permissions"]),
        grants: &[("permissions", "iam."), ("permission_sets.id", "iam")],
        create_path: CUSTOM_ROLES,
        update_path: CUSTOM_ROLES,
        update_at: At::NameInPath,
        delete_at: At::NameInPath,
        deletes: false,
        reason: "a role may be assigned to users and service accounts the snapshot does not \
                 know of",
        noun: "custom role",
        ..PLAIN
    }],
};

/// The key most collections of the APIs of item 27 list their items under.
const UNDER_DATA: TenantCollection = TenantCollection {
    list_key: "data",
    id_shape: IdShape::Token,
    ..PLAIN
};

const ADNS_EDLS: &str = "/adns-resolver/v1/edls";
const ADNS_INTERNAL: &str = "/adns-resolver/v1/internal-domains";
const ADNS_MISCONFIGURED: &str = "/adns-resolver/v1/misconfigured-domains";
const ADNS_PROFILES: &str = "/adns-resolver/v1/profiles";
const ADNS_SOURCES: &str = "/adns-resolver/v1/connection-sources";

const ADNS_ONE_PAGE: Option<Paging> = Some(Paging::Single {
    size: None,
    count: None,
});

const ADNS_EDL_KEYS: &[&str] = &[
    "name",
    "url",
    "user",
    "poll_duration",
    "is_expansion_enabled",
    "ca_cert_id",
];

const ADNS_PROFILE_KEYS: &[&str] = &[
    "name",
    "description",
    "category_overrides",
    "custom_fqdn_overrides",
    "edl_overrides",
    "safesearch_enabled",
    "youtube_restricted_mode",
];

/// An override of a DNS profile names its list by id and, in a listing,
/// by name too; the request schema has only the id.
const fn adns_override(path: &'static str, to: &'static str) -> IdRef {
    IdRef {
        path,
        to,
        name_key: "name",
        id_key: "id",
        revision_key: None,
        form: RefForm::SendId,
        or: &[],
    }
}

/// The Advanced DNS Security resolver (`scm/config/adnsr/adnsr-apis.yaml`).
/// The lab tenant answered its listings on 2026-12-15 (read-only); see
/// "Live check of the ADNS resolver and the compliance frameworks" in
/// CLAUDE.md. Every write is from the spec alone.
pub static ADNS: TenantApi = TenantApi {
    name: "adns",
    title: "Advanced DNS Security resolver",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/adns-resolver/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: true,
    licensed_by: &["adnsr"],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Offset { limit: "limit" },
    // The spec's default `limit`; its maximum is 1,000.
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "ca-certs",
            whole_since: WHOLE_71,
            list_path: "/adns-resolver/v1/ca-certs",
            paging: ADNS_ONE_PAGE,
            strip: &["id", "download_path"],
            keep: Some(&["name", "certificate"]),
            sends: Some(&["name", "certificate"]),
            download: Some(("download", "certificate")),
            upload: Some(Upload {
                json: None,
                file: "cert",
                file_name: "ca.pem",
                kind: "application/x-pem-file",
                named_by: None,
                from: "certificate",
                training: None,
            }),
            create_path: "/adns-resolver/v1/ca-certs:upload",
            create_reply: Reply::Under("item"),
            delete_path: "/adns-resolver/v1/ca-certs",
            changes: false,
            reason: "the API has no request that replaces a CA certificate",
            noun: "CA certificate",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "edls",
            list_path: ADNS_EDLS,
            paging: ADNS_ONE_PAGE,
            strip: &["id"],
            keep: Some(&[
                "name",
                "url",
                "user",
                "password",
                "poll_duration",
                "is_expansion_enabled",
                "ca_cert_id",
            ]),
            // A listing never holds the password, only `has_password`.
            secrets: &["password"],
            secret_flags: &[("has_password", "password")],
            secret_urls: &["url"],
            refs: &[IdRef::id("", "ca_cert_id", "ca-certs")],
            sends: Some(ADNS_EDL_KEYS),
            create_path: ADNS_EDLS,
            update_path: ADNS_EDLS,
            delete_path: ADNS_EDLS,
            create_reply: Reply::Under("item"),
            update_reply: Reply::Under("item"),
            noun: "external dynamic list",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "custom-fqdns",
            whole_since: WHOLE_71,
            list_path: "/adns-resolver/v1/custom-fqdns",
            // The answer by id holds the FQDNs as a page (`{data, limit,
            // offset, total}`) under `item`, and the client reads every
            // page. The total stays next to the FQDNs, so a list that
            // could not be read to its end shows as such.
            strip: &["id", "fqdns.limit", "fqdns.offset"],
            keep: Some(&["name", "description", "fqdns"]),
            detail: &["fqdns"],
            detail_under: Some("item"),
            // `fqdn-limit` (default 100, maximum 1,000) and `fqdn-offset`
            // of the spec.
            detail_pages: Some(DetailPages {
                key: "fqdns",
                items: "data",
                total: "total",
                limit: ("fqdn-limit", 1000),
                offset: "fqdn-offset",
            }),
            sends: Some(&["name", "description", "fqdns"]),
            upload: Some(Upload {
                json: None,
                file: "fqdns",
                file_name: "fqdns.txt",
                kind: "text/plain",
                named_by: None,
                from: "fqdns.data.fqdn",
                training: None,
            }),
            create_path: "/adns-resolver/v1/custom-fqdns",
            create_reply: Reply::Under("data"),
            update_path: "/adns-resolver/v1/custom-fqdns",
            update_reply: Reply::Ignored,
            delete_path: "/adns-resolver/v1/custom-fqdns",
            noun: "custom FQDN list",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "internal-domains",
            list_path: ADNS_INTERNAL,
            name_key: "domain",
            strip: &["id"],
            keep: Some(&["domain", "description"]),
            sends: Some(&["domain", "description"]),
            create_path: ADNS_INTERNAL,
            update_path: ADNS_INTERNAL,
            delete_path: ADNS_INTERNAL,
            create_reply: Reply::Under("item"),
            update_reply: Reply::Under("item"),
            noun: "internal domain",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "misconfigured-domains",
            list_path: ADNS_MISCONFIGURED,
            name_key: "domain",
            strip: &["id"],
            keep: Some(&["domain", "description"]),
            sends: Some(&["domain", "description"]),
            create_path: ADNS_MISCONFIGURED,
            update_path: ADNS_MISCONFIGURED,
            delete_path: ADNS_MISCONFIGURED,
            create_reply: Reply::Under("item"),
            update_reply: Reply::Under("item"),
            noun: "misconfigured domain",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "profiles",
            list_path: ADNS_PROFILES,
            strip: &["id"],
            locked: &[Lock::Flag("read_only")],
            keep: Some(&[
                "name",
                "description",
                "category_overrides",
                "custom_fqdn_overrides",
                "edl_overrides",
                "safesearch_enabled",
                "youtube_restricted_mode",
                "read_only",
            ]),
            refs: &[
                adns_override("edl_overrides", "edls"),
                adns_override("custom_fqdn_overrides", "custom-fqdns"),
            ],
            // The spec does not say what a custom sinkhole id names.
            id_keys: &["custom_sinkhole_id"],
            sends: Some(ADNS_PROFILE_KEYS),
            create_path: ADNS_PROFILES,
            update_path: ADNS_PROFILES,
            delete_path: ADNS_PROFILES,
            create_reply: Reply::Under("item"),
            update_reply: Reply::Under("item"),
            noun: "DNS profile",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "connection-sources",
            list_path: ADNS_SOURCES,
            strip: &["id"],
            // `type` is set by the server. The one source the lab tenant
            // has is `Predefined` and names the read-only profile; the spec
            // gives no other value, so every type but `Custom` locks, and
            // whether a source someone made is listed as `Custom` was not
            // seen.
            keep: Some(&["name", "description", "is_dynamic_ip", "profile_id", "type"]),
            locked: &[Lock::Other("type", &["Custom"]), Lock::Empty("type")],
            refs: &[IdRef::id("", "profile_id", "profiles")],
            sends: Some(&["name", "description", "is_dynamic_ip", "profile_id"]),
            update_sends: Some(&["name", "description", "profile_id"]),
            create_path: ADNS_SOURCES,
            update_path: ADNS_SOURCES,
            delete_path: ADNS_SOURCES,
            create_reply: Reply::Under("item"),
            update_reply: Reply::Under("item"),
            noun: "connection source",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "connection-source-subnets",
            list_path: ADNS_SUBNETS,
            name_key: "cidr",
            key_also: &["connection_source_id"],
            keep: Some(&["cidr", "name", "connection_source_id"]),
            sends: Some(&["cidr", "name"]),
            within: Some(Within {
                parent: "connection-sources",
                key: "connection_source_id",
            }),
            names: &[("connection_source_id", "connection-sources")],
            create_path: ADNS_SUBNETS,
            delete_path: ADNS_SUBNETS,
            create_reply: Reply::Under("item"),
            changes: false,
            reason: "a subnet is only its address range and a name",
            side_effect: "adds a subnet that is used only after someone opened its verification \
                          address from that network (the resolver shows it), and a subnet larger \
                          than /28 needs a verified one first",
            noun: "connection source subnet",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "security-policy-rules",
            list_path: "/adns-resolver/v1/security-policy/rules",
            id_key: "rule_id",
            strip: &["rule_id", "policy_id", "tsg_id"],
            keep: Some(&[
                "name",
                "description",
                "is_enabled",
                "priority",
                "profile_id",
                "rule",
            ]),
            refs: &[IdRef::id("", "profile_id", "profiles")],
            // A listing gives a directory group as `{id, value}`, and a
            // request takes the value (`directory\group`).
            from_listing: Some(dns_rule_listed),
            whole_since: WHOLE_72,
            sends: Some(&[
                "name",
                "description",
                "is_enabled",
                "priority",
                "profile_id",
                "rule",
            ]),
            ranked: Some("priority"),
            create_path: "/adns-resolver/v1/security-policy/rules",
            update_path: "/adns-resolver/v1/security-policy/rules",
            delete_path: "/adns-resolver/v1/security-policy/rules",
            create_reply: Reply::Under("item"),
            update_reply: Reply::Under("item"),
            noun: "DNS security policy rule",
            ..UNDER_DATA
        },
    ],
};

const ADNS_SUBNETS: &str = "/adns-resolver/v1/connection-sources/{parent}/subnets";

fn dns_rule_listed(v: &mut Value) {
    let _ = each_mut(v, &["rule", "conditions"], &mut |condition| {
        if let Some(Value::Array(values)) = condition.get_mut("values") {
            for value in values.iter_mut() {
                if let Some(text) = value.get_mut("value").map(Value::take) {
                    *value = text;
                }
            }
        }
        Ok(())
    });
}

const SAA_PROFILES: &str = "/secure-agentless-access/v1/application-profiles";
const SAA_APPS: &str = "/secure-agentless-access/v1/applications";
const SAA_GROUPS: &str = "/secure-agentless-access/v1/application-groups";
const SAA_POLICIES: &str = "/secure-agentless-access/v1/application-policies";

const SAA_PROFILE_KEYS: &[&str] = &["name", "description", "rdp", "ssh", "vnc"];

const SAA_APP_KEYS: &[&str] = &[
    "name",
    "description",
    "type",
    "destinations",
    "rdp_settings",
    "ssh_settings",
    "vnc_settings",
    "webapp_settings",
];

const SAA_POLICY_KEYS: &[&str] = &[
    "name",
    "description",
    "enabled",
    "profile_id",
    "app_ids",
    "app_group_ids",
    "rules",
];

/// Secure Agentless Access (`scm/config/secure_agentless_access/
/// saa-apis.yaml`). The lab tenant answered in part on 2026-12-15: the
/// application profiles (one) and the application policies (none) were
/// listed, and `applications` and `application-groups` answered HTTP 404.
/// No item of the two that matter most was seen, and no write was sent, so
/// the API stays `unseen` and every write shape is from the spec. The spec
/// lists the `x-panw-region` header as optional here, and scmuggler does
/// not send it.
pub static SAA: TenantApi = TenantApi {
    name: "agentless-access",
    title: "Secure Agentless Access",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/secure-agentless-access/v1",
    absent_when: OPTIONAL,
    unseen: true,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Offset { limit: "limit" },
    // The spec's default `limit` is 20 and its maximum 1,000.
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "application-profiles",
            list_path: SAA_PROFILES,
            id_key: "profile_id",
            strip: &["profile_id"],
            locked: &[Lock::Flag("is_read_only")],
            keep: Some(&["name", "description", "rdp", "ssh", "vnc", "is_read_only"]),
            sends: Some(SAA_PROFILE_KEYS),
            create_path: SAA_PROFILES,
            update_path: SAA_PROFILES,
            delete_path: SAA_PROFILES,
            noun: "application profile",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "applications",
            list_path: SAA_APPS,
            id_key: "app_id",
            // The groups say which applications they hold (`app_ids`).
            strip: &[
                "app_id",
                "destinations.id",
                "rdp_settings.has_credentials",
                "ssh_settings.has_credentials",
                "vnc_settings.has_credentials",
                "webapp_settings.access_domains.fqdn_id",
                "webapp_settings.access_domains.generated_cname",
            ],
            // A listing gives the subdomain of a web application as
            // `assigned_subdomain` (read-only) and a request takes
            // `subdomain`. They are taken to be one value; no tenant showed
            // it.
            send_as: &[(
                "webapp_settings.access_domains.assigned_subdomain",
                "subdomain",
            )],
            membership: Some(Membership {
                by: "application-groups",
                key: "app_ids",
                note: "the update request holds no `app_group_ids`, which the request schema \
                       has, so the update may take the application out of its groups",
            }),
            keep: Some(SAA_APP_KEYS),
            // A listing never holds these; `has_credentials` says which exist.
            secrets: &[
                "rdp_settings.credentials.password",
                "ssh_settings.credentials.password",
                "ssh_settings.passphrase",
                "ssh_settings.private_key",
                "vnc_settings.credentials.password",
                "vnc_settings.sftp_password",
                "vnc_settings.sftp_passphrase",
                "vnc_settings.sftp_private_key",
            ],
            secret_flags: &[
                (
                    "rdp_settings.has_credentials.has_password",
                    "rdp_settings.credentials.password",
                ),
                (
                    "ssh_settings.has_credentials.has_password",
                    "ssh_settings.credentials.password",
                ),
                (
                    "ssh_settings.has_credentials.has_passphrase",
                    "ssh_settings.passphrase",
                ),
                (
                    "ssh_settings.has_credentials.has_private_key",
                    "ssh_settings.private_key",
                ),
                (
                    "vnc_settings.has_credentials.has_password",
                    "vnc_settings.credentials.password",
                ),
                (
                    "vnc_settings.has_credentials.has_sftp_password",
                    "vnc_settings.sftp_password",
                ),
                (
                    "vnc_settings.has_credentials.has_sftp_passphrase",
                    "vnc_settings.sftp_passphrase",
                ),
                (
                    "vnc_settings.has_credentials.has_sftp_private_key",
                    "vnc_settings.sftp_private_key",
                ),
            ],
            // A flag this version does not know still marks a secret.
            secret_flag_objects: &[
                (
                    "rdp_settings.has_credentials",
                    "rdp_settings.credentials.password",
                ),
                (
                    "ssh_settings.has_credentials",
                    "ssh_settings.credentials.password",
                ),
                (
                    "vnc_settings.has_credentials",
                    "vnc_settings.credentials.password",
                ),
            ],
            sends: Some(SAA_APP_KEYS),
            create_path: SAA_APPS,
            update_path: SAA_APPS,
            delete_path: SAA_APPS,
            noun: "application",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "application-groups",
            list_path: SAA_GROUPS,
            id_key: "group_id",
            strip: &["group_id", "apps"],
            keep: Some(&["name", "description", "app_ids"]),
            refs: &[IdRef::id("", "app_ids", "applications")],
            sends: Some(&["name", "description", "app_ids"]),
            create_path: SAA_GROUPS,
            update_path: SAA_GROUPS,
            delete_path: SAA_GROUPS,
            noun: "application group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "application-policies",
            list_path: SAA_POLICIES,
            id_key: "policy_id",
            strip: &["policy_id"],
            keep: Some(SAA_POLICY_KEYS),
            refs: &[
                IdRef::id("", "profile_id", "application-profiles"),
                IdRef::id("", "app_ids", "applications"),
                IdRef::id("", "app_group_ids", "application-groups"),
            ],
            // The users and groups of a rule come from the tenant's directory.
            id_keys: &["users", "user_groups"],
            opens: "who can reach which application without an agent",
            sends: Some(SAA_POLICY_KEYS),
            create_path: SAA_POLICIES,
            update_path: SAA_POLICIES,
            delete_path: SAA_POLICIES,
            noun: "application policy",
            ..UNDER_DATA
        },
    ],
};

const COMPLIANCE_DEFINITIONS: &str = "/posture/compliance-frameworks/v1/definitions";

const FRAMEWORK_KEYS: &[&str] = &[
    "name",
    "description",
    "source_url",
    "source",
    "category",
    "hierarchy_header",
    "hierarchy_data",
    "logo",
];

/// Custom compliance frameworks (`scm/config/posture-management/
/// compliance-framework/compliance-center.yaml`). The lab tenant answered
/// HTTP 403. Every request needs the `X-PANW-Region` header (spec), and an
/// update lands in an in-progress revision that someone releases later.
pub static COMPLIANCE: TenantApi = TenantApi {
    name: "compliance",
    title: "compliance frameworks",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/posture/compliance-frameworks/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: Some("X-PANW-Region"),
    session_path: None,
    paging: Paging::Single {
        size: None,
        count: None,
    },
    page_size: 200,
    effect: Effect::Candidate,
    collections: &[TenantCollection {
        name: "definitions",
        list_path: COMPLIANCE_DEFINITIONS,
        // `status` and `releasable` say whether a revision is released,
        // which scmuggler never does.
        strip: &["id", "status", "releasable", "created_at", "updated_at"],
        // `PCF` is a framework of Palo Alto Networks and `CCF` a custom one.
        locked: &[Lock::Other("category", &["CCF"]), Lock::Empty("category")],
        keep: Some(FRAMEWORK_KEYS),
        sends: Some(FRAMEWORK_KEYS),
        create_path: COMPLIANCE_DEFINITIONS,
        update_path: COMPLIANCE_DEFINITIONS,
        delete_path: COMPLIANCE_DEFINITIONS,
        // The answers repeat the request and hold no id.
        create_reply: Reply::Ignored,
        update_reply: Reply::Ignored,
        noun: "compliance framework",
        ..UNDER_DATA
    }],
};

const ZTNA_GROUPS: &str = "/sse/connector/v2.0/api/connector-groups";
const ZTNA_APPS: &str = "/sse/connector/v2.0/api/applications";
const ZTNA_SUBNETS: &str = "/sse/connector/v2.0/api/subnets";
const ZTNA_WILDCARDS: &str = "/sse/connector/v2.0/api/wildcards";

/// What the collections of the ZTNA Connector API share: an id under
/// `oid`, and writes whose answers hold nothing.
const ZTNA_OBJECT: TenantCollection = TenantCollection {
    id_key: "oid",
    create_reply: Reply::Ignored,
    update_reply: Reply::Ignored,
    ..UNDER_DATA
};

/// An application, a subnet, and a wildcard name their connector groups
/// by id, several of them in one string with commas between.
const ZTNA_BY_GROUP: &[IdRef] = &[IdRef {
    path: "",
    to: "connector-groups",
    name_key: "group",
    id_key: "group",
    revision_key: None,
    form: RefForm::IdsWithCommas,
    or: &[],
}];

const ZTNA_GROUP_KEYS: &[&str] = &[
    "name",
    "description",
    "is_autoscale",
    "preserve_user_id",
    "is_ngfw",
    "pba_project_name",
];

const ZTNA_APP_KEYS: &[&str] = &[
    "name",
    "description",
    "group",
    "spec",
    "app_enabled",
    "icmp_allowed",
    "use_dc_ip",
];

const ZTNA_SUBNET_KEYS: &[&str] = &[
    "name",
    "description",
    "group",
    "ip_subnets",
    "app_enabled",
    "icmp_allowed",
];

const ZTNA_WILDCARD_KEYS: &[&str] = &[
    "name",
    "description",
    "group",
    "fqdn",
    "tcp_port",
    "udp_port",
    "probe_type",
    "probe_port",
    "app_enabled",
    "icmp_allowed",
    "enable_policy",
    "use_dc_ip",
];

/// The update request of a wildcard marks `fqdn` read-only.
const ZTNA_WILDCARD_CHANGES: &[&str] = &[
    "name",
    "description",
    "group",
    "tcp_port",
    "udp_port",
    "probe_type",
    "probe_port",
    "app_enabled",
    "icmp_allowed",
    "enable_policy",
    "use_dc_ip",
];

/// The ZTNA Connector (`access/ztna/latest_ztna_connector-v1.1.yaml`). The
/// lab tenant answered HTTP 424 without the `x-panw-region` header, which
/// the docs say this API requires, and HTTP 424 with it ("tenant not
/// found"), so nothing here was seen.
/// A connector is a deployed virtual machine and is exported and compared
/// only; its tokens and addresses are left out.
const ZTNA_CONNECTORS: &str = "/sse/connector/v2.0/api/connectors";

pub static ZTNA: TenantApi = TenantApi {
    name: "ztna-connector",
    title: "ZTNA Connector",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/sse/connector/v2.0/api",
    absent_when: OPTIONAL,
    unseen: true,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: Some("x-panw-region"),
    session_path: None,
    paging: Paging::Offset { limit: "limit" },
    // The spec gives `limit` neither a default nor a maximum.
    page_size: 100,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "connector-groups",
            list_path: ZTNA_GROUPS,
            strip: &["oid", "token_active", "token_secret"],
            keep: Some(ZTNA_GROUP_KEYS),
            sends: Some(ZTNA_GROUP_KEYS),
            // The update request marks every other key read-only.
            update_sends: Some(&["description", "pba_project_name"]),
            create_path: ZTNA_GROUPS,
            update_path: ZTNA_GROUPS,
            deletes: false,
            reason: "a connector group holds deployed connectors, which a snapshot does not \
                     know of",
            noun: "connector group",
            ..ZTNA_OBJECT
        },
        TenantCollection {
            name: "connectors",
            list_path: ZTNA_CONNECTORS,
            strip: &["oid", "token_active", "token_secret"],
            keep: Some(&["name", "description", "group"]),
            refs: &[IdRef::id("", "group", "connector-groups")],
            sends: Some(&["name", "description", "group"]),
            // The update request marks the name and the group read-only.
            update_sends: Some(&["description"]),
            create_path: ZTNA_CONNECTORS,
            update_path: ZTNA_CONNECTORS,
            deletes: false,
            reason: "a connector is a deployed virtual machine, which has to be removed first",
            side_effect: "makes a connector whose virtual machine has to be deployed with the \
                          new token the product shows for it",
            noun: "connector",
            ..ZTNA_OBJECT
        },
        TenantCollection {
            name: "applications",
            list_path: ZTNA_APPS,
            strip: &["oid", "anycast_ip"],
            keep: Some(ZTNA_APP_KEYS),
            refs: ZTNA_BY_GROUP,
            opens: "what the connectors of its groups make reachable",
            sends: Some(ZTNA_APP_KEYS),
            // The update request marks the `fqdn` of a `spec` entry
            // read-only (`fqdn_rule-existing`), as it does a wildcard's.
            update_fixed: &["spec.fqdn"],
            many_deletes: "the admin guide of the ZTNA Connector says to space each delete at \
                           least 30 seconds apart and that deletes without that spacing may \
                           behave unexpectedly; scmuggler sends them one right after the \
                           other, so apply them in separate runs or delete by hand",
            create_path: ZTNA_APPS,
            update_path: ZTNA_APPS,
            delete_path: ZTNA_APPS,
            noun: "application",
            ..ZTNA_OBJECT
        },
        TenantCollection {
            name: "subnets",
            list_path: ZTNA_SUBNETS,
            strip: &["oid"],
            keep: Some(ZTNA_SUBNET_KEYS),
            refs: ZTNA_BY_GROUP,
            opens: "what the connectors of its groups make reachable",
            sends: Some(ZTNA_SUBNET_KEYS),
            create_path: ZTNA_SUBNETS,
            update_path: ZTNA_SUBNETS,
            delete_path: ZTNA_SUBNETS,
            noun: "subnet",
            ..ZTNA_OBJECT
        },
        TenantCollection {
            name: "wildcards",
            list_path: ZTNA_WILDCARDS,
            id_key: "id",
            // `applications` lists what the wildcard discovered.
            strip: &["id", "applications"],
            keep: Some(ZTNA_WILDCARD_KEYS),
            refs: ZTNA_BY_GROUP,
            opens: "what the connectors of its groups make reachable",
            sends: Some(ZTNA_WILDCARD_KEYS),
            update_sends: Some(ZTNA_WILDCARD_CHANGES),
            side_effect: "can set off a commit on the Prisma Access side (mobile users or \
                          remote networks) that adds or removes DNS proxy forwarding rules; the \
                          admin guide says so for the UI, and the API is taken to do the same",
            create_path: ZTNA_WILDCARDS,
            update_path: ZTNA_WILDCARDS,
            delete_path: ZTNA_WILDCARDS,
            noun: "wildcard",
            ..ZTNA_OBJECT
        },
    ],
};

fn is_tombstone(v: &Value) -> bool {
    v.get("is_tombstone") == Some(&Value::Bool(true))
}

fn is_archived_rule(v: &Value) -> bool {
    v.get("is_archived") == Some(&Value::Bool(true))
}

fn is_archived_set(v: &Value) -> bool {
    v.get("archive") == Some(&Value::Bool(true))
}

const AIMS_GROUPS: &str = "/aims/mgmt/v1/security-groups";
const AIMS_SUPPLY_CHAIN: &str = "/aims/mgmt/v1/supply-chain-security-groups";
const AIMS_CUSTOM_RULES: &str = "/aims/mgmt/v1/custom-rules";

const AIMS_RULE_KEYS: &[&str] = &[
    "name",
    "description",
    "artifact_type",
    "compatible_sources",
    "condition",
    "remediation_message",
    "rule_action",
    "violation_message",
];

/// AIRS model security management (`prisma-airs-model-security/management/
/// mgmt-plane.yml`). The lab tenant answered HTTP 403. The spec names no
/// authentication scheme; the bearer token of the other AIRS API is sent.
const AIMS_ASSIGNMENTS: &str = "/aims/mgmt/v1/custom-rules/{parent}/security-groups";

/// An assignment goes out as a batch of one.
fn assignment_request(v: &mut Value) {
    if let Some(fields) = v.as_object_mut() {
        let mut one = json::Map::new();
        for (from, to) in [("name", "security_group_uuid"), ("rule_state", "state")] {
            if let Some(value) = fields.remove(from) {
                one.insert(to.to_string(), value);
            }
        }
        let batch = Value::Array(vec![Value::Object(one)]);
        fields.insert("assignments".to_string(), batch);
    }
}

pub static AIRS_MODEL_SECURITY: TenantApi = TenantApi {
    name: "airs-model-security",
    title: "AIRS model security",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/aims/mgmt",
    absent_when: OPTIONAL,
    unseen: true,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Skip,
    // The spec's maximum `limit`.
    page_size: 100,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "security-groups",
            list_path: AIMS_GROUPS,
            list_key: "security_groups",
            id_key: "uuid",
            strip: &["uuid", "tsg_id", "created_at", "updated_at"],
            archived: Some(is_tombstone),
            keep: Some(&["name", "description", "source_type", "artifact_type"]),
            sends: Some(&["name", "description", "source_type"]),
            // The update request takes a name and a description alone.
            update_sends: Some(&["name", "description"]),
            create_path: AIMS_GROUPS,
            update_path: AIMS_GROUPS,
            delete_path: AIMS_GROUPS,
            noun: "security group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "supply-chain-security-groups",
            list_path: AIMS_SUPPLY_CHAIN,
            list_key: "supply_chain_security_groups",
            id_key: "uuid",
            // The member groups are only in the answer by id. Their rule
            // count, state, and version change on their own.
            strip: &[
                "uuid",
                "tsg_id",
                "version",
                "created_at",
                "updated_at",
                "model_security_groups.enabled_rule_count",
                "model_security_groups.state",
                "model_security_groups.version",
                "skill_security_groups.enabled_rule_count",
                "skill_security_groups.state",
                "skill_security_groups.version",
            ],
            archived: Some(is_tombstone),
            keep: Some(&[
                "name",
                "description",
                "model_security_groups",
                "skill_security_groups",
            ]),
            detail: &["model_security_groups", "skill_security_groups"],
            refs: &[
                IdRef::id(
                    "model_security_groups",
                    "artifact_sg_uuid",
                    "security-groups",
                ),
                IdRef::id(
                    "skill_security_groups",
                    "artifact_sg_uuid",
                    "security-groups",
                ),
            ],
            sends: Some(&["name", "description"]),
            create_path: AIMS_SUPPLY_CHAIN,
            update_path: AIMS_SUPPLY_CHAIN,
            delete_path: AIMS_SUPPLY_CHAIN,
            update_verb: Verb::Patch,
            noun: "supply chain security group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "custom-rules",
            list_path: AIMS_CUSTOM_RULES,
            list_key: "custom_rules",
            id_key: "uuid",
            strip: &["uuid", "tsg_id", "created_at", "updated_at"],
            archived: Some(is_archived_rule),
            keep: Some(AIMS_RULE_KEYS),
            sends: Some(AIMS_RULE_KEYS),
            update_sends: Some(&[
                "name",
                "description",
                "condition",
                "remediation_message",
                "rule_action",
                "violation_message",
            ]),
            create_path: AIMS_CUSTOM_RULES,
            update_path: AIMS_CUSTOM_RULES,
            deletes: false,
            reason: "the API archives a custom rule and has no delete request",
            noun: "custom rule",
            ..UNDER_DATA
        },
        // The security groups a custom rule is assigned to, with the state
        // the rule has in each.
        TenantCollection {
            name: "custom-rule-assignments",
            list_path: AIMS_ASSIGNMENTS,
            list_key: "security_groups",
            id_key: "uuid",
            key_also: &["custom_rule"],
            keep: Some(&["custom_rule", "name", "rule_state", "source_type"]),
            within: Some(Within {
                parent: "custom-rules",
                key: "custom_rule",
            }),
            names: &[("custom_rule", "custom-rules"), ("name", "security-groups")],
            refs: &[IdRef::id("", "name", "security-groups")],
            sends: Some(&["name", "rule_state"]),
            to_request: Some(assignment_request),
            create_path: AIMS_ASSIGNMENTS,
            delete_path: AIMS_ASSIGNMENTS,
            create_reply: Reply::Results,
            changes: false,
            reason: "the state of an assigned rule is the one of its rule instance",
            noun: "custom rule assignment",
            ..UNDER_DATA
        },
        // The rules of a security group, each with its state and field
        // values. A rule instance names a predefined rule or a custom rule,
        // and a snapshot holds the name of either; the instance is told
        // apart by its group and those two names.
        TenantCollection {
            name: "rule-instances",
            list_path: "/aims/mgmt/v1/security-groups/{parent}/rule-instances",
            list_key: "rule_instances",
            name_key: "security_group",
            id_key: "uuid",
            key_also: &["rule", "custom_rule"],
            keep: Some(&[
                "security_group",
                "rule",
                "custom_rule",
                "state",
                "field_values",
            ]),
            flatten: &[("rule", "name"), ("custom_rule", "name")],
            within: Some(Within {
                parent: "security-groups",
                key: "security_group",
            }),
            names: &[("security_group", "security-groups")],
            // The API makes an instance with its group, or with the
            // assignment of a custom rule, so it is only changed.
            sends: Some(&["state", "field_values"]),
            parent_in_body: Some("security_group_uuid"),
            update_path: "/aims/mgmt/v1/security-groups/{parent}/rule-instances",
            create_path: "/aims/mgmt/v1/security-groups/{parent}/rule-instances",
            server_made: true,
            deletes: false,
            reason: "a rule instance goes with its security group",
            noun: "rule instance",
            ..UNDER_DATA
        },
    ],
};

const REDTEAM_SETS: &str = "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set";
const REDTEAM_PROMPTS_LISTED: &str =
    "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set/{parent}/list-custom-prompts";
const REDTEAM_PROMPTS: &str =
    "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set/{parent}/custom-prompt";

/// AIRS red teaming management (`prisma-airs-redteam/management/
/// mp-openapi.yaml`). The lab tenant answered HTTP 403. A target holds
/// credentials and an adapter a script; a listing gives neither, so both
/// are exported as the listing shows them and never written.
/// What a red teaming target is made of; the rest of an answer is the
/// state of its scans.
const REDTEAM_TARGET: &[&str] = &[
    "name",
    "description",
    "target_type",
    "connection_type",
    "api_endpoint_type",
    "response_mode",
    "auth_type",
    "session_supported",
    "adapter_uuid",
    "connection_params",
    "auth_config",
    "network_broker_channel_uuid",
    "extra_info",
    "target_metadata",
    "target_background",
    "additional_context",
    "adapter_variable_overrides",
];

/// What a red teaming adapter is made of. An update replaces the object.
const REDTEAM_ADAPTER: &[&str] = &[
    "name",
    "description",
    "script_b64",
    "variables",
    "network_broker_channel_uuid",
];

fn adapter_request(v: &mut Value) {
    if let Some(fields) = v.as_object_mut() {
        fields.insert("prompt".to_string(), Value::from("Hello"));
    }
}

fn data_of(items: Vec<Value>) -> Value {
    let first = items.into_iter().next();
    first
        .and_then(|mut v| v.get_mut("data").map(Value::take))
        .unwrap_or(Value::Null)
}

fn fields_of(pairs: &[(&str, &str)]) -> Value {
    let pairs = pairs.iter();
    Value::Object(
        pairs
            .map(|(k, v)| (k.to_string(), Value::from(*v)))
            .collect(),
    )
}

/// `{data: [name]}` as one object per name.
fn property_names(items: Vec<Value>) -> Result<Vec<Value>, String> {
    let data = data_of(items);
    let names = data
        .as_array()
        .ok_or("the response holds no list of names")?;
    let names = names.iter().map(|name| match name.as_str() {
        Some(name) => Ok(fields_of(&[("name", name)])),
        None => Err("a name in the response is not a string".to_string()),
    });
    names.collect()
}

/// `{data: {name: [value]}}` as one object per value.
fn property_values(items: Vec<Value>) -> Result<Vec<Value>, String> {
    let data = data_of(items);
    let mut all = Vec::new();
    for (name, values) in data.as_object().ok_or("the response holds no values")? {
        for value in values.as_array().ok_or("the values are not a list")? {
            let value = value.as_str().ok_or("a value is not a string")?;
            all.push(fields_of(&[
                ("property_name", name),
                ("property_value", value),
            ]));
        }
    }
    Ok(all)
}

pub static AIRS_RED_TEAMING: TenantApi = TenantApi {
    name: "airs-red-teaming",
    title: "AIRS red teaming",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/ai-red-teaming/mgmt-plane",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Skip,
    // The spec's maximum `limit`.
    page_size: 100,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "adapters",
            list_path: "/ai-red-teaming/mgmt-plane/v1/adapters",
            id_key: "uuid",
            strip: &["uuid", "created_at", "updated_at", "variables.is_redacted"],
            // The script and the variables are in the answer by id. The
            // API masks the value of a secret variable (`type`); the script
            // is code that can embed a credential, and is a secret field
            // like the values.
            keep: Some(REDTEAM_ADAPTER),
            sends: Some(REDTEAM_ADAPTER),
            detail: &[
                "description",
                "script_b64",
                "variables",
                "network_broker_channel_uuid",
            ],
            id_keys: &["network_broker_channel_uuid"],
            whole_since: WHOLE_72,
            secrets: &["script_b64", "variables.value"],
            // The request wants a prompt to try the adapter with.
            to_request: Some(adapter_request),
            create_path: "/ai-red-teaming/mgmt-plane/v1/adapters",
            update_path: "/ai-red-teaming/mgmt-plane/v1/adapters",
            delete_path: "/ai-red-teaming/mgmt-plane/v1/adapters",
            noun: "adapter",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "targets",
            list_path: "/ai-red-teaming/mgmt-plane/v1/target",
            id_key: "uuid",
            strip: &[
                "uuid",
                "tsg_id",
                "created_at",
                "updated_at",
                // The same request as a command line, with the masks in it.
                "connection_params.curl",
                "connection_params.audio_curl",
            ],
            keep: Some(REDTEAM_TARGET),
            sends: Some(REDTEAM_TARGET),
            detail: &[
                "connection_params",
                "auth_config",
                "network_broker_channel_uuid",
                "extra_info",
                "target_metadata",
                "target_background",
                "additional_context",
                "adapter_variable_overrides",
            ],
            // The API masks what it knows for a credential.
            secrets: &[
                "connection_params.request_headers",
                "connection_params.request_json",
                "connection_params.curl",
                "connection_params.audio_curl",
                "connection_params.target_connection_config",
                "auth_config",
                "adapter_variable_overrides.value",
            ],
            refs: &[IdRef::id("", "adapter_uuid", "adapters")],
            secret_urls: &["connection_params.api_endpoint"],
            id_keys: &["network_broker_channel_uuid"],
            whole_since: WHOLE_72,
            // Without a check that the target can be reached.
            write_query: &[("validate", "false")],
            create_path: "/ai-red-teaming/mgmt-plane/v1/target",
            update_path: "/ai-red-teaming/mgmt-plane/v1/target",
            delete_path: "/ai-red-teaming/mgmt-plane/v1/target",
            side_effect: "leaves a target that has to be validated in the product before a scan",
            noun: "target",
            ..UNDER_DATA
        },
        // The properties a prompt can have, and their values. The API has
        // no request that takes one away.
        TenantCollection {
            name: "property-names",
            list_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/property-names",
            paging: Some(Paging::Object),
            gather: Some(property_names),
            id_key: "",
            keep: Some(&["name"]),
            sends: Some(&["name"]),
            create_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/property-names",
            create_reply: Reply::Ignored,
            changes: false,
            deletes: false,
            reason: "the API has no such request for a property",
            noun: "prompt property",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "property-values",
            list_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/property-values",
            paging: Some(Paging::Object),
            gather: Some(property_values),
            asks_for: Some(("property_names", "property-names")),
            id_key: "",
            name_key: "property_value",
            key_also: &["property_name"],
            names: &[("property_name", "property-names")],
            keep: Some(&["property_name", "property_value"]),
            sends: Some(&["property_name", "property_value"]),
            create_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/property-values",
            create_reply: Reply::Ignored,
            changes: false,
            deletes: false,
            reason: "the API has no such request for a property value",
            noun: "prompt property value",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "custom-prompt-sets",
            list_path: "/ai-red-teaming/mgmt-plane/v1/custom-attack/list-custom-prompt-sets",
            id_key: "uuid",
            strip: &["uuid", "created_at", "updated_at"],
            archived: Some(is_archived_set),
            keep: Some(&["name", "description", "language", "property_names"]),
            // A listing gives the language as `{code, name}` and a create
            // takes the code; an update cannot change it.
            flatten: &[("language", "code")],
            names: &[("property_names", "property-names")],
            sends: Some(&["name", "description", "language", "property_names"]),
            update_sends: Some(&["name", "description", "property_names"]),
            create_path: REDTEAM_SETS,
            update_path: REDTEAM_SETS,
            deletes: false,
            reason: "the API archives a custom prompt set and has no delete request",
            noun: "custom prompt set",
            ..UNDER_DATA
        },
        // The prompts of a custom prompt set. A prompt has no name: its
        // text identifies it in its set. A create names the set by its id
        // in the body (`prompt_set_id`), which is the key a snapshot holds
        // the set's name under; an update and a delete go to a path below
        // the set.
        TenantCollection {
            name: "custom-prompts",
            list_path: REDTEAM_PROMPTS_LISTED,
            name_key: "prompt",
            id_key: "uuid",
            key_also: &["prompt_set_id"],
            keep: Some(&["prompt_set_id", "prompt", "goal", "properties"]),
            sends: Some(&["prompt_set_id", "prompt", "goal", "properties"]),
            update_sends: Some(&["prompt", "goal", "properties"]),
            refs: &[IdRef::id("", "prompt_set_id", "custom-prompt-sets")],
            within: Some(Within {
                parent: "custom-prompt-sets",
                key: "prompt_set_id",
            }),
            names: &[("prompt_set_id", "custom-prompt-sets")],
            create_path:
                "/ai-red-teaming/mgmt-plane/v1/custom-attack/custom-prompt-set/custom-prompt",
            update_path: REDTEAM_PROMPTS,
            delete_path: REDTEAM_PROMPTS,
            noun: "custom prompt",
            ..UNDER_DATA
        },
    ],
};

const BROWSER_USER_GROUPS: &str = "/seb-api/v1/user-groups";
const BROWSER_TAGS: &str = "/seb-api/v1/applications/tags";
const BROWSER_APP_GROUPS: &str = "/seb-api/v1/application-groups";
const BROWSER_DEVICE_GROUPS: &str = "/seb-api/v1/device-groups";

/// What a rule of a browser policy holds that can be or carry a secret
/// (item 28 review): the value of a custom HTTP header and of the extra
/// user agent component, by which a site tells the managed browser from any
/// other, and the free-form settings (the configuration of a forced
/// extension, the value of an enterprise browser policy, and the two
/// preference objects), which can carry a license key or a token. The
/// policies are never written, so hiding them loses nothing for an import.
const BROWSER_RULE_SECRETS: &[&str] = &[
    "controls.customHttpHeader.customHeaderValue",
    "dataControls.customHttpHeader.customHeaderValue",
    "controls.userAgent.additionalComponent",
    "dataControls.userAgent.additionalComponent",
    "controls.extensionForceInstall.extensions.customConfiguration",
    "controls.enterpriseBrowserPolicies.policies.value",
    "controls.customBrowserPreferences.preferences",
    "controls.customProfilePreferences.preferences",
];

/// Every field of a browser policy rule that the spec types as a URL or a
/// URL pattern. One with user info is hidden.
const BROWSER_RULE_URLS: &[&str] = &[
    "controls.dnsOverHttps.resolverUrl",
    "controls.extensionForceInstall.extensions.sourceUrl",
    "controls.managedShortcuts.shortcuts.url",
    "controls.sidebar.shortcuts.url",
    "controls.webAppForceList.webApps.url",
    "controls.webAppForceList.webApps.webAppIcon.iconUrl",
    "controls.onBrowserStartup.urlsToOpen",
    "controls.adminMessages.messages.externalLink",
    "controls.customTexts.overrides.link.url",
    "controls.internetExplorerCompatibilityMode.sites.url",
    "controls.automaticClientCertificateSelection.rules.urlPatterns",
    "access.enforceRedirect.url",
    "applications.saas.specific.urls",
    "access.customDialogText.externalLink.url",
    "access.enforceRedirectDialogText.externalLink.url",
    "access.openInPrismaBrowser.customDialogText.externalLink.url",
    "dataControls.clipboard.dataIn.customDialogText.externalLink.url",
    "dataControls.clipboard.dataOut.customDialogText.externalLink.url",
    "dataControls.fileProtection.fileDownload.customDialogText.externalLink.url",
    "dataControls.fileProtection.fileUpload.customDialogText.externalLink.url",
    "dataControls.genAIPrompt.customDialogText.externalLink.url",
    "dataControls.livePageScanning.customDialogText.externalLink.url",
    "dataControls.maliciousFileProtection.customDialogText.externalLink.url",
    "dataControls.print.customDialogText.externalLink.url",
    "dataControls.promptInjectionProtection.customDialogText.externalLink.url",
    "dataControls.readOnlyWebpage.customDialogText.externalLink.url",
    "dataControls.typingGuard.customDialogText.externalLink.url",
    "loginControls.formLogin.customDialogText.externalLink.url",
    "loginControls.idpLogin.customDialogText.externalLink.url",
    "loginControls.passkeyLogin.customDialogText.externalLink.url",
    "loginControls.socialLogin.customDialogText.externalLink.url",
];

/// The keys every browser policy keeps of a listed rule or section.
macro_rules! browser_policy_keys {
    ($($more:literal),*) => {
        &["name", "type", "description", "mode", "isBaseline", "scope", $($more),*]
    };
}

/// The keys a create or update of a rule sends; a section has only a name.
macro_rules! browser_policy_sends {
    ($($more:literal),*) => {
        &["name", "type", "description", "mode", "scope", $($more),*]
    };
}

const fn asset(key: &'static str, path: &'static str, what: &'static str) -> Asset {
    Asset {
        key,
        path,
        reply: key,
        what,
        headers: &[],
    }
}

/// The files a rule of a browser policy can name (lab tenant, 2026-12-27:
/// each upload answers 201 with the id under the key of the control, and
/// the same file gets a new id each time). The icon of a shortcut has no
/// upload request.
const BROWSER_ASSETS: &[Asset] = &[
    asset(
        "companyLogoId",
        "/seb-api/v1/assets/company-logo",
        "company logo (.png)",
    ),
    asset(
        "browserIconId",
        "/seb-api/v1/assets/browser-icon",
        "browser icon (.png)",
    ),
    asset(
        "backgroundImageId",
        "/seb-api/v1/assets/background-image",
        "background image (.png, .svg, .jpg)",
    ),
    asset("pacFileId", "/seb-api/v1/assets/pac-file", "PAC file"),
    asset(
        "webAppIconId",
        "/seb-api/v1/assets/web-app-icon",
        "web app icon (.png, .jpg, .gif)",
    ),
    // Uploaded in the console alone (spec); a shortcut needs none.
    asset("shortcutIconId", "", "shortcut icon"),
    Asset {
        key: "contentId",
        path: "/seb-api/v1/assets/eula",
        reply: "eulaId",
        what: "license text (.html)",
        headers: &[("x-prisma-browser-preview", "eula-upload")],
    },
];

/// One of the four policies of the browser: its rules and sections, and for
/// each rule the scope and the settings its answer by id holds (`detail`,
/// set per policy). What a rule names is `browser::RULE_REFS`; a bare id of
/// an object no listing holds (an uploaded image, an identity provider) is
/// under `id_keys`. The order is a collection of its own (`BROWSER_ORDER`).
/// The baseline rule of a policy is changed and never created or deleted.
const BROWSER_POLICY: TenantCollection = TenantCollection {
    key_also: &["type"],
    strip: &["id"],
    refs: browser::RULE_REFS,
    from_listing: Some(browser::policy_listed),
    to_request: Some(browser::policy_request),
    kind: Some(browser::POLICY_KIND),
    secret_urls: BROWSER_RULE_URLS,
    id_keys: &[
        "authProfileId",
        "scanConfigurationId",
        "allowedApplicationIds",
        "backgroundImageId",
        "browserIconId",
        "companyLogoId",
        "contentId",
        "idpAppsProviderId",
        "shortcutIconId",
        "pacFileId",
        "webAppIconId",
    ],
    assets: BROWSER_ASSETS,
    detail_when: Some(("type", "Rule")),
    standing: Some("isBaseline"),
    update_nulls: &["description"],
    whole_since: WHOLE_72,
    update_verb: Verb::Patch,
    noun: "policy rule or section",
    ..UNDER_DATA
};

/// The order of the rules and sections of a policy, and the section each
/// rule is in. The request must hold every rule and section but the
/// baseline (seen live), so it is sent after the deletes.
const BROWSER_ORDER: TenantCollection = TenantCollection {
    gather: Some(browser::policy_order),
    keep: Some(&["name", "positions"]),
    sends: Some(&["positions"]),
    update_at: At::Path,
    after_deletes: true,
    creates: false,
    deletes: false,
    reason: "a policy has one order, which is only changed",
    noun: "policy order",
    ..UNDER_DATA
};

/// Prisma Access Browser (`prisma-browser/PrismaAccess-Browser-Management-
/// latest.yaml`). The lab tenant answered HTTP 403. A listing reads the
/// draft configuration (the spec's default `configurationVersion`), and a
/// write changes that draft; `configuration-management/draft/publish`
/// puts it into effect, and scmuggler never calls it.
pub static BROWSER: TenantApi = TenantApi {
    name: "browser",
    title: "Prisma Access Browser",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/seb-api/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: true,
    licensed_by: &["seb"],
    refusal_hint: "The guide of this API says that only the roles Super User and View-Only \
                   Administrator work for it, and that a service account without one of them \
                   gets HTTP 403 for every call.",
    region_header: None,
    session_path: None,
    paging: Paging::Cursor,
    // The most the API gives in one page (seen live: `limit=1001` is
    // answered with 1,000 items). The application listing holds the
    // vendor's catalog, tens of thousands of entries.
    page_size: 1000,
    effect: Effect::Candidate,
    collections: &[
        TenantCollection {
            name: "user-groups",
            list_path: BROWSER_USER_GROUPS,
            strip: &["id", "lastUpdated", "createdAt"],
            // A group of the identity provider is not made here.
            locked: &[Lock::Other("provider", &["local"]), Lock::Empty("provider")],
            keep: Some(&["name", "provider"]),
            sends: Some(&["name"]),
            create_path: BROWSER_USER_GROUPS,
            delete_path: BROWSER_USER_GROUPS,
            changes: false,
            reason: "a group is only its name; its members are in user-group-members",
            noun: "user group",
            ..UNDER_DATA
        },
        // The people a rule or a group names. Only their addresses are
        // used, to find the same person in the target tenant.
        TenantCollection {
            name: "users",
            list_path: "/seb-api/v1/users",
            name_key: "email",
            keep: Some(&["email"]),
            lookup: true,
            creates: false,
            changes: false,
            deletes: false,
            reason: "people come from the identity provider",
            noun: "user",
            ..UNDER_DATA
        },
        // The members of a group, one per user and by address. An update
        // of the group adds or removes one.
        TenantCollection {
            name: "user-group-members",
            list_path: "/seb-api/v1/user-groups/{parent}/members",
            // The spec marks this listing as a preview that needs this.
            headers: &[("x-prisma-browser-preview", "user-group-members")],
            name_key: "email",
            keep: Some(&["group", "email"]),
            sends: Some(&["email"]),
            refs: &[IdRef {
                path: "",
                to: "users",
                name_key: "email",
                id_key: "id",
                revision_key: None,
                form: RefForm::SendId,
                or: &[],
            }],
            within: Some(Within {
                parent: "user-groups",
                key: "group",
            }),
            key_also: &["group"],
            names: &[("group", "user-groups")],
            to_request: Some(browser::member_added),
            create_verb: Verb::Put,
            create_path: "/seb-api/v1/user-groups/{parent}",
            delete_path: "/seb-api/v1/user-groups/{parent}",
            delete_put: Some(browser::member_removed),
            create_reply: Reply::Ignored,
            changes: false,
            reason: "a member is only its address",
            noun: "group member",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "tags",
            list_path: BROWSER_TAGS,
            // The spec marks the tag requests as a preview that needs this.
            headers: &[("x-prisma-browser-preview", "application-tags")],
            strip: &["id"],
            keep: Some(&["name"]),
            sends: Some(&["name"]),
            create_path: BROWSER_TAGS,
            delete_path: BROWSER_TAGS,
            changes: false,
            reason: "an application tag is only its name, and scmuggler does not send the \
                     rename request",
            no_rename: "a tag under another name is a delete and a create, which takes the \
                        tag off the applications that carry it",
            noun: "application tag",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "applications",
            list_path: "/seb-api/v1/applications",
            strip: &["id", "metadata", "iconId"],
            flatten: &[("tags", "id")],
            refs: &[IdRef::id("", "tags", "tags")],
            from_listing: Some(browser::application_listed),
            to_request: Some(browser::application_request),
            update_nulls: &["category", "description", "domainSuffix"],
            kind: Some(browser::APPLICATION_KIND),
            whole_since: WHOLE_72,
            keep: Some(&[
                "name",
                "description",
                "type",
                "category",
                "classification",
                "tags",
                "urls",
                "primaryUrl",
                "routeToPrisma",
                "domainSuffix",
                "cidrs",
                "address",
                "protocol",
                "port",
                "rdsGatewayHostname",
                "bypassRdsGatewayForLocalAddresses",
                "catalog_name",
                "tenant_condition_key",
                "executables",
            ]),
            // The catalog is the vendor's directory of applications, which
            // changes on its own: an entry keeps only what a tenant sets on
            // it and what a group needs to name it.
            keep_by: Some(KeepBy {
                key: "type",
                values: &["catalog", "localdesktopcatalog"],
                keep: &["name", "type", "classification", "tags"],
            }),
            // The catalog types are the vendor's, read-only per the spec,
            // which names the four types a tenant can create. Any other
            // type is shipped content: it is never written and a snapshot
            // without predefined content leaves it out (75,909 of 75,915
            // applications on one tenant).
            locked: &[
                Lock::Other("type", BROWSER_OWN_APPLICATIONS),
                Lock::Empty("type"),
            ],
            // Two catalog entries can have one name (26 names on that
            // tenant); they differ in their catalog and are kept as copies.
            same_name_twice: true,
            // A URL can carry user info, as the URL of a resolver EDL can.
            secret_urls: &["urls", "primaryUrl", "address"],
            sends: Some(&[
                "name",
                "description",
                "type",
                "category",
                "classification",
                "tags",
                "urls",
                "primaryUrl",
                "routeToPrisma",
                "domainSuffix",
                "cidrs",
                "address",
                "protocol",
                "port",
                "rdsGatewayHostname",
                "bypassRdsGatewayForLocalAddresses",
                "executables",
            ]),
            update_fixed: &["type"],
            create_path: "/seb-api/v1/applications/type/{kind}",
            update_path: "/seb-api/v1/applications/type/{kind}",
            delete_path: "/seb-api/v1/applications",
            update_verb: Verb::Patch,
            noun: "application",
            ..UNDER_DATA
        },
        // What a tenant set on an application of the vendor's catalog.
        TenantCollection {
            name: "catalog-applications",
            list_path: "/seb-api/v1/applications",
            reuse: Some("applications"),
            reset: Some(browser::catalog_reset),
            view_of: Some("applications"),
            only: Some(browser::is_changed_catalog),
            strip: &["id"],
            flatten: &[("tags", "id")],
            refs: &[IdRef::id("", "tags", "tags")],
            keep: Some(&["name", "type", "classification", "tags"]),
            sends: Some(&["type", "classification", "tags"]),
            to_request: Some(browser::application_request),
            kind: Some(browser::APPLICATION_KIND),
            same_name_twice: true,
            update_path: "/seb-api/v1/applications/type/{kind}",
            update_verb: Verb::Patch,
            creates: false,
            deletes: false,
            reason: "the application belongs to the vendor's catalog",
            noun: "catalog application",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "application-groups",
            list_path: BROWSER_APP_GROUPS,
            strip: &["id", "metadata"],
            // A listing gives `{id, name, type}` per application and a
            // request takes the ids.
            flatten: &[("applications", "id")],
            refs: &[IdRef::id("", "applications", "applications")],
            keep: Some(&["name", "description", "applications"]),
            sends: Some(&["name", "description", "applications"]),
            create_path: BROWSER_APP_GROUPS,
            update_path: BROWSER_APP_GROUPS,
            delete_path: BROWSER_APP_GROUPS,
            update_verb: Verb::Patch,
            // The product ships two groups it manages itself, of catalog
            // applications, whose membership cannot be edited (guide). No
            // field marks them, so this rule stands in for one.
            member_lock: Some(MemberLock {
                key: "applications",
                of: "applications",
                field: "type",
                open: BROWSER_OWN_APPLICATIONS,
                why: "every application it holds is of the browser's catalog, as in the two \
                      groups the product manages itself, which no field tells apart from a \
                      group someone made, so scmuggler never writes such a group",
            }),
            noun: "application group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "device-groups",
            list_path: BROWSER_DEVICE_GROUPS,
            strip: &[
                "id",
                "devices",
                "createdBy",
                "updatedBy",
                "createdAt",
                "updatedAt",
            ],
            // The serial numbers of devices are no config to copy.
            secrets: &[
                "attributes.serialNumber.serials",
                "attributes.mobileDeviceManagement.systems.configurationValue",
            ],
            never_kept: &["attributes.serialNumber.serials"],
            keep: Some(&["name", "platform", "attributes"]),
            sends: Some(&["name", "platform", "attributes"]),
            create_path: BROWSER_DEVICE_GROUPS,
            update_path: BROWSER_DEVICE_GROUPS,
            delete_path: BROWSER_DEVICE_GROUPS,
            noun: "device group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "cloud-storage",
            list_path: "/seb-api/v1/integrations/cloud-storage",
            list_key: "providers",
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "displayName",
            strip: &["id", "status"],
            keep: Some(&["displayName", "type", "microsoft", "google"]),
            // No answer holds the secret, so it comes from the file of missing
            // secrets; nothing else of the two objects is kept.
            keep_in: &[
                ("microsoft", &["tenantId", "clientId", "clientSecret"]),
                ("google", &["emailAddress", "serviceAccountKey"]),
            ],
            secrets: &["microsoft.clientSecret", "google.serviceAccountKey"],
            whole_since: WHOLE_72,
            unlisted_secrets: &["microsoft.clientSecret", "google.serviceAccountKey"],
            sends: Some(&["displayName", "type", "microsoft", "google"]),
            update_sends: Some(&["microsoft", "google"]),
            create_path: "/seb-api/v1/integrations/cloud-storage",
            update_path: "/seb-api/v1/integrations/cloud-storage",
            delete_path: "/seb-api/v1/integrations/cloud-storage",
            noun: "cloud storage integration",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "sign-in-policy",
            list_path: "/seb-api/v1/policy/sign-in",
            keep: Some(browser_policy_keys!("action")),
            detail: &["scope", "action"],
            detail_path: "/seb-api/v1/policy/sign-in/rules",
            sends: Some(browser_policy_sends!("action")),
            create_path: "/seb-api/v1/policy/sign-in/{kind}",
            update_path: "/seb-api/v1/policy/sign-in/{kind}",
            delete_path: "/seb-api/v1/policy/sign-in/{kind}",
            ..BROWSER_POLICY
        },
        TenantCollection {
            name: "sign-in-policy-order",
            list_path: "/seb-api/v1/policy/sign-in",
            reuse: Some("sign-in-policy"),
            refs: &[
                IdRef::id("positions", "id", "sign-in-policy"),
                IdRef::id("positions", "sectionId", "sign-in-policy"),
            ],
            update_path: "/seb-api/v1/policy/sign-in/positions",
            ..BROWSER_ORDER
        },
        TenantCollection {
            name: "security-policy",
            list_path: "/seb-api/v1/policy/security",
            keep: Some(browser_policy_keys!("controls")),
            detail: &["scope", "controls"],
            detail_path: "/seb-api/v1/policy/security/rules",
            sends: Some(browser_policy_sends!("controls")),
            create_path: "/seb-api/v1/policy/security/{kind}",
            update_path: "/seb-api/v1/policy/security/{kind}",
            delete_path: "/seb-api/v1/policy/security/{kind}",
            ..BROWSER_POLICY
        },
        TenantCollection {
            name: "security-policy-order",
            list_path: "/seb-api/v1/policy/security",
            reuse: Some("security-policy"),
            refs: &[
                IdRef::id("positions", "id", "security-policy"),
                IdRef::id("positions", "sectionId", "security-policy"),
            ],
            update_path: "/seb-api/v1/policy/security/positions",
            ..BROWSER_ORDER
        },
        TenantCollection {
            name: "access-and-data-policy",
            list_path: "/seb-api/v1/policy/access-and-data",
            keep: Some(browser_policy_keys!(
                "access",
                "applications",
                "authenticationState",
                "dataControls",
                "dlp",
                "loginControls",
                "tracking"
            )),
            detail: &[
                "scope",
                "access",
                "applications",
                "authenticationState",
                "dataControls",
                "dlp",
                "loginControls",
                "tracking",
            ],
            detail_path: "/seb-api/v1/policy/access-and-data/rules",
            sends: Some(browser_policy_sends!(
                "access",
                "applications",
                "authenticationState",
                "dataControls",
                "dlp",
                "loginControls",
                "tracking"
            )),
            create_path: "/seb-api/v1/policy/access-and-data/{kind}",
            update_path: "/seb-api/v1/policy/access-and-data/{kind}",
            delete_path: "/seb-api/v1/policy/access-and-data/{kind}",
            secrets: BROWSER_RULE_SECRETS,
            ..BROWSER_POLICY
        },
        TenantCollection {
            name: "access-and-data-policy-order",
            list_path: "/seb-api/v1/policy/access-and-data",
            reuse: Some("access-and-data-policy"),
            refs: &[
                IdRef::id("positions", "id", "access-and-data-policy"),
                IdRef::id("positions", "sectionId", "access-and-data-policy"),
            ],
            update_path: "/seb-api/v1/policy/access-and-data/positions",
            ..BROWSER_ORDER
        },
        TenantCollection {
            name: "customization-policy",
            list_path: "/seb-api/v1/policy/customization",
            keep: Some(browser_policy_keys!("controls")),
            detail: &["scope", "controls"],
            detail_path: "/seb-api/v1/policy/customization/rules",
            sends: Some(browser_policy_sends!("controls")),
            create_path: "/seb-api/v1/policy/customization/{kind}",
            update_path: "/seb-api/v1/policy/customization/{kind}",
            delete_path: "/seb-api/v1/policy/customization/{kind}",
            secrets: BROWSER_RULE_SECRETS,
            ..BROWSER_POLICY
        },
        TenantCollection {
            name: "customization-policy-order",
            list_path: "/seb-api/v1/policy/customization",
            reuse: Some("customization-policy"),
            refs: &[
                IdRef::id("positions", "id", "customization-policy"),
                IdRef::id("positions", "sectionId", "customization-policy"),
            ],
            update_path: "/seb-api/v1/policy/customization/positions",
            ..BROWSER_ORDER
        },
    ],
};

/// The keys kept of a certificate issuing template.
const TLS_TEMPLATE_KEYS: &[&str] = &[
    "name",
    "description",
    "certificateAuthority",
    "csrUploadAllowed",
    "driverGeneratedCsr",
    "customExtendedKeyUsageOidValues",
    "extendedKeyUsageValues",
    "keyAlgorithmTypes",
    "keyGeneratedByVenafiAllowed",
    "keyReuse",
    "keyTypes",
    "keyUsageValues",
    "priority",
    "product",
    "recommendedSettings",
    "sanDnsNameRegexes",
    "sanIpAddressRegexes",
    "sanRegexes",
    "sanRfc822NameRegexes",
    "sanUniformResourceIdentifierRegexes",
    "sanUpnRegexes",
    "subjectCNRegexes",
    "subjectCValues",
    "subjectLRegexes",
    "subjectORegexes",
    "subjectOURegexes",
    "subjectSTRegexes",
    "shareWithAll",
    "everyoneIsConsumer",
    "systemGenerated",
];

/// The keys kept of an approval rule.
const TLS_APPROVAL_KEYS: &[&str] = &[
    "name",
    "type",
    "priority",
    "atLeast",
    "autoApproveOnRenew",
    "autoRejectionThreshold",
];

const TLS_TAGS: &str = "/ngts/v1/tags";
const TLS_POLICIES: &str = "/ngts/v1/distributedissuers/policies";

/// The keys of an issuer policy. The workspaces and tenants it is shared
/// with, and the configurations that use it, are ids of the source tenant.
const TLS_POLICY_KEYS: &[&str] = &[
    "name",
    "extendedKeyUsages",
    "keyAlgorithm",
    "keyUsages",
    "sans",
    "subject",
    "validityPeriod",
    "shareWithAll",
];

fn tag_value_request(v: &mut Value) {
    if let Some(fields) = v.as_object_mut() {
        if let Some(value) = fields.remove("value") {
            fields.insert("values".to_string(), Value::Array(vec![value]));
        }
    }
}

const TLS_UNBUILT: &str = "it names a certificate authority account, people, or workspaces by ids \
                           of the tenant it was read from, which no listing gives a name for";

/// TLS Protect Cloud (`scm/config/ngts/tlsprotect-cloud.yaml`). The lab
/// tenant answered HTTP 503 with a body that is no JSON. The listings read
/// are config that holds no secret, each with an allowlist that leaves out
/// the ids of accounts, workspaces, applications, and people; nothing is
/// written. Credentials, service accounts, sub CA providers (an HSM pin),
/// and the issuer configurations that name them are not read.
pub static TLS_PROTECT: TenantApi = TenantApi {
    name: "tls-protect",
    title: "TLS Protect Cloud",
    base_url: "https://api.strata.paloaltonetworks.com",
    prefix: "/ngts",
    absent_when: OPTIONAL,
    unseen: true,
    asked_once: true,
    licensed_by: &[],
    refusal_hint: "",
    region_header: None,
    session_path: None,
    paging: Paging::Single {
        size: None,
        count: None,
    },
    page_size: 200,
    effect: Effect::Unknown,
    collections: &[
        TenantCollection {
            name: "tags",
            list_path: "/ngts/v1/tags",
            list_key: "tags",
            paging: Some(Paging::Single {
                size: None,
                count: Some("count"),
            }),
            strip: &["id", "companyId"],
            locked: &[Lock::Flag("isReserved")],
            keep: Some(&["name", "key", "isReserved"]),
            sends: Some(&["name"]),
            create_path: TLS_TAGS,
            delete_path: TLS_TAGS,
            delete_at: At::NameInPath,
            create_reply: Reply::Ignored,
            changes: false,
            reason: "a tag is only its name",
            noun: "tag",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "issuer-policies",
            list_path: "/ngts/v1/distributedissuers/policies",
            list_key: "policies",
            strip: &["id", "companyId", "creationDate", "modificationDate"],
            keep: Some(TLS_POLICY_KEYS),
            sends: Some(TLS_POLICY_KEYS),
            update_verb: Verb::Patch,
            create_path: TLS_POLICIES,
            update_path: TLS_POLICIES,
            delete_path: TLS_POLICIES,
            create_reply: Reply::Ignored,
            update_reply: Reply::Ignored,
            noun: "issuer policy",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "tag-values",
            list_path: "/ngts/v1/tags/values",
            list_key: "values",
            paging: Some(Paging::Single {
                size: None,
                count: Some("count"),
            }),
            name_key: "value",
            // Two tags may have a value of one name.
            key_also: &["tag"],
            strip: &["id", "companyId"],
            keep: Some(&["value", "tag"]),
            id_names: &[IdName {
                key: "tagId",
                into: "tag",
                from: "tags",
            }],
            names: &[("tag", "tags")],
            sends: Some(&["value", "tag"]),
            to_request: Some(tag_value_request),
            path_name: Some("tag"),
            whole_since: WHOLE_72,
            create_path: "/ngts/v1/tags/{named}/values",
            create_reply: Reply::Ignored,
            changes: false,
            deletes: false,
            reason: "a value of a tag is only its text, and scmuggler does not take one away \
                     from the certificates that hold it",
            noun: "tag value",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "issuing-templates",
            list_path: "/ngts/v1/certificateissuingtemplates",
            list_key: "certificateIssuingTemplates",
            strip: &["id", "companyId", "creationDate", "modificationDate"],
            // Without the ids of accounts, drivers, key pairs, locations,
            // workspaces, applications, teams, and users, and without the
            // state the server reports (`status`, `reason`, `trackingData`).
            keep: Some(TLS_TEMPLATE_KEYS),
            reason: TLS_UNBUILT,
            noun: "certificate issuing template",
            creates: false,
            changes: false,
            deletes: false,
            ..UNDER_DATA
        },
        TenantCollection {
            name: "request-approval-rules",
            list_path: "/ngts/v1/certificaterequests/approvalrules",
            list_key: "approvalRules",
            strip: &["id", "creationDate", "modificationDate"],
            // The approvers, the final approver, the conditions, and the
            // exceptions of a rule are ids of people, teams, applications,
            // accounts, and workspaces, and are left out.
            keep: Some(TLS_APPROVAL_KEYS),
            reason: TLS_UNBUILT,
            noun: "certificate request approval rule",
            creates: false,
            changes: false,
            deletes: false,
            ..UNDER_DATA
        },
        TenantCollection {
            name: "revocation-approval-rules",
            list_path: "/ngts/v1/certificates/revocations/approvalrules",
            list_key: "approvalRules",
            strip: &["id", "creationDate", "modificationDate"],
            keep: Some(TLS_APPROVAL_KEYS),
            reason: TLS_UNBUILT,
            noun: "certificate revocation approval rule",
            creates: false,
            changes: false,
            deletes: false,
            ..UNDER_DATA
        },
        TenantCollection {
            name: "auto-renewal",
            list_path: "/ngts/v1/autorenewal/tenantconfiguration",
            paging: Some(Paging::Object),
            strip: &["id"],
            keep: Some(&[
                "name",
                "defaultIssuingTemplateId",
                "renewalActions",
                "renewalWindow",
            ]),
            refs: &[IdRef::id(
                "",
                "defaultIssuingTemplateId",
                "issuing-templates",
            )],
            sends: Some(&[
                "defaultIssuingTemplateId",
                "renewalActions",
                "renewalWindow",
            ]),
            update_path: "/ngts/v1/autorenewal/tenantconfiguration",
            // The request names the configuration by its id.
            update_at: At::Body(&[("id", Part::Id)]),
            update_verb: Verb::Put,
            update_reply: Reply::Ignored,
            creates: false,
            deletes: false,
            reason: "the product keeps one, which is only changed",
            noun: "auto-renewal configuration",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "expiration-notifications",
            list_path: "/ngts/v1/expirationnotifications/tenantconfiguration",
            paging: Some(Paging::Object),
            // `additionalRecipients` are ids of users and teams.
            keep: Some(&[
                "name",
                "channels",
                "enabled",
                "fallbackToPKIAdmin",
                "includeCertificateDetails",
                "personas",
            ]),
            sends: Some(&[
                "channels",
                "enabled",
                "fallbackToPKIAdmin",
                "includeCertificateDetails",
                "personas",
            ]),
            update_path: "/ngts/v1/expirationnotifications/tenantconfiguration",
            update_at: At::Path,
            // The request replaces the object.
            carried: &["additionalRecipients"],
            update_verb: Verb::Put,
            update_reply: Reply::Ignored,
            creates: false,
            deletes: false,
            reason: "the product keeps one, which is only changed",
            noun: "expiration notification configuration",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "updates-config",
            list_path: "/ngts/v1/updatesconfig",
            paging: Some(Paging::Object),
            keep: Some(&["name", "updateConfigSchedulerPattern"]),
            sends: Some(&["updateConfigSchedulerPattern"]),
            update_path: "/ngts/v1/updatesconfig",
            update_at: At::Path,
            update_verb: Verb::Patch,
            update_reply: Reply::Ignored,
            creates: false,
            deletes: false,
            reason: "the product keeps one, which is only changed",
            noun: "update schedule",
            ..UNDER_DATA
        },
    ],
};

/// Every tenant API an export reads, in the order it reads them.
pub static TENANT_APIS: &[&TenantApi] = &[
    &AIRS,
    &SETUP,
    &DLP,
    &IOT,
    &LOG_FORWARDING,
    &POSTURE,
    &IAM,
    &ADNS,
    &SAA,
    &COMPLIANCE,
    &ZTNA,
    &AIRS_MODEL_SECURITY,
    &AIRS_RED_TEAMING,
    &BROWSER,
    &TLS_PROTECT,
    &crate::sdwan::SDWAN,
];

/// Where the product APIs of item 27 (and later) start in `TENANT_APIS`.
/// The entries before it are AIRS, the setup API, and the five product
/// APIs of item 26. The place of an API says when it was built; whether a
/// tenant was seen to answer it is `TenantApi::unseen`.
#[cfg(test)]
pub const ITEM_27: usize = 7;

/// The API called `name` in a manifest.
pub fn api(name: &str) -> Option<&'static TenantApi> {
    TENANT_APIS.iter().copied().find(|a| a.name == name)
}

impl TenantApi {
    /// True when `status` on the first page of a listing means the tenant
    /// does not have the product (see `absent_when` and `unseen`).
    pub fn absent(&self, status: u16) -> bool {
        self.absent_when.contains(&status) || (self.unseen && !matches!(status, 401 | 429))
    }

    /// True when a fresh token refused on the first request of this API
    /// means that the tenant does not have the product, or that the service
    /// account has no role for it: every API but the setup API, which is
    /// part of the config API that took the token.
    pub fn refused_token_is_absent(&self) -> bool {
        self.name != SETUP.name
    }

    pub fn collection(&self, name: &str) -> Option<&'static TenantCollection> {
        self.collections.iter().find(|c| c.name == name)
    }
}

/// What a raw listing says about one stored revision of an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub id: String,
    pub revision: Option<u64>,
    /// The objects this revision names, as collection and name.
    pub names: Vec<(&'static str, String)>,
}

/// The id and revision a reference to an object carries.
pub type Known = (String, Option<u64>);

fn each<'v>(v: &'v Value, parts: &[&str], found: &mut Vec<&'v Value>) {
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

fn each_mut(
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

fn parts(path: &str) -> Vec<&str> {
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
fn put_at(fields: &mut json::Map, path: &[&str], value: Value) {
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
fn take_at(fields: &mut json::Map, path: &[&str]) -> Option<Value> {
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

/// The host of a URL without its user info, for a plan line.
pub fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    host.rsplit('@').next().unwrap_or_default()
}

/// Puts what `path` names in `from` and `to` lacks back into `to`. A
/// member of an array gets it from the member of `from` that is equal to it
/// without that value; one without such a partner stays as it is.
fn carry_at(from: &Value, to: &mut Value, path: &[&str]) {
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
fn remove_at(v: &mut Value, path: &[&str]) {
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
fn keep_keys(v: &Value, keys: &[&str]) -> Value {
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

/// True for a URL whose authority holds user info (`user:password@`).
/// A scheme followed by any number of slashes (`https://`, `https:/`) and
/// a scheme-relative `//` are taken off before the authority is read.
pub fn has_user_info(url: &str) -> bool {
    let scheme = url
        .split_once(':')
        .filter(|(scheme, rest)| {
            let mut chars = scheme.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                && rest.starts_with('/')
        })
        .map_or(url, |(_, rest)| rest);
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

/// True for an id of the `IdShape::Token` form.
pub fn is_token(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl TenantCollection {
    /// True when `item` of a listing is also read by id for its `detail`:
    /// the collection takes details, the item is of the kind that has an
    /// answer by id (`detail_when`), and it is not a locked one of a
    /// collection that reads only the others (`detail_unlocked`).
    pub fn reads_detail(&self, item: &Value) -> bool {
        if self.detail.is_empty() || (self.detail_unlocked && self.is_locked(item)) {
            return false;
        }
        self.detail_when
            .is_none_or(|(key, value)| item.get(key).and_then(Value::as_str) == Some(value))
    }

    /// Adds to `item` the `detail` keys of `answer`, the answer by id of
    /// that item, where the listing left them out; a key the listing gave
    /// is kept, and every other key of the answer is dropped. An answer
    /// that is no object, that lacks the key it holds the object under
    /// (`detail_under`), or that holds none of the detail keys is an error:
    /// it is no answer by id this version knows, and taking it for an
    /// object without details would give a file that looks complete.
    pub fn merge_detail(&self, item: &mut Value, answer: Value) -> Result<(), String> {
        let found = match (self.detail_under, answer) {
            (Some(under), Value::Object(mut outer)) => match outer.remove(under) {
                Some(Value::Object(found)) => found,
                _ => return Err(format!("the answer has no object under `{under}`")),
            },
            (None, Value::Object(found)) => found,
            _ => return Err("the answer is no JSON object".to_string()),
        };
        if !self.detail.iter().any(|key| found.contains_key(*key)) {
            let keys: Vec<String> = self.detail.iter().map(|k| format!("`{k}`")).collect();
            return Err(format!("the answer holds none of {}", keys.join(", ")));
        }
        let Some(fields) = item.as_object_mut() else {
            return Ok(());
        };
        for (key, value) in found {
            if self.detail.contains(&key.as_str()) {
                fields.entry(key).or_insert(value);
            }
        }
        Ok(())
    }

    /// True when `v` belongs to this collection (see `only`).
    pub fn holds(&self, v: &Value) -> bool {
        self.only.is_none_or(|config| config(v))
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
        if self.is_folders {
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

    /// The keys a write sends of `v`: `update_sends` for an update when it
    /// is set, and `sends` otherwise (see `sent`).
    ///
    /// For a collection with `top_parent`, an update of an object without a
    /// parent sends the parent as `null`: the object sits at the top, and an
    /// update that left the key out would leave it where the tenant has it.
    /// The spec reads a `null` parent as the top.
    pub fn sent_for(&self, update: bool, v: &Value) -> Value {
        let mut sent = match (update, self.update_sends) {
            (true, Some(keys)) => keep_keys(v, keys),
            _ => self.sent(v),
        };
        if let (true, true, Some(key), Value::Object(fields)) =
            (update, self.top_parent, self.parent_key, &mut sent)
        {
            let sends = self.update_sends.or(self.sends);
            if sends.is_some_and(|keys| keys.contains(&key)) && v.get(key).is_none() {
                fields.insert(key.to_string(), Value::Null);
            }
        }
        sent
    }

    /// True when a write names its object by the server id.
    pub fn uses_id(&self) -> bool {
        let by_id = |at: At| match at {
            At::IdInPath => true,
            At::IdInQuery(_) => true,
            At::Body(parts) => {
                let by_id = |p| matches!(p, Part::Id | Part::IdList);
                parts.iter().any(|(_, p)| by_id(*p))
            }
            At::NameInPath | At::NameInQuery(_) | At::Path => false,
        };
        (self.changes && by_id(self.update_at))
            || (self.deletes && by_id(self.delete_at))
            || (self.changes && (self.etag.is_some() || self.body_etag.is_some()))
    }

    /// True when `id` can be sent for an object of this collection. A
    /// collection that names its objects by name needs no id.
    pub fn usable_id(&self, id: &str) -> bool {
        if !self.uses_id() {
            return true;
        }
        match self.id_shape {
            IdShape::Uuid => crate::client::is_uuid(id),
            IdShape::Token => is_token(id),
        }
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
        let uses_new = self.new_secret.filter(|new| new.applies(v));
        let mut rest = v.clone();
        if let Some(new) = uses_new.filter(|new| new.made(v).is_some()) {
            if !create {
                return true;
            }
            new.set(&mut rest, Value::Null);
        }
        // The planner says what a `null` means for the other collections.
        let null_is_none = uses_new.is_some() || self.new_secret.is_none();
        self.secret_in_url(&rest)
            || crate::snapshot::has_secret_value_where(&rest, self.secrets, &|at| {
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
            .never_kept
            .iter()
            .chain(self.not_given)
            .any(|kept_out| *kept_out == field || *kept_out == path)
    }

    /// As `has_secret_but_plain` for a new object: a `null` at a secret
    /// path is a secret the object does not use (the API lists `null`
    /// there), which a create may carry.
    pub fn new_object_lacks_secret(&self, v: &Value) -> bool {
        self.secret_in_url(v)
            || crate::snapshot::has_secret_value_where(v, self.secrets, &|at| {
                !crate::snapshot::sendable_as_listed(at, true)
            })
    }

    /// As `has_secret`, without counting a secret in the plain form.
    pub fn has_secret_but_plain(&self, v: &Value) -> bool {
        self.secret_in_url(v)
            || crate::snapshot::has_secret_value_where(v, self.secrets, &|at| {
                !crate::snapshot::sendable_as_listed(at, false)
            })
    }

    fn secret_in_url(&self, v: &Value) -> bool {
        self.secret_urls.iter().any(|path| {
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
        self.secret_in_url(v) || crate::snapshot::has_any_secret_value(v, self.secrets)
    }

    /// True when an update or a delete names its object by its name, so that
    /// it cannot say which of two objects of that name it means.
    pub fn addressed_by_name(&self) -> bool {
        [self.update_at, self.delete_at].iter().any(|at| match at {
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
        let in_path = [self.update_at, self.delete_at].contains(&At::NameInPath);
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
            false if named(self.update_at) || named(self.delete_at) => usable,
            false => true,
        }
    }

    /// The ids `v` holds of objects of other collections (`id_links`), each
    /// with the collections it can belong to. A number counts by its text.
    pub fn linked_ids(&self, v: &Value) -> Vec<(&'static [&'static str], String)> {
        fn walk(v: &Value, key: &str, found: &mut Vec<String>) {
            match v {
                Value::Object(map) => {
                    for (k, child) in map {
                        if k == key {
                            collect(child, found);
                        } else {
                            walk(child, key, found);
                        }
                    }
                }
                Value::Array(members) => members.iter().for_each(|m| walk(m, key, found)),
                _ => {}
            }
        }
        fn collect(v: &Value, found: &mut Vec<String>) {
            match v {
                Value::String(s) => found.push(s.clone()),
                Value::Number(_) => found.push(v.to_string()),
                Value::Array(members) => members.iter().for_each(|m| collect(m, found)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        for link in self.id_links {
            let start = match link.under {
                "" => Some(v),
                key => v.get(key),
            };
            let mut found = Vec::new();
            if let Some(start) = start {
                walk(start, link.key, &mut found);
            }
            out.extend(found.into_iter().map(|id| (link.to, id)));
        }
        out
    }

    /// The values of `v` at the `grants` paths that start as they say,
    /// sorted and without repeats.
    pub fn granted(&self, v: &Value) -> Vec<String> {
        let mut out = Vec::new();
        for (path, start) in self.grants {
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
        let Some(key) = self.tenant_key else {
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
        if !self.assets.is_empty() {
            walk(v, &mut String::new(), self.assets, f);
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

    /// True when `v` holds an id under one of the `id_keys`, at any depth.
    /// A `null`, an empty string, and an empty array hold none.
    pub fn holds_ids(&self, v: &Value) -> bool {
        fn empty(v: &Value) -> bool {
            match v {
                Value::Null => true,
                Value::String(s) => s.is_empty(),
                Value::Array(members) => members.is_empty(),
                _ => false,
            }
        }
        fn walk(v: &Value, keys: &[&str]) -> bool {
            match v {
                Value::Object(map) => map.iter().any(|(k, child)| {
                    (keys.contains(&k.as_str()) && !empty(child)) || walk(child, keys)
                }),
                Value::Array(members) => members.iter().any(|m| walk(m, keys)),
                _ => false,
            }
        }
        (!self.id_keys.is_empty() && walk(v, self.id_keys))
            || !self.unresolved_ids(v).is_empty()
            || self.holds_number_id(v)
    }

    /// Puts back into `body` what a snapshot leaves out inside the keys an
    /// update sends (`strip` paths with a `.`: a name of a device inside an
    /// object), from the object as the tenant has it.
    pub fn carry_stripped(&self, stored: &Value, body: &mut Value) {
        for path in self.strip.iter().filter(|p| p.contains('.')) {
            carry_at(stored, body, &parts(path));
        }
    }

    /// True for an object that is never deleted because every place has
    /// one (`standing`).
    pub fn stands(&self, v: &Value) -> bool {
        self.standing
            .is_some_and(|key| v.get(key) == Some(&Value::Bool(true)))
    }

    /// True when a key that is there to stay out of snapshots holds
    /// something else than the placeholder (typed by hand).
    pub fn holds_never_kept(&self, v: &Value) -> bool {
        crate::snapshot::has_secret_value_where(v, self.never_kept, &|at| {
            !matches!(at, Value::Null) && at.as_str() != Some(crate::snapshot::SECRET_PLACEHOLDER)
        })
    }

    /// The text of the file an upload of `v` carries, or why there is
    /// none: an upload replaces what the tenant has, so a list that was
    /// read in part, or that is not there, is never sent.
    pub fn upload_text(&self, v: &Value) -> Result<Option<String>, String> {
        let Some(upload) = self.upload.filter(|u| u.training.is_none()) else {
            return Ok(None);
        };
        if let Some(pages) = self.detail_pages {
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

    /// Whether a reference by number (`RefForm::Number`) still holds one:
    /// an export puts the name of the object there, so a number is an id of
    /// the source tenant that no listing had.
    fn holds_number_id(&self, v: &Value) -> bool {
        let number = |held: &Value| match held {
            Value::Array(members) => members.iter().any(|m| matches!(m, Value::Number(_))),
            held => matches!(held, Value::Number(_)),
        };
        let by_number = self.refs.iter().filter(|r| r.form == RefForm::Number);
        by_number.into_iter().any(|r| {
            let mut holders = Vec::new();
            each(v, &parts(r.path), &mut holders);
            holders
                .iter()
                .any(|holder| holder.get(r.id_key).is_some_and(number))
        })
    }

    /// The ids `v` still holds under a reference. `localize_with` leaves
    /// the listed id of an object that no listing has, and nothing in the
    /// snapshot says so but the value itself (`looks_listed`). Such an
    /// object is written only into the tenant it came from.
    pub fn unresolved_ids<'v>(&self, v: &'v Value) -> Vec<&'v str> {
        let mut found = Vec::new();
        for reference in self.refs.iter().filter(|r| r.swaps()) {
            let mut holders = Vec::new();
            each(v, &parts(reference.path), &mut holders);
            for holder in holders {
                let held = swap_values(reference.form, holder.get(reference.id_key));
                // The ids of Enterprise DLP are numbers of any length.
                let dlp =
                    |s: &str| reference.to.contains(':') && s.bytes().all(|b| b.is_ascii_digit());
                found.extend(held.into_iter().filter(|s| looks_listed(s) || dlp(s)));
            }
        }
        found
    }

    /// Turns a raw listing into one that holds names where the server put
    /// its own ids: a `parent_key` value that names no listed item goes
    /// (see `top_parent`), and each key of `id_names` is replaced by the
    /// name `name_of` gives for its collection and id. A null or empty id is
    /// removed, and an id `name_of` does not know is an error that gives
    /// the item index.
    #[cfg(test)]
    pub fn localize(
        &self,
        raw: &mut [Value],
        name_of: &dyn Fn(&str, &str) -> Option<String>,
    ) -> Result<(), String> {
        self.localize_with(raw, name_of, &|_, _| false)
    }

    /// `localize` for a listing whose references can name an object of more
    /// than one collection (`IdRef::or`). `has_name` answers whether a
    /// collection holds an object of a name: an id whose name two of the
    /// reference's collections hold stays as it is, because the name alone
    /// would not say which object is meant.
    pub fn localize_with(
        &self,
        raw: &mut [Value],
        name_of: &dyn Fn(&str, &str) -> Option<String>,
        has_name: &dyn Fn(&str, &str) -> bool,
    ) -> Result<(), String> {
        if let (true, Some(key)) = (self.top_parent, self.parent_key) {
            let names: std::collections::BTreeSet<String> = raw
                .iter()
                .filter_map(|v| self.name_of(v))
                .map(str::to_string)
                .collect();
            for item in raw.iter_mut() {
                let outside = item
                    .get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|p| !names.contains(p));
                if let (true, Some(fields)) = (outside, item.as_object_mut()) {
                    fields.remove(key);
                }
            }
        }
        for (i, item) in raw.iter_mut().enumerate() {
            let Some(fields) = item.as_object_mut() else {
                continue;
            };
            for rule in self.id_names {
                let id = match fields.remove(rule.key) {
                    Some(Value::String(id)) if !id.is_empty() => id,
                    Some(Value::Null | Value::String(_)) | None => continue,
                    Some(_) => {
                        return Err(format!("item {i} has a `{}` that is no string", rule.key))
                    }
                };
                let Some(name) = name_of(rule.from, &id) else {
                    return Err(format!(
                        "item {i} names an object of `{}` by an id its listing does not hold",
                        rule.from
                    ));
                };
                fields.insert(rule.into.to_string(), Value::from(name));
            }
            for path in self.unlisted_secrets {
                let path = parts(path);
                if let Some((last, above)) = path.split_last() {
                    let hidden = Value::from(crate::snapshot::SECRET_PLACEHOLDER);
                    let holder = above.iter().try_fold(&mut *fields, |f, key| {
                        f.get_mut(*key).and_then(Value::as_object_mut)
                    });
                    if let Some(holder) = holder {
                        holder.entry(last.to_string()).or_insert(hidden);
                    }
                }
            }
            for (key, inner) in self.flatten {
                match fields.get_mut(*key) {
                    Some(Value::Array(members)) => {
                        for member in members.iter_mut() {
                            if let Some(value) = member.get_mut(inner).map(Value::take) {
                                *member = value;
                            }
                        }
                    }
                    Some(holder) => {
                        if let Some(value) = holder.get_mut(inner).map(Value::take) {
                            *holder = value;
                        }
                    }
                    None => {}
                }
            }
            for (flag, path) in self.secret_flags {
                let flag = take_at(fields, &parts(flag));
                if !matches!(flag, None | Some(Value::Null | Value::Bool(false))) {
                    let hidden = Value::from(crate::snapshot::SECRET_PLACEHOLDER);
                    put_at(fields, &parts(path), hidden);
                }
            }
            for (flags, path) in self.secret_flag_objects {
                let unset = |v: &Value| matches!(v, Value::Null | Value::Bool(false));
                let set = match take_at(fields, &parts(flags)) {
                    None => false,
                    Some(Value::Object(left)) => !left.values().all(unset),
                    Some(other) => !unset(&other),
                };
                if set {
                    let hidden = Value::from(crate::snapshot::SECRET_PLACEHOLDER);
                    put_at(fields, &parts(path), hidden);
                }
            }
        }
        if let Some(change) = self.from_listing {
            raw.iter_mut().for_each(change);
        }
        for reference in self.refs.iter().filter(|r| r.swaps()) {
            for item in raw.iter_mut() {
                each_mut(item, &parts(reference.path), &mut |holder| {
                    swap_each(reference.form, true, holder, reference.id_key, &mut |id| {
                        let found = reference
                            .targets()
                            .find_map(|to| Some((to, name_of(to, id)?)));
                        let name = match found {
                            Some((to, name)) => {
                                // A name that itself looks told is told
                                // too, so that it reads back as itself.
                                let looks = !reference.or.is_empty()
                                    && reference.targets().any(|other| {
                                        name.strip_prefix(other)
                                            .is_some_and(|rest| rest.starts_with('/'))
                                    });
                                let twice = looks
                                    || reference
                                        .targets()
                                        .any(|other| other != to && has_name(other, &name));
                                match twice {
                                    true => format!("{to}/{name}"),
                                    false => name,
                                }
                            }
                            None => id.to_string(),
                        };
                        // A comma would split the name when it is read back.
                        match reference.form == RefForm::IdsWithCommas && name.contains(',') {
                            true => Err(format!(
                                "an item names an object of `{}` whose name holds a comma, \
                                 which a list of names with commas between cannot hold",
                                reference.to
                            )),
                            false => Ok(name),
                        }
                    })
                })?;
            }
        }
        Ok(())
    }

    /// The name of the object `v` belongs to (see `within`).
    pub fn parent_of<'v>(&self, v: &'v Value) -> Option<&'v str> {
        v.get(self.within?.key)?.as_str()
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

    /// The names `v` holds of objects of other collections (see `names`),
    /// each with the field and the collection.
    pub fn named<'v>(&self, v: &'v Value) -> Vec<(&'static str, &'static str, &'v str)> {
        let mut found = Vec::new();
        for (field, to) in self.names {
            match v.get(field) {
                Some(Value::String(name)) => found.push((*field, *to, name.as_str())),
                Some(Value::Array(members)) => found.extend(
                    members
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|name| (*field, *to, name)),
                ),
                _ => {}
            }
        }
        found
    }

    /// What identifies an object of this collection: its name, followed by
    /// the values of `key_also` in parentheses when the collection has any
    /// (`name (cloud, security_rule)`). A missing value shows as `-`.
    pub fn key_of(&self, v: &Value) -> Option<String> {
        let key = self.key_without_copy(v)?;
        Some(match v.get(COPY).and_then(Value::as_u64) {
            Some(n) => format!("{key} (copy {n})"),
            None => key,
        })
    }

    /// Numbers the objects of a listing that have one name: the second and
    /// every later one gets `COPY`, in the order of their content, so that
    /// each has a key of its own. Copies that are kept as they are (locked
    /// ones, and equal ones of a collection that may list an object twice)
    /// get none.
    pub fn number_copies(&self, raw: &mut [Value]) {
        if self.every_revision_listed || self.lookup {
            return;
        }
        let mut by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, item) in raw.iter().enumerate() {
            if let Some(key) = self.key_without_copy(item) {
                by_key.entry(key).or_default().push(i);
            }
        }
        let taken: BTreeSet<String> = by_key.keys().cloned().collect();
        for (key, all) in by_key.iter().filter(|(_, copies)| copies.len() > 1) {
            // Shipped content keeps the plain name.
            let copies = all.iter().filter(|i| !self.is_locked(&raw[**i]));
            let copies: Vec<usize> = copies.copied().collect();
            let plain = usize::from(copies.len() == all.len());
            let id = |v: &Value| v.get(self.id_key).map(Value::to_string);
            let mut order: Vec<(String, Option<String>, usize)> = copies
                .iter()
                .map(|i| {
                    let text = self.canonical_one(raw[*i].clone()).to_string();
                    (text, id(&raw[*i]), *i)
                })
                .collect();
            order.sort();
            if self.same_name_twice {
                order.dedup_by(|a, b| a.0 == b.0);
            }
            // An object really named `x (copy 2)` keeps that key.
            let mut free = (2u64..).filter(|n| !taken.contains(&format!("{key} (copy {n})")));
            for (_, _, i) in order.iter().skip(plain) {
                if let (Some(fields), Some(n)) = (raw[*i].as_object_mut(), free.next()) {
                    fields.insert(COPY.to_string(), Value::from(n));
                }
            }
        }
    }

    fn key_without_copy(&self, v: &Value) -> Option<String> {
        let name = self.name_of(v)?;
        if self.key_also.is_empty() {
            return Some(name.to_string());
        }
        let parts: Vec<String> = self
            .key_also
            .iter()
            .map(|k| {
                // A raw item holds the id a snapshot has a name for.
                let raw = self.id_names.iter().find(|n| n.into == *k);
                let value = v.get(k).or_else(|| v.get(raw?.key))?;
                let flat = self.flatten.iter().find(|(path, _)| path == k);
                match (flat, value) {
                    (Some((_, field)), Value::Object(held)) => held.get(*field),
                    _ => Some(value),
                }
            })
            .map(|value| match value {
                Some(Value::String(s)) => s.clone(),
                None | Some(Value::Null) => "-".to_string(),
                Some(other) => other.to_string(),
            })
            .collect();
        Some(format!("{name} ({})", parts.join(", ")))
    }

    /// The keys of `key_of`, for a message.
    pub fn key_names(&self) -> String {
        let all: Vec<String> = std::iter::once(self.name_key)
            .chain(self.key_also.iter().copied())
            .map(|k| format!("`{k}`"))
            .collect();
        match all.as_slice() {
            [one] => one.clone(),
            [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
            [] => String::new(),
        }
    }

    /// The object's name, when it has a string one.
    pub fn name_of<'v>(&self, v: &'v Value) -> Option<&'v str> {
        let mut at = v;
        for key in self.name_key.split('.') {
            at = at.as_object()?.get(key)?;
        }
        at.as_str()
    }

    /// The names `v` refers to, each with the reference that holds it.
    /// `v` without the names `gone` accepts in the top-level lists of
    /// names this collection's references hold (`RefForm::Id` with an empty
    /// path, the form of a view's lists). A list that loses its last name
    /// becomes `null`, the value a tenant was seen to take for an order
    /// with nothing in it. `None` when no list holds such a name.
    pub fn without_listed(
        &self,
        v: &Value,
        gone: &dyn Fn(&'static IdRef, &str) -> bool,
    ) -> Option<Value> {
        let mut out = v.clone();
        let mut changed = false;
        let fields = out.as_object_mut()?;
        for reference in self.refs {
            if reference.form != RefForm::Id || !reference.path.is_empty() {
                continue;
            }
            let Some(Value::Array(list)) = fields.get_mut(reference.id_key) else {
                continue;
            };
            let before = list.len();
            list.retain(|n| !n.as_str().is_some_and(|n| gone(reference, n)));
            if list.len() == before {
                continue;
            }
            changed = true;
            if list.is_empty() {
                fields.insert(reference.id_key.to_string(), Value::Null);
            }
        }
        changed.then_some(out)
    }

    pub fn referenced<'v>(&self, v: &'v Value) -> Vec<(&'static IdRef, &'v str)> {
        let mut out = Vec::new();
        for reference in self.refs {
            let mut found = Vec::new();
            each(v, &parts(reference.path), &mut found);
            for holder in found {
                if reference.swaps() {
                    let names = swap_values(reference.form, holder.get(reference.id_key));
                    out.extend(names.into_iter().map(|name| (reference, name)));
                } else if let Some(name) = holder.get(reference.name_key).and_then(Value::as_str) {
                    out.push((reference, name));
                }
            }
        }
        out
    }

    /// What one raw item says about the revision it is: `None` when it has
    /// no string name or no string id.
    pub fn listed(&self, raw: &Value) -> Option<Listed> {
        let name = self.key_of(raw)?;
        let id = match raw.get(self.id_key).and_then(Value::as_str) {
            Some(id) => id.to_string(),
            None if !self.uses_id() => String::new(),
            None => return None,
        };
        let revision = self
            .revision_key
            .and_then(|k| raw.get(k))
            .and_then(Value::as_u64);
        // A raw item holds ids where a swapped reference will hold names.
        let names = self
            .referenced(raw)
            .into_iter()
            .filter(|(r, _)| !r.swaps())
            .map(|(r, n)| (r.to, n.to_string()))
            .collect();
        Some(Listed {
            name,
            id,
            revision,
            names,
        })
    }

    /// The raw items a snapshot is built from. For a collection that lists
    /// every revision, that is the highest revision of each name; an item
    /// without an integer revision, or two items with one name and one
    /// revision, is an error, because nothing says which one is current.
    /// For any other collection two items with one name are an error. The
    /// message gives the item index and never the name.
    pub fn current(&self, mut raw: Vec<Value>) -> Result<Vec<Value>, String> {
        if let Some(archived) = self.archived {
            raw.retain(|v| !archived(v));
        }
        let mut best: BTreeMap<String, (Option<u64>, usize)> = BTreeMap::new();
        // Copies of one key that are all kept: locked ones with other content.
        let mut kept: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, item) in raw.iter().enumerate() {
            let Some(name) = self.key_of(item) else {
                continue;
            };
            let revision = self
                .revision_key
                .and_then(|k| item.get(k))
                .and_then(Value::as_u64);
            if self.every_revision_listed && revision.is_none() {
                return Err(format!("item {i} has no integer revision"));
            }
            let copies = kept.get(&name).map(Vec::as_slice).unwrap_or_default();
            match best.get(&name) {
                None => {
                    best.insert(name.clone(), (revision, i));
                    kept.insert(name, vec![i]);
                }
                Some(_)
                    if self.same_name_twice
                        && copies.iter().any(|at| self.same_object(&raw[*at], item)) => {}
                Some(_)
                    if !self.every_revision_listed
                        && self.is_locked(item)
                        && copies.iter().all(|at| self.is_locked(&raw[*at])) =>
                {
                    kept.entry(name).or_default().push(i);
                }
                Some(_) if !self.every_revision_listed => {
                    return Err(format!("item {i} has the name of an earlier item"));
                }
                Some((earlier, _)) if *earlier == revision => {
                    return Err(format!(
                        "item {i} has the name and the revision of an earlier item"
                    ));
                }
                Some((earlier, _)) if *earlier < revision => {
                    best.insert(name.clone(), (revision, i));
                    kept.insert(name, vec![i]);
                }
                Some(_) => {}
            }
        }
        let keep: Vec<bool> = raw
            .iter()
            .enumerate()
            .map(|(i, item)| match self.key_of(item) {
                Some(name) => kept.get(&name).is_some_and(|at| at.contains(&i)),
                None => true,
            })
            .collect();
        let mut keep = keep.into_iter();
        Ok(raw
            .into_iter()
            .filter(|_| keep.next().unwrap_or(false))
            .collect())
    }

    /// True when two raw items have the same canonical form.
    fn same_object(&self, a: &Value, b: &Value) -> bool {
        self.canonical_one(a.clone()) == self.canonical_one(b.clone())
    }

    /// Canonical form of the current items: without the keys the server
    /// assigns (`strip` at the top level, the id and revision of each
    /// reference), sorted by name and then by the item's JSON text.
    pub fn canonicalize(&self, items: Vec<Value>) -> Vec<Value> {
        self.canonicalize_keeping(items, false)
    }

    /// As `canonicalize`; with `keep_secrets` the values at the `secrets`
    /// paths stay as the API listed them.
    pub fn canonicalize_keeping(&self, mut items: Vec<Value>, keep_secrets: bool) -> Vec<Value> {
        if let Some(archived) = self.archived {
            items.retain(|v| !archived(v));
        }
        let mut items: Vec<Value> = items
            .into_iter()
            .map(|v| self.canonical_one_keeping(v, keep_secrets))
            .collect();
        items.sort_by_cached_key(|v| (self.key_of(v).unwrap_or_default(), v.to_string()));
        items
    }

    /// The canonical form of one item, also of one `archived` leaves out
    /// of a listing.
    pub fn canonical_one(&self, item: Value) -> Value {
        self.canonical_one_keeping(item, false)
    }

    /// `item` with the placeholder at every `secrets` path, as a side
    /// that does not compare tenant-level secrets hands it out.
    pub fn without_secrets(&self, mut item: Value) -> Value {
        crate::snapshot::hide_secret_values(&mut item, self.secrets);
        self.each_secret_url(&mut item, &mut |url| {
            crate::snapshot::plain_text(&Value::from(url))
                .map(|_| crate::snapshot::SECRET_PLACEHOLDER.to_string())
        });
        item
    }

    /// Calls `f` with every text at a `secret_urls` path of `v`, and puts
    /// what it returns in its place.
    pub fn each_secret_url(&self, v: &mut Value, f: &mut dyn FnMut(&str) -> Option<String>) {
        for path in self.secret_urls {
            let path = parts(path);
            if let Some((last, above)) = path.split_last() {
                let _ = each_mut(v, above, &mut |holder| {
                    // A request holds some of them one level deeper, as
                    // `{url}` (`browser::application_request`).
                    let mut deeper = |v: &mut Value| {
                        if let Some(Value::String(url)) = v.get_mut("url") {
                            if let Some(now) = f(url) {
                                *url = now;
                            }
                        }
                    };
                    match holder.get_mut(*last) {
                        Some(Value::Array(members)) => members.iter_mut().for_each(deeper),
                        Some(v) => deeper(v),
                        None => {}
                    }
                    swap_each(RefForm::Id, true, holder, last, &mut |url| {
                        Ok(f(url).unwrap_or_else(|| url.to_string()))
                    })
                });
            }
        }
    }

    /// As `canonical_one`, with the secrets a write can carry (texts in
    /// the plain form) in place.
    pub fn sendable_one(&self, item: Value) -> Value {
        let mut body = self.canonical_one_keeping(item, true);
        crate::snapshot::each_secret_mut(&mut body, self.secrets, &[], &mut |_, value| {
            match crate::snapshot::plain_text(value) {
                Some(_) => None,
                None => Some(Value::from(crate::snapshot::SECRET_PLACEHOLDER)),
            }
        });
        body
    }

    /// `item` as an import hands it out when both sides hold the secrets
    /// the API listed (`snapshot::listed_form`).
    pub fn with_listed_secrets(&self, mut item: Value) -> Value {
        crate::snapshot::listed_form(&mut item, self.secrets);
        item
    }

    /// As `canonical_one`; with `keep_secrets` the values at the `secrets`
    /// paths stay.
    pub fn canonical_one_keeping(&self, mut item: Value, keep_secrets: bool) -> Value {
        {
            let item = &mut item;
            if let Some(fields) = item.as_object_mut() {
                for key in self.strip.iter().filter(|key| !key.contains('.')) {
                    fields.remove(*key);
                }
                if let Some(keep) = self.keep {
                    fields.retain(|key, _| keep.contains(&key.as_str()) || key == COPY);
                }
                if let Some(by) = self.keep_by {
                    let fewer = fields
                        .get(by.key)
                        .and_then(Value::as_str)
                        .is_some_and(|found| by.values.contains(&found));
                    if fewer {
                        fields.retain(|key, _| by.keep.contains(&key.as_str()));
                    }
                }
            }
            for path in self.strip.iter().filter(|key| key.contains('.')) {
                remove_at(item, &parts(path));
            }
            if let Some(fields) = item.as_object_mut() {
                for (key, inner) in self.keep_in {
                    if let Some(Value::Object(held)) = fields.get_mut(*key) {
                        held.retain(|name, _| inner.contains(&name.as_str()));
                    }
                }
            }
            match keep_secrets {
                true => crate::snapshot::hide_secret_values(item, self.never_kept),
                false => crate::snapshot::hide_secret_values(item, self.secrets),
            }
            for path in self.secret_urls {
                let path = parts(path);
                if let Some((last, above)) = path.split_last() {
                    let _ = each_mut(item, above, &mut |holder| {
                        swap_each(RefForm::Id, true, holder, last, &mut |url| {
                            // Kept like every secret the API lists as text:
                            // in the plain form, which a print masks and a
                            // request holds as the text.
                            Ok(match (is_secret_url(url), keep_secrets) {
                                (true, false) => crate::snapshot::SECRET_PLACEHOLDER.to_string(),
                                (true, true) => crate::snapshot::plain(url),
                                (false, _) => url.to_string(),
                            })
                        })
                    });
                }
            }
            for path in self.sets {
                let path = parts(path);
                if let Some((last, above)) = path.split_last() {
                    let _ = each_mut(item, above, &mut |holder| {
                        if let Some(Value::Array(members)) = holder.get_mut(*last) {
                            members.sort_by_cached_key(Value::to_string);
                        }
                        Ok(())
                    });
                }
            }
            for reference in self.refs.iter().filter(|r| !r.swaps()) {
                let _ = each_mut(item, &parts(reference.path), &mut |holder| {
                    holder.remove(reference.id_key);
                    if let Some(key) = reference.revision_key {
                        holder.remove(key);
                    }
                    Ok(())
                });
            }
        }
        item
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
            .new_secret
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
        if let Some(change) = self.to_request {
            change(&mut body);
        }
        // A key the request names differently goes under that name.
        for (path, name) in self.send_as {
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
        let renamed = self.send_as.iter().filter(|(path, _)| held(path));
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
        self.update_fixed
            .iter()
            .copied()
            .filter(|path| at(a, path) != at(b, path))
            .collect()
    }

    /// True when `v` is never written because of what it holds (see
    /// `member_lock`). `field_of` gives the value an object of a collection
    /// has under a field, by the object's name.
    pub fn locked_by_members(
        &self,
        v: &Value,
        field_of: &dyn Fn(&str, &str, &str) -> Option<String>,
    ) -> bool {
        let Some(lock) = self.member_lock else {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    fn topics() -> &'static TenantCollection {
        AIRS.collection("topics").unwrap()
    }

    fn profiles() -> &'static TenantCollection {
        AIRS.collection("profiles").unwrap()
    }

    fn profile(name: &str, revision: u64, topics: &[&str]) -> Value {
        let refs: Vec<Value> = topics
            .iter()
            .map(|t| json!({"topic_name": (*t), "topic_id": (format!("id-{t}")), "revision": 4, "severity": "medium"}))
            .collect();
        json!({
            "profile_name": name,
            "profile_id": (format!("id-{name}-{revision}")),
            "revision": revision,
            "active": true,
            "tsg_id": "1",
            "csp_id": "2",
            "created_by": "a@example.com",
            "updated_by": "a@example.com",
            "last_modified_ts": "2026-01-01T00:00:00Z",
            "policy": {
                "dlp-data-profiles": [],
                "ai-security-profiles": [{
                    "model-type": "default",
                    "model-configuration": {
                        "latency": {"max-inline-latency": 5},
                        "model-protection": [
                            {"name": "prompt-injection", "action": "block"},
                            {"name": "topic-guardrails", "action": "block",
                             "topic-list": [{"action": "block", "topic": refs}]}
                        ]
                    }
                }]
            }
        })
    }

    #[test]
    fn every_api_and_collection_has_a_plain_unique_name() {
        let plain = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        };
        for (i, a) in TENANT_APIS.iter().enumerate() {
            assert!(plain(a.name), "{}", a.name);
            assert!(a.base_url.starts_with("https://"));
            assert!(!a.base_url.ends_with('/'));
            assert!(TENANT_APIS[..i].iter().all(|b| b.name != a.name));
            for (j, c) in a.collections.iter().enumerate() {
                assert!(plain(c.name), "{}", c.name);
                assert!(a.collections[..j].iter().all(|d| d.name != c.name));
                assert_eq!(c.creates, !c.create_path.is_empty(), "{}", c.name);
                assert_eq!(c.changes, !c.update_path.is_empty(), "{}", c.name);
                assert_eq!(c.deletes, !c.delete_path.is_empty(), "{}", c.name);
                let paths = [c.list_path, c.create_path, c.update_path, c.delete_path];
                for path in paths.into_iter().filter(|p| !p.is_empty()) {
                    assert!(!path.ends_with('/'), "{path}");
                    let rest = path.strip_prefix(a.prefix);
                    assert!(
                        rest.is_some_and(|r| r.is_empty() || r.starts_with('/')),
                        "{path} is not under {}",
                        a.prefix
                    );
                }
                assert!(a.prefix.starts_with('/') && !a.prefix.ends_with('/'));
                if c.uses_id() {
                    assert!(!c.id_key.is_empty(), "{} names objects by an id", c.name);
                }
                if c.create_reply == Reply::Id {
                    assert!(!c.id_key.is_empty(), "{}", c.name);
                }
            }
        }
    }

    #[test]
    fn a_collection_comes_after_the_collections_it_refers_to() {
        for a in TENANT_APIS {
            for (i, c) in a.collections.iter().enumerate() {
                for r in c.refs {
                    let at = a.collections.iter().position(|d| d.name == r.to);
                    // An API that is planned before this one.
                    if let Some((home, _)) = r.to.split_once(':') {
                        let rank = |name| TENANT_APIS.iter().position(|b| b.name == name);
                        assert!(rank(home) < rank(a.name), "{}", c.name);
                        continue;
                    }
                    // A profile of profiles names its own collection, and is
                    // written after the ones it names.
                    let before = |at| at < i || (at == i && r.form == RefForm::Number);
                    assert!(at.is_some_and(before), "{} -> {}", c.name, r.to);
                }
            }
        }
    }

    #[test]
    fn no_tenant_api_path_reads_or_writes_api_keys() {
        for api in TENANT_APIS {
            for c in api.collections {
                for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                    assert!(!path.to_ascii_lowercase().contains("apikey"), "{path}");
                }
            }
        }
    }

    /// The token goes to every host named here, so the list is pinned.
    #[test]
    fn the_tenant_api_hosts_are_exactly_the_known_ones() {
        let hosts: Vec<(&str, &str, &str)> = TENANT_APIS
            .iter()
            .map(|a| (a.name, a.base_url, a.prefix))
            .collect();
        assert_eq!(
            hosts,
            [
                ("airs", "https://api.sase.paloaltonetworks.com", "/aisec"),
                (
                    "setup",
                    "https://api.strata.paloaltonetworks.com",
                    "/config/setup/v1"
                ),
                ("dlp", "https://api.dlp.paloaltonetworks.com", "/v2/api"),
                (
                    "iot",
                    "https://api.strata.paloaltonetworks.com",
                    "/iot/pub/v1"
                ),
                (
                    "log-forwarding",
                    "https://api.sase.paloaltonetworks.com",
                    "/logging-service/logforwarding/v1"
                ),
                (
                    "posture",
                    "https://api.strata.paloaltonetworks.com",
                    "/posture/checks/v1"
                ),
                ("iam", "https://api.sase.paloaltonetworks.com", "/iam/v1"),
                (
                    "adns",
                    "https://api.strata.paloaltonetworks.com",
                    "/adns-resolver/v1"
                ),
                (
                    "agentless-access",
                    "https://api.strata.paloaltonetworks.com",
                    "/secure-agentless-access/v1"
                ),
                (
                    "compliance",
                    "https://api.strata.paloaltonetworks.com",
                    "/posture/compliance-frameworks/v1"
                ),
                (
                    "ztna-connector",
                    "https://api.sase.paloaltonetworks.com",
                    "/sse/connector/v2.0/api"
                ),
                (
                    "airs-model-security",
                    "https://api.sase.paloaltonetworks.com",
                    "/aims/mgmt"
                ),
                (
                    "airs-red-teaming",
                    "https://api.sase.paloaltonetworks.com",
                    "/ai-red-teaming/mgmt-plane"
                ),
                (
                    "browser",
                    "https://api.sase.paloaltonetworks.com",
                    "/seb-api/v1"
                ),
                (
                    "tls-protect",
                    "https://api.strata.paloaltonetworks.com",
                    "/ngts"
                ),
                ("sdwan", "https://api.sase.paloaltonetworks.com", "/sdwan"),
            ]
        );
    }

    /// Two APIs on one host must not share a path prefix, or the requests
    /// of one would be taken for the other's.
    #[test]
    fn no_two_tenant_apis_on_one_host_share_a_path_prefix() {
        for (i, a) in TENANT_APIS.iter().enumerate() {
            for b in &TENANT_APIS[..i] {
                if a.base_url != b.base_url {
                    continue;
                }
                let nested = |x: &str, y: &str| {
                    x.strip_prefix(y)
                        .is_some_and(|r| r.is_empty() || r.starts_with('/'))
                };
                assert!(!nested(a.prefix, b.prefix) && !nested(b.prefix, a.prefix));
                assert!(
                    !a.prefix.starts_with("/config/") || a.name == SETUP.name,
                    "{} shares the path of the config API",
                    a.name
                );
            }
        }
    }

    #[test]
    fn nameless_items_are_kept_and_sorted_by_their_json_text() {
        let a = json!({"description": "a"});
        let b = json!({"description": "b"});
        let named = json!({"topic_name": "n", "topic_id": "x", "revision": 1});
        let raw = vec![b.clone(), named.clone(), a.clone()];
        let current = topics().current(raw).unwrap();
        assert_eq!(current.len(), 3);
        let out = topics().canonicalize(current);
        assert_eq!(out, vec![a.clone(), b.clone(), json!({"topic_name": "n"})]);
        let again = topics().canonicalize(vec![a.clone(), named, b.clone()]);
        assert_eq!(out, again);
        let both = profiles().current(vec![a.clone(), b.clone()]).unwrap();
        assert_eq!(both, vec![a, b]);
    }

    #[test]
    fn two_items_with_one_name_sort_by_their_json_text() {
        let one = json!({"topic_name": "n", "description": "1"});
        let two = json!({"topic_name": "n", "description": "2"});
        let out = topics().canonicalize(vec![two.clone(), one.clone()]);
        assert_eq!(out, vec![one, two]);
    }

    #[test]
    fn a_topic_loses_every_key_the_server_assigns() {
        let raw = json!({"topic_name": "t", "topic_id": "x", "revision": 2, "active": true,
            "description": "d", "examples": ["e"], "created_ts": "2026-01-01T00:00:00Z",
            "last_modified_ts": "2026-01-01T00:00:00Z", "created_by": "a@example.com",
            "updated_by": "a@example.com", "csp_id": "1", "tsg_id": "2"});
        assert_eq!(
            topics().canonicalize(vec![raw]),
            vec![json!({"topic_name": "t", "active": true, "description": "d", "examples": ["e"]})]
        );
    }

    #[test]
    fn a_reference_without_a_name_is_not_a_reference_and_cannot_be_written() {
        let p = json!({"profile_name": "a", "policy": {"ai-security-profiles": [{
            "model-configuration": {"model-protection": [
                {"name": "topic-guardrails", "topic-list": [{"action": "block",
                    "topic": [{"severity": "medium"}]}]}
            ]}
        }]}});
        assert!(profiles().referenced(&p).is_empty());
        let e = profiles()
            .write_body(&p, &|_, _| Some((String::new(), None)))
            .unwrap_err();
        assert_eq!(
            e,
            "a reference under \
             `policy.ai-security-profiles.model-configuration.model-protection.topic-list.topic` \
             has no `topic_name`"
        );
    }

    #[test]
    fn write_body_refuses_an_empty_name() {
        let e = topics()
            .write_body(&json!({"topic_name": ""}), &|_, _| None)
            .unwrap_err();
        assert_eq!(e, "the object has no `topic_name`");
    }

    #[test]
    fn write_body_leaves_out_a_revision_the_tenant_did_not_give() {
        let stored = profiles()
            .canonicalize(vec![profile("a", 3, &["t"])])
            .pop()
            .unwrap();
        let body = profiles()
            .write_body(&stored, &|_, _| Some(("id-1".to_string(), None)))
            .unwrap();
        let topic = &body["policy"]["ai-security-profiles"][0]["model-configuration"]
            ["model-protection"][1]["topic-list"][0]["topic"][0];
        assert_eq!(
            topic.to_string(),
            r#"{"severity":"medium","topic_id":"id-1","topic_name":"t"}"#
        );
    }

    #[test]
    fn canonicalize_strips_server_keys_and_reference_ids_and_sorts_by_name() {
        let items = vec![profile("b", 2, &["t"]), profile("a", 1, &[])];
        let out = profiles().canonicalize(items);
        assert_eq!(profiles().name_of(&out[0]), Some("a"));
        let text = out[1].to_string();
        for gone in [
            "profile_id",
            "tsg_id",
            "csp_id",
            "created_by",
            "updated_by",
            "last_modified_ts",
            "topic_id",
            "revision",
        ] {
            assert!(!text.contains(gone), "{gone} in {text}");
        }
        assert!(text.contains("\"topic_name\":\"t\""));
        assert!(text.contains("\"severity\":\"medium\""));
        assert!(text.contains("\"active\":true"));
    }

    #[test]
    fn two_listing_orders_give_the_same_canonical_items() {
        let a = vec![profile("b", 2, &["t"]), profile("a", 1, &[])];
        let b = vec![profile("a", 1, &[]), profile("b", 2, &["t"])];
        assert_eq!(profiles().canonicalize(a), profiles().canonicalize(b));
    }

    #[test]
    fn a_null_topic_list_is_left_alone() {
        let p = json!({"profile_name": "a", "policy": {"ai-security-profiles": [{
            "model-configuration": {"model-protection": [
                {"name": "topic-guardrails", "topic-list": [{"action": "block", "topic": null}]}
            ]}
        }]}});
        let out = profiles().canonicalize(vec![p.clone()]);
        assert!(out[0].to_string().contains("\"topic\":null"));
        assert!(profiles().referenced(&p).is_empty());
    }

    #[test]
    fn current_keeps_the_highest_revision_of_each_name() {
        let raw = vec![
            profile("a", 3, &[]),
            profile("b", 1, &[]),
            profile("a", 1, &[]),
            profile("a", 2, &[]),
        ];
        let out = profiles().current(raw).unwrap();
        let seen: Vec<(String, u64)> = out
            .iter()
            .map(|v| {
                (
                    v["profile_name"].as_str().unwrap().to_string(),
                    v["revision"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(seen, [("a".to_string(), 3), ("b".to_string(), 1)]);
    }

    #[test]
    fn current_refuses_a_listing_that_does_not_say_which_revision_is_latest() {
        let twice = vec![profile("a", 2, &[]), profile("a", 2, &[])];
        let e = profiles().current(twice).unwrap_err();
        assert_eq!(e, "item 1 has the name and the revision of an earlier item");
        let mut bare = profile("a", 1, &[]);
        bare.as_object_mut().unwrap().remove("revision");
        let e = profiles().current(vec![bare]).unwrap_err();
        assert_eq!(e, "item 0 has no integer revision");
    }

    #[test]
    fn current_refuses_two_topics_with_one_name() {
        let t = json!({"topic_name": "t", "topic_id": "x", "revision": 1});
        let e = topics().current(vec![t.clone(), t]).unwrap_err();
        assert_eq!(e, "item 1 has the name of an earlier item");
    }

    #[test]
    fn listed_gives_the_id_the_revision_and_the_names_referred_to() {
        let l = profiles().listed(&profile("a", 3, &["t", "u"])).unwrap();
        assert_eq!(l.name, "a");
        assert_eq!(l.id, "id-a-3");
        assert_eq!(l.revision, Some(3));
        assert_eq!(
            l.names,
            [("topics", "t".to_string()), ("topics", "u".to_string())]
        );
        assert!(profiles().listed(&json!({"profile_name": "a"})).is_none());
    }

    #[test]
    fn write_body_fills_the_id_and_revision_of_each_reference() {
        let stored = profiles()
            .canonicalize(vec![profile("a", 3, &["t"])])
            .pop()
            .unwrap();
        let known = |c: &str, n: &str| {
            (c == "topics" && n == "t")
                .then(|| ("11111111-2222-3333-4444-555555555555".to_string(), Some(7)))
        };
        let body = profiles().write_body(&stored, &known).unwrap();
        let topic = &body["policy"]["ai-security-profiles"][0]["model-configuration"]
            ["model-protection"][1]["topic-list"][0]["topic"][0];
        assert_eq!(
            topic.to_string(),
            r#"{"revision":7,"severity":"medium","topic_id":"11111111-2222-3333-4444-555555555555","topic_name":"t"}"#
        );
        assert!(body.get("profile_id").is_none());
        assert!(body.get("revision").is_none());
    }

    #[test]
    fn write_body_drops_server_keys_a_hand_written_object_still_has() {
        let body = profiles()
            .write_body(&profile("a", 3, &[]), &|_, _| None)
            .unwrap();
        assert!(body.get("profile_id").is_none());
        assert!(body.get("tsg_id").is_none());
    }

    #[test]
    fn write_body_refuses_a_reference_it_cannot_fill_and_never_quotes_the_object() {
        let stored = profiles()
            .canonicalize(vec![profile("secret-name", 3, &["secret-topic"])])
            .pop()
            .unwrap();
        let e = profiles().write_body(&stored, &|_, _| None).unwrap_err();
        assert!(e.contains("whose id in the tenant is not known"), "{e}");
        assert!(!e.contains("secret"), "{e}");
        let e = profiles()
            .write_body(&json!({"policy": {}}), &|_, _| None)
            .unwrap_err();
        assert_eq!(e, "the object has no `profile_name`");
        let e = topics().write_body(&json!([1]), &|_, _| None).unwrap_err();
        assert_eq!(e, "the object to write must be a JSON object");
    }

    fn setup(name: &str) -> &'static TenantCollection {
        SETUP.collection(name).unwrap()
    }

    /// The setup API as an import may use it: what is config, what is
    /// locked, what is never deleted, and what a write sends.
    #[test]
    fn the_setup_collections_say_what_is_written_and_what_never_is() {
        let names: Vec<&str> = SETUP.collections.iter().map(|c| c.name).collect();
        assert_eq!(names, ["labels", "snippets", "folders"]);
        assert_eq!(SETUP.paging, Paging::OffsetWithTotal);
        assert_eq!(
            (SETUP.effect, AIRS.effect),
            (Effect::Unknown, Effect::AtOnce)
        );
        let deletes: Vec<bool> = SETUP.collections.iter().map(|c| c.deletes).collect();
        assert_eq!(deletes, [false, false, false]);

        let folders = setup(SETUP_FOLDERS);
        assert!(folders.is_folders);
        assert_eq!(folders.detail, ["description", "labels", "snippets"]);
        assert!(folders.holds(&json!({"name": "a", "type": "container"})));
        assert!(folders.holds(&json!({"name": "a", "type": "cloud"})));
        assert!(!folders.holds(&json!({"name": "0001", "type": "on-prem"})));
        assert!(!folders.holds(&json!({"name": "a"})));
        for resource in [
            json!({"name": "000000000000009", "type": "cloud", "serial_number": "000000000000009"}),
            json!({"name": "r", "type": "container", "device_only": true}),
            json!({"name": "r", "type": "example-new-type", "model": "example-model"}),
            json!({"name": "r", "type": "cloud", "model": "example-model"}),
        ] {
            assert!(!folders.holds(&resource), "{resource:?}");
            assert_eq!(
                folders.holds(&resource),
                crate::folders::is_config_folder(&resource)
            );
        }
        for locked in [
            json!({"name": "All", "parent": "", "type": "container"}),
            json!({"name": "Root", "type": "container"}),
            json!({"name": "Root", "parent": null, "type": "container"}),
            json!({"name": "Mobile Users", "parent": "x", "type": "cloud"}),
            json!({"name": "Prisma Access", "parent": "All", "type": "container"}),
            json!({"name": "ngfw-shared", "parent": "All", "type": "container"}),
            json!({"name": "Mobile Users Container", "parent": "x", "type": "container"}),
        ] {
            assert!(folders.is_locked(&locked), "{locked:?}");
        }
        assert!(
            !folders.is_locked(&json!({"name": "Branch", "parent": "All", "type": "container"}))
        );
        assert_eq!(
            folders.updates,
            Some(&["description", "labels", "snippets"][..])
        );
        assert_eq!(folders.parent_key, Some("parent"));
        let full = json!({"name": "b", "parent": "All", "type": "container", "display_name": "B",
                          "description": "d", "labels": ["l"], "snippets": ["s"]});
        assert_eq!(
            folders.sent(&full),
            json!({"name": "b", "parent": "All", "description": "d", "labels": ["l"],
                   "snippets": ["s"]})
        );
        assert_eq!(
            folders.named(&full),
            [("labels", "labels", "l"), ("snippets", "snippets", "s")]
        );

        let detailed = json!({"id": "i", "name": "b", "parent": "All", "type": "container",
                              "description": "d", "children": ["000000000000001"],
                              "serial_number": "000000000000001", "model": "m",
                              "devices": ["000000000000001"], "last_update": "t"});
        assert_eq!(
            folders.canonicalize(vec![detailed]),
            [json!({"name": "b", "parent": "All", "type": "container", "description": "d"})],
            "only the allowlisted keys of a folder reach a snapshot"
        );

        let snippets = setup(SETUP_SNIPPETS);
        assert_eq!(
            snippets.canonicalize(vec![json!({"name": "s", "type": "custom", "owner": "x"})]),
            [json!({"name": "s", "type": "custom"})]
        );
        assert!(snippets.is_locked(&json!({"name": "x", "type": "predefined"})));
        assert!(snippets.is_locked(&json!({"name": "x", "type": "readonly"})));
        assert!(snippets.is_locked(&json!({"name": "predefined-snippet"})));
        assert!(!snippets.is_locked(&json!({"name": "mine", "enable_prefix": false})));
        assert!(!snippets.is_locked(&json!({"name": "mine", "type": "custom"})));
        // A type this version does not know locks the snippet.
        assert!(snippets.is_locked(&json!({"name": "x", "type": "shared"})));
        assert!(snippets.is_locked(&json!({"name": "x", "type": null})));
        assert!(snippets.is_locked(&json!({"name": "x", "type": ""})));
        let listed = json!({"id": "i", "name": "mine", "description": "d", "labels": ["l"],
                            "enable_prefix": false, "last_update": "t", "created_in": "t",
                            "shared_in": "local", "folders": [{"id": "f", "name": "All"}]});
        assert_eq!(
            snippets.canonicalize(vec![listed.clone()]),
            [json!({"name": "mine", "description": "d", "labels": ["l"], "enable_prefix": false})]
        );
        assert_eq!(
            snippets.sent(&listed),
            json!({"name": "mine", "description": "d", "labels": ["l"]})
        );
        assert_eq!(
            setup("labels").sent(&json!({"name": "l", "x": 1})),
            json!({"name": "l", "x": 1})
        );
    }

    fn product(api: &str, name: &str) -> &'static TenantCollection {
        super::api(api).unwrap().collection(name).unwrap()
    }

    /// Test review of item 71: the forms of a reference it added.
    mod rev71_mut {
        use super::*;

        /// A name with a collection of the reference in front means that
        /// one alone. A reference to one collection takes every name whole,
        /// also one that looks like it.
        #[test]
        fn rev71_mut_only_a_reference_to_several_collections_reads_a_prefix() {
            const TWO: IdRef = IdRef::id("", "k", "aa").or(&["bb"]);
            assert_eq!(TWO.points("x"), [("aa", "x"), ("bb", "x")]);
            assert_eq!(TWO.points("bb/x"), [("bb", "x")]);
            assert_eq!(TWO.points("cc/x"), [("aa", "cc/x"), ("bb", "cc/x")]);
            assert_eq!(TWO.points("aax"), [("aa", "aax"), ("bb", "aax")]);
            const ONE: IdRef = IdRef::id("", "k", "aa");
            assert_eq!(ONE.points("aa/x"), [("aa", "aa/x")]);
        }

        /// A number at the top of an object and below it becomes the name,
        /// and goes back as a number; an empty text is no id.
        #[test]
        fn rev71_mut_an_id_that_is_a_number_becomes_a_name_and_a_number_again() {
            let policies = product("dlp", "endpoint-policies");
            let mut items = vec![json!({"name": "p", "data_profile_id": 7,
                "classifiers": {"data_profile_id": 8, "data_profile_ids": [7, 9]},
                "list": [{"data_profile_id": ""}]})];
            let name = |to: &str, id: &str| match (to, id) {
                ("data-profiles", "7") => Some("seven".to_string()),
                ("data-profiles", "8") => Some("eight".to_string()),
                ("data-profiles", "") => Some("empty".to_string()),
                _ => None,
            };
            policies
                .localize_with(&mut items, &name, &|_, _| false)
                .unwrap();
            assert_eq!(
                items[0],
                json!({"name": "p", "data_profile_id": "seven",
                    "classifiers": {"data_profile_id": "eight", "data_profile_ids": ["seven", 9]},
                    "list": [{"data_profile_id": ""}]})
            );
            // The number no listing had is an id of the source tenant.
            assert!(policies.holds_ids(&items[0]));
            assert!(policies.holds_ids(&json!({"name": "p", "data_profile_id": 9})));
            assert!(!policies.holds_ids(&json!({"name": "p", "data_profile_ids": ["seven"]})));
            let sent = policies
                .fill_refs(
                    json!({"name": "p", "data_profile_id": "seven", "data_profile_ids": ["seven"]}),
                    &|_, _| Some(("70".to_string(), None)),
                )
                .unwrap();
            assert_eq!(
                sent,
                json!({"name": "p", "data_profile_id": 70, "data_profile_ids": [70]})
            );
        }

        /// The version a detection rule names is left out at any depth,
        /// also in the lists of an expression tree, and a version anywhere
        /// else stays.
        #[test]
        fn rev71_mut_the_versions_of_detection_rules_go_at_any_depth() {
            let profiles = product("dlp", "data-profiles");
            let item = json!({"name": "p", "version": 9, "detection_rules": [
                {"version": 1, "expression_tree": {"sub_expressions": [
                    [{"rule_item": {"id": "x", "version": 2}}], {"version": 3}]}}]});
            assert_eq!(
                profiles.canonical_one(item),
                json!({"name": "p", "detection_rules": [
                    {"expression_tree": {"sub_expressions": [
                        [{"rule_item": {"id": "x"}}], {}]}}]})
            );
        }

        /// The endpoints of a service binding come in another order each
        /// time, and the bindings themselves keep theirs.
        #[test]
        fn rev71_mut_a_set_is_sorted_and_the_list_that_holds_it_is_not() {
            let maps = product("sdwan", "servicebindingmaps");
            let of = |label: &str, ids: Value| json!({"service_label_id": label, "service_endpoint_ids": ids});
            let map = |first: Value, second: Value| {
                maps.canonical_one(json!({"name": "m", "service_bindings": [
                    (of("z", first)), (of("a", second))]}))
            };
            let sorted = map(json!(["a", "b", "c"]), json!(["d", "e"]));
            assert_eq!(map(json!(["c", "a", "b"]), json!(["e", "d"])), sorted);
            assert_eq!(sorted["service_bindings"][0]["service_label_id"], "z");
            assert_eq!(
                sorted["service_bindings"][0]["service_endpoint_ids"],
                json!(["a", "b", "c"])
            );
        }

        /// What goes into a body at a secret path is a text in the plain
        /// form, a `null`, or the placeholder, and never another text.
        #[test]
        fn rev71_mut_a_body_holds_no_secret_that_is_not_in_the_plain_form() {
            let profiles = product("sdwan", "deviceidprofiles");
            let given = crate::snapshot::plain("given");
            let sendable = profiles.sendable_one(json!({"name": "d",
                "v2_config": {"snmp_community_string": "typed"},
                "v3_config": {"snmp_auth_password": (given.as_str()),
                    "snmp_privacy_password": null}}));
            assert_eq!(
                sendable,
                json!({"name": "d",
                    "v2_config": {"snmp_community_string": (crate::snapshot::SECRET_PLACEHOLDER)},
                    "v3_config": {"snmp_auth_password": (given.as_str()),
                        "snmp_privacy_password": null}})
            );
        }

        /// A request that takes no name is built for an object without one,
        /// and one that takes a name is not.
        #[test]
        fn rev71_mut_a_body_without_a_name_is_built_only_for_a_request_that_takes_none() {
            let none = |_: &str, _: &str| None;
            let filtering = product("dlp", "data-filtering-profiles");
            let body = filtering
                .write_body(&json!({"description": "d"}), &none)
                .unwrap();
            assert_eq!(body, json!({"description": "d"}));
            let patterns = product("dlp", "data-patterns");
            assert_eq!(
                patterns.write_body(&json!({"description": "d"}), &none),
                Err("the object has no `name`".to_string())
            );
        }
    }

    /// The raw items of a product fixture, as the listing gives them. The
    /// items of a collection whose objects belong to another one get the
    /// name of the first fixture object of that one, as the client gives it.
    fn raw(api: &str, name: &str) -> Vec<Value> {
        let c = product(api, name);
        let mut body = json::parse(fixtures::body(api, name)).unwrap();
        // A settings object is the one item, under the name the client
        // gives it.
        if c.paging == Some(Paging::Object) {
            let fields = body.as_object_mut().unwrap();
            fields.insert(c.name_key.to_string(), Value::from(SINGLE_NAME));
            return vec![body];
        }
        let mut items = match (&mut body, c.list_key) {
            (Value::Array(items), _) => std::mem::take(items),
            (other, key) => match other.get_mut(key).map(Value::take) {
                Some(Value::Array(items)) => items,
                _ => panic!("{api}/{name}: no item array"),
            },
        };
        if let Some(gather) = c.gather {
            items = gather(items).unwrap();
        }
        if let Some(within) = c.within {
            let holder = product(api, within.parent);
            let parents = raw(api, within.parent);
            let parent = holder.name_of(&parents[0]).unwrap().to_string();
            for item in &mut items {
                let fields = item.as_object_mut().unwrap();
                fields.insert(within.key.to_string(), Value::from(parent.as_str()));
            }
        }
        // What the answer by id adds, as the client merges it.
        if let Some(detail) = fixtures::detail(api, name) {
            for item in items.iter_mut().filter(|item| c.reads_detail(item)) {
                c.merge_detail(item, json::parse(detail).unwrap()).unwrap();
            }
        }
        items
    }

    /// What each collection of the APIs of item 26 lets an import do, and
    /// why when it does not.
    #[test]
    fn the_product_apis_say_what_is_written_and_what_never_is() {
        let table: Vec<(&str, &str, bool, bool, bool)> = TENANT_APIS[2..ITEM_27]
            .iter()
            .flat_map(|a| {
                a.collections
                    .iter()
                    .map(move |c| (a.name, c.name, c.creates, c.changes, c.deletes))
            })
            .collect();
        assert_eq!(
            table,
            [
                ("dlp", "data-patterns", true, true, true),
                ("dlp", "dictionaries", true, true, true),
                ("dlp", "document-types", true, true, true),
                ("dlp", "edm-datasets", false, false, false),
                ("dlp", "data-profiles", true, true, false),
                ("dlp", "data-filtering-profiles", true, true, false),
                ("dlp", "peripherals", true, true, true),
                ("dlp", "endpoint-policies", true, true, true),
                ("dlp", "ocr", false, true, false),
                ("iot", "groups", true, true, true),
                ("iot", "sites", true, true, true),
                ("iot", "network-segments", true, true, true),
                ("iot", "subnets", true, true, true),
                ("iot", "filters", false, false, false),
                ("iot", "custom-attributes", true, true, true),
                ("log-forwarding", "syslog-profiles", true, true, true),
                ("log-forwarding", "https-profiles", true, true, true),
                ("log-forwarding", "email-profiles", true, true, true),
                ("posture", "checks", true, true, true),
                ("iam", "custom-roles", true, true, false),
            ]
        );
        for a in &TENANT_APIS[2..ITEM_27] {
            let effect = match a.name {
                "iam" => Effect::Access,
                _ => Effect::Unknown,
            };
            assert_eq!(a.effect, effect, "{}", a.name);
            assert_eq!(a.absent_when, [403, 404], "{}", a.name);
            for c in a.collections {
                let refuses = !(c.creates && c.changes && c.deletes);
                assert_eq!(refuses, !c.reason.is_empty(), "{}/{}", a.name, c.name);
            }
        }
        assert_eq!(
            product("dlp", "ocr").paging,
            Some(Paging::Single {
                size: None,
                count: None
            })
        );
        assert_eq!(
            product("iot", "subnets").paging,
            Some(Paging::Offset {
                limit: "pagelength"
            })
        );
    }

    #[test]
    fn a_predefined_or_parent_managed_object_is_locked() {
        let patterns = product("dlp", "data-patterns");
        assert!(patterns.is_locked(&json!({"name": "p", "type": "predefined"})));
        assert!(patterns.is_locked(&json!({"name": "p", "type": "file_property"})));
        assert!(patterns.is_locked(&json!({"name": "p"})));
        assert!(
            patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": true}))
        );
        assert!(
            patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": "yes"}))
        );
        assert!(!patterns
            .is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": false})));
        assert!(
            !patterns.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": null}))
        );
        let checks = product("posture", "checks");
        assert!(checks.is_locked(&json!({"name": "c", "type": "predefined"})));
        assert!(checks.is_locked(&json!({"name": "c"})));
        assert!(!checks.is_locked(&json!({"name": "c", "type": "custom"})));
        let filtering = product("dlp", "data-filtering-profiles");
        assert!(
            filtering.is_locked(&json!({"name": "f", "type": "custom", "is_parent_managed": true}))
        );
        assert!(filtering.is_locked(&json!({"name": "f", "type": "dlp"})));
        assert!(filtering.is_locked(&json!({"name": "f"})));
        assert!(!filtering.is_locked(&json!({"name": "f", "type": "custom"})));
    }

    /// Every collection of an API with a secret field hides it in a
    /// snapshot, and the fixture holds a value there, so the check is not
    /// empty.
    #[test]
    fn no_secret_of_any_secret_bearing_tenant_collection_reaches_the_snapshot() {
        let mut checked = Vec::new();
        for a in TENANT_APIS {
            // `raw` holds what the answer by id adds as well, so a secret
            // that only that answer has is checked like any other.
            for c in a.collections.iter().filter(|c| !c.secrets.is_empty()) {
                let mut items = raw(a.name, c.name);
                c.localize(&mut items, &|_, _| None).unwrap();
                assert!(
                    items.iter().any(|v| c.has_secret(v)),
                    "{}/{}",
                    a.name,
                    c.name
                );
                let text = format!("{:?}", c.canonicalize(c.current(items).unwrap()));
                assert!(!text.contains("example-secret-value"), "{text}");
                assert!(text.contains(crate::snapshot::SECRET_PLACEHOLDER), "{text}");
                checked.push(c.name);
            }
        }
        assert_eq!(
            checked,
            [
                "syslog-profiles",
                "https-profiles",
                "edls",
                "applications",
                "adapters",
                "targets",
                "device-groups",
                "cloud-storage",
                "access-and-data-policy",
                "customization-policy",
                "apnprofiles",
                "deviceidprofiles",
                "ipsecprofiles",
                "tacacs-plus-profiles",
                "useridagents",
                "site-extensions"
            ]
        );
    }

    #[test]
    fn a_log_forwarding_profile_is_named_by_its_display_name() {
        let syslog = product("log-forwarding", "syslog-profiles");
        let items = syslog.canonicalize(raw("log-forwarding", "syslog-profiles"));
        assert_eq!(syslog.name_of(&items[0]), Some("example-syslog"));
        assert!(items[0].get("profileId").is_none() && items[0].get("status").is_none());
        assert_eq!(
            items[0]["destination"]["profileToken"].as_str(),
            Some(crate::snapshot::SECRET_PLACEHOLDER)
        );
        assert_eq!(syslog.name_of(&json!({"destination": "x"})), None);
        assert_eq!(
            syslog.name_of(&json!({"destination": {"displayName": 1}})),
            None
        );
        let listed = syslog
            .listed(&raw("log-forwarding", "syslog-profiles")[0])
            .unwrap();
        assert_eq!(listed.id, "00000000-0000-0000-0000-0000000000e1");
        assert!(syslog.uses_id());
    }

    #[test]
    fn a_site_id_becomes_the_site_name_and_the_top_group_goes() {
        let names = |from: &str, id: &str| match (from, id) {
            ("sites", "32") => Some("example-site".to_string()),
            _ => None,
        };
        let segments = product("iot", "network-segments");
        let mut items = raw("iot", "network-segments");
        segments.localize(&mut items, &names).unwrap();
        let out = segments.canonicalize(items);
        assert_eq!(
            out,
            [
                json!({"name": "example-segment", "description": "An example segment",
                    "site": "example-site"})
            ],
            "no firewall serial number and no server id reaches a snapshot"
        );
        let mut unknown = vec![json!({"name": "s", "siteid": "99"})];
        assert_eq!(
            segments.localize(&mut unknown, &names).unwrap_err(),
            "item 0 names an object of `sites` by an id its listing does not hold"
        );
        let mut empty = vec![
            json!({"name": "s", "siteid": ""}),
            json!({"name": "t", "siteid": null}),
        ];
        segments.localize(&mut empty, &names).unwrap();
        assert_eq!(empty, [json!({"name": "s"}), json!({"name": "t"})]);

        let groups = product("iot", "groups");
        let mut items = raw("iot", "groups");
        items.retain(|v| groups.holds(v));
        groups.localize(&mut items, &names).unwrap();
        assert_eq!(
            groups.canonicalize(items),
            [
                json!({"name": "example-country", "parent": "example-region"}),
                json!({"name": "example-region"}),
            ]
        );
        assert!(!groups.holds(&json!({"name": "example-tenant", "type": "root"})));
        assert!(!groups.holds(&json!({"name": "example-site", "type": "site"})));
    }

    #[test]
    fn a_subnet_listed_once_per_segment_is_one_object() {
        let subnets = product("iot", "subnets");
        let current = subnets.current(raw("iot", "subnets")).unwrap();
        assert_eq!(current.len(), 2);
        let mut differing = raw("iot", "subnets");
        differing[2]
            .as_object_mut()
            .unwrap()
            .insert("description".to_string(), Value::from("another"));
        assert_eq!(
            subnets.current(differing).unwrap_err(),
            "item 2 has the name of an earlier item"
        );
        let sites = product("iot", "sites");
        let twice = vec![json!({"external_id": "s"}), json!({"external_id": "s"})];
        assert!(sites.current(twice).is_err(), "only subnets merge copies");
    }

    #[test]
    fn an_id_of_another_object_is_found_at_any_depth() {
        let profiles = product("dlp", "data-profiles");
        let listed = profiles.canonicalize(raw("dlp", "data-profiles"));
        assert!(!profiles.holds_ids(&listed[0]), "item 71: names, no ids");
        let policies = product("dlp", "endpoint-policies");
        assert!(!policies.holds_ids(&json!({"name": "p", "euc_template_id": null})));
        assert!(policies.holds_ids(&json!({"name": "p", "a": [{"b": {"euc_template_id": "1"}}]})));
        let patterns = product("dlp", "data-patterns");
        assert!(!patterns.holds_ids(&json!({"name": "p", "x": {"id": "1"}})));
    }

    #[test]
    fn an_update_sends_its_own_keys_and_ids_have_a_shape() {
        let roles = product("iam", "custom-roles");
        let role = roles.canonicalize(raw("iam", "custom-roles")).remove(0);
        assert!(role.get("name").is_some());
        assert!(roles.sent_for(true, &role).get("name").is_none());
        assert!(roles.sent_for(false, &role).get("label").is_some());
        assert!(!roles.uses_id() && roles.usable_id(""));
        let patterns = product("dlp", "data-patterns");
        assert!(patterns.usable_id("1001") && patterns.usable_id("a-b_c.d"));
        for bad in ["", ".x", "a/b", "a?b", "1%2F", &"1".repeat(129)] {
            assert!(!patterns.usable_id(bad), "{bad}");
        }
        assert!(!AIRS.collection("topics").unwrap().usable_id("1001"));
        let filtering = product("dlp", "data-filtering-profiles");
        let f = filtering
            .canonicalize(raw("dlp", "data-filtering-profiles"))
            .remove(0);
        assert!(filtering.sent_for(true, &f).get("name").is_none());
    }

    /// Every key the server assigns is in the fixture and is gone from the
    /// snapshot form, and each collection names its objects by the key the
    /// spec gives, so the fixture names come out as they went in.
    #[test]
    fn every_server_key_of_a_product_fixture_is_stripped_and_the_names_are_kept() {
        let table: &[(&str, &str, &[&str], &[&str])] = &[
            (
                "dlp",
                "data-patterns",
                &["id", "version", "tenant_id", "audit_metadata"],
                &["example-credit-card", "example-employee-id"],
            ),
            (
                "dlp",
                "dictionaries",
                &["id", "version", "audit_metadata"],
                &["example-dictionary"],
            ),
            (
                "dlp",
                "document-types",
                &["id", "version", "audit_metadata"],
                &["example-contract"],
            ),
            (
                "dlp",
                "edm-datasets",
                &["id", "tenant_id", "audit_metadata", "index_status"],
                &["example-dataset"],
            ),
            (
                "dlp",
                "data-profiles",
                &["id", "version", "tenant_id", "audit_metadata"],
                &["example-profile"],
            ),
            (
                "dlp",
                "data-filtering-profiles",
                &["id", "version", "tenant_id", "audit_metadata"],
                &["example-profile"],
            ),
            (
                "dlp",
                "peripherals",
                &["id", "version", "audit_metadata"],
                &["example-usb"],
            ),
            (
                "dlp",
                "endpoint-policies",
                &["id", "audit_metadata"],
                &["example-endpoint-policy"],
            ),
            (
                "dlp",
                "ocr",
                &["audit_metadata"],
                &["ngfw", "prisma-access"],
            ),
            (
                "iot",
                "groups",
                &["type", "path"],
                &["example-country", "example-region"],
            ),
            (
                "iot",
                "sites",
                &["siteid", "segmentIdsList"],
                &["example-lab", "example-site"],
            ),
            (
                "iot",
                "network-segments",
                &[
                    "_id",
                    "segmentId",
                    "tenantid",
                    "siteCreation",
                    "firewall",
                    "firewallsList",
                    "siteid",
                ],
                &["example-segment"],
            ),
            (
                "iot",
                "subnets",
                &["segmentId", "parent", "siteid"],
                &["192.0.2.0/24", "198.51.100.0/24"],
            ),
            ("iot", "filters", &["filterId"], &["example-filter"]),
            (
                "iot",
                "custom-attributes",
                &["customAttributeId"],
                &["example-owner"],
            ),
            (
                "log-forwarding",
                "syslog-profiles",
                &["profileId", "status"],
                &["example-syslog"],
            ),
            (
                "log-forwarding",
                "https-profiles",
                &["profileId", "status"],
                &["example-basic", "example-splunk"],
            ),
            (
                "log-forwarding",
                "email-profiles",
                &["profileId", "status"],
                &["example-email"],
            ),
            (
                "posture",
                "checks",
                &["id", "created_at", "updated_at"],
                &["example-custom-check", "example-predefined-check"],
            ),
            (
                "iam",
                "custom-roles",
                &["id", "tsg_id", "aggregated_permissions"],
                &["example_viewer"],
            ),
        ];
        let names = |from: &str, id: &str| match (from, id) {
            ("sites", "32") => Some("example-site".to_string()),
            _ => None,
        };
        let covered: Vec<(&str, &str)> = table.iter().map(|(a, c, _, _)| (*a, *c)).collect();
        let seen: Vec<&str> = TENANT_APIS[..ITEM_27].iter().map(|a| a.name).collect();
        let all: Vec<(&str, &str)> = fixtures::PRODUCTS
            .iter()
            .filter(|(a, _, _)| seen.contains(a))
            .map(|(a, c, _)| (*a, *c))
            .collect();
        assert_eq!(covered, all);
        for (api, name, server, expected) in table {
            let c = product(api, name);
            let mut items = raw(api, name);
            items.retain(|v| c.holds(v));
            for key in *server {
                assert!(
                    items.iter().any(|v| v.get(key).is_some()),
                    "{api}/{name}: the fixture has no `{key}`"
                );
            }
            c.localize(&mut items, &names).unwrap();
            let out = c.canonicalize(c.current(items).unwrap());
            for item in &out {
                for key in *server {
                    assert!(
                        item.get(key).is_none(),
                        "{api}/{name}: `{key}` kept: {item:?}"
                    );
                }
            }
            let shown: Vec<&str> = out.iter().filter_map(|v| c.name_of(v)).collect();
            assert_eq!(shown, *expected, "{api}/{name}");
        }
    }

    /// Each key that holds the id of another DLP object marks the object
    /// on its own, in each DLP collection whose objects can hold one.
    #[test]
    fn every_dlp_id_key_marks_an_object_of_each_collection_that_holds_ids() {
        let holding: Vec<&str> = DLP
            .collections
            .iter()
            .filter(|c| !c.id_keys.is_empty())
            .map(|c| c.name)
            .collect();
        // Since item 71 the ids of data profiles, patterns, dictionaries,
        // and document types are names in a snapshot.
        assert_eq!(holding, ["data-filtering-profiles", "endpoint-policies"]);
        for name in holding {
            let c = product("dlp", name);
            for key in ["euc_template_id", "unique_id", "user_ids", "user_group_ids"] {
                let mut inner = json::Map::new();
                inner.insert(key.to_string(), Value::from("1"));
                let v = json!({"name": "p", "a": [{"b": (Value::Object(inner))}]});
                assert!(c.holds_ids(&v), "{name}: {key}");
            }
        }
        let policy = product("dlp", "endpoint-policies");
        assert!(policy.holds_ids(&json!({"name": "p", "classifiers": {"data_profile_id": 7}})));
    }

    #[test]
    fn a_data_profile_without_a_custom_type_is_locked() {
        let profiles = product("dlp", "data-profiles");
        assert!(profiles.is_locked(&json!({"name": "p", "type": "predefined"})));
        assert!(profiles.is_locked(&json!({"name": "p"})));
        assert!(profiles.is_locked(&json!({"name": "p", "type": ""})));
        assert!(
            profiles.is_locked(&json!({"name": "p", "type": "custom", "is_parent_managed": true}))
        );
        assert!(!profiles.is_locked(&json!({"name": "p", "type": "custom"})));
    }

    #[test]
    fn a_site_id_that_is_no_string_stops_the_listing() {
        let segments = product("iot", "network-segments");
        let names = |_: &str, _: &str| Some("example-site".to_string());
        let mut items = vec![json!({"name": "s", "siteid": 32})];
        assert_eq!(
            segments.localize(&mut items, &names).unwrap_err(),
            "item 0 has a `siteid` that is no string"
        );
    }

    /// Every product collection keeps only the keys of its allowlist, so a
    /// key the server adds later, or one that names a device or a person,
    /// never reaches a snapshot.
    #[test]
    fn every_product_collection_keeps_only_its_allowlisted_keys() {
        for a in &TENANT_APIS[2..] {
            for c in a.collections {
                let keep = c
                    .keep
                    .unwrap_or_else(|| panic!("{}/{} has no keep", a.name, c.name));
                for key in c
                    .sends
                    .into_iter()
                    .flatten()
                    .chain(c.update_sends.into_iter().flatten())
                {
                    assert!(
                        keep.contains(key),
                        "{}/{} sends `{key}` and drops it",
                        a.name,
                        c.name
                    );
                }
                let key = c.name_key.split('.').next().unwrap();
                assert!(
                    keep.contains(&key),
                    "{}/{} drops its name key",
                    a.name,
                    c.name
                );
            }
        }
        let segments = product("iot", "network-segments");
        let out = segments.canonicalize(vec![json!({"name": "seg",
            "firewallsList": ["000000000000001"], "firewallSerial": "000000000000001",
            "devices": [{"serial_number": "000000000000001"}]})]);
        assert_eq!(out, [json!({"name": "seg"})]);
        let patterns = product("dlp", "data-patterns");
        let out = patterns.canonicalize(vec![json!({"id": "1", "name": "p", "type": "custom",
            "license_type": "enterprise", "status": "active", "tenant_id": "0",
            "audit_metadata": {}, "version": 3})]);
        assert_eq!(out, [json!({"name": "p", "type": "custom"})]);
    }

    /// A peripheral's serial number is config and is exported (the user's
    /// decision of 2026-12-15); an HTTPS profile's URI is a secret.
    #[test]
    fn a_peripheral_serial_number_is_kept_and_a_receiver_uri_is_hidden() {
        let hidden = crate::snapshot::SECRET_PLACEHOLDER;
        let peripherals = product("dlp", "peripherals");
        let out = peripherals.canonicalize(vec![json!({"id": "1", "name": "u", "type": "usb",
            "serial_number": "SN-1", "ip_address": "192.0.2.1"})]);
        assert_eq!(out[0]["serial_number"].as_str(), Some("SN-1"));
        assert_eq!(out[0]["ip_address"].as_str(), Some("192.0.2.1"));
        assert!(!peripherals.has_secret(&out[0]));
        let https = product("log-forwarding", "https-profiles");
        let out = https.canonicalize(vec![json!({"profileId": "x", "destination": {
            "displayName": "d", "uri": "https://u:pw@example.com/f?code=1",
            "clientAuthType": "None"}, "logtypes": []})]);
        assert_eq!(out[0]["destination"]["uri"].as_str(), Some(hidden));
        assert!(https.has_secret(&out[0]));
    }

    /// The directory users and groups of a policy scope are ids too.
    #[test]
    fn a_directory_user_or_group_id_marks_an_endpoint_policy() {
        let policies = product("dlp", "endpoint-policies");
        for v in [
            json!({"name": "p", "scope": {"users": {"in": {"ids": [{"unique_id": "S-1"}]}}}}),
            json!({"name": "p", "scope": {"users": {"in": {"user_ids": ["a"]}}}}),
            json!({"name": "p", "scope": {"users": {"nin": {"user_group_ids": ["g"]}}}}),
        ] {
            assert!(policies.holds_ids(&v), "{v:?}");
        }
    }

    /// A deleted data profile is left out; a deprecated pattern stays.
    #[test]
    fn deleted_dlp_objects_are_left_out_and_deprecated_ones_stay() {
        let profiles = product("dlp", "data-profiles");
        let deleted = json!({"name": "p", "type": "custom", "profile_status": "deleted"});
        assert!(profiles.canonicalize(vec![deleted.clone()]).is_empty());
        assert_eq!(
            profiles.current(vec![deleted]).unwrap(),
            Vec::<Value>::new()
        );
        let patterns = product("dlp", "data-patterns");
        let deprecated = json!({"name": "q", "type": "predefined", "status": "deprecated"});
        assert_eq!(patterns.canonicalize(vec![deprecated]).len(), 1);
        assert!(patterns
            .canonical_one(json!({"name": "q", "status": "deleted"}))
            .get("status")
            .is_none());
    }

    /// A data profile names its patterns, dictionaries, and document types
    /// by id at any depth of its detection rules.
    #[test]
    fn the_ids_a_data_profile_holds_are_found_with_their_collections() {
        let profiles = product("dlp", "data-profiles");
        let v = json!({"name": "p", "detection_rules": [{"expression_tree": {
            "rule_item": {"id": "1"},
            "sub_expressions": [{"rule_item": {"id": "2", "edm_dataset_id": "e"}}]}},
            {"multi_profile": {"data_profile_ids": [7]}}]});
        let found = profiles.referenced(&v);
        let shown: Vec<(&str, &str)> = found.iter().map(|(r, name)| (*name, r.to)).collect();
        assert_eq!(
            shown,
            [
                ("1", "data-patterns"),
                ("2", "data-patterns"),
                ("e", "edm-datasets"),
            ]
        );
        // Ids become names at any depth, a number too, and go back as the
        // ids of the target tenant.
        let mut items = vec![v];
        let names = |to: &str, id: &str| match (to, id) {
            ("data-patterns", "1") => Some("ssn".to_string()),
            ("dictionaries", "2") => Some("words".to_string()),
            ("edm-datasets", "e") => Some("staff".to_string()),
            ("data-profiles", "7") => Some("base".to_string()),
            _ => None,
        };
        let twice = |to: &str, name: &str| to == "document-types" && name == "ssn";
        profiles.localize_with(&mut items, &names, &twice).unwrap();
        let text = items[0].to_string();
        for name in ["data-patterns/ssn", "\"words\"", "\"staff\"", "[\"base\"]"] {
            assert!(text.contains(name), "{name}: {text}");
        }
        let known = |to: &str, name: &str| match (to, name) {
            ("data-patterns", "ssn") => Some(("901".to_string(), None)),
            ("document-types", "ssn") => Some(("902".to_string(), None)),
            ("dictionaries", "words") => Some(("903".to_string(), None)),
            ("edm-datasets", "staff") => Some(("904".to_string(), None)),
            ("data-profiles", "base") => Some(("905".to_string(), None)),
            _ => None,
        };
        let sent = profiles
            .fill_refs(items.remove(0), &known)
            .unwrap()
            .to_string();
        for id in ["\"901\"", "\"903\"", "\"904\"", "[905]"] {
            assert!(sent.contains(id), "{id}: {sent}");
        }
        assert!(!sent.contains("902"), "{sent}");
        let roles = product("iam", "custom-roles");
        let role = json!({"name": "r", "permissions": ["x.get", "iam.role.update"],
            "permission_sets": [{"id": "iam.access", "access_types": ["read"]}, {"id": "other"}]});
        assert_eq!(roles.granted(&role), ["iam.access", "iam.role.update"]);
        assert!(!roles.name_ok("..") && !roles.name_ok(" . ") && !roles.name_ok(" "));
        assert!(roles.name_ok("a.b"));
        assert!(product("dlp", "data-patterns").name_ok(".."), "named by id");
        assert!(!product("iot", "sites").name_ok(" "));
    }

    /// A custom role of another tenant service group is marked and locked;
    /// one of the tenant itself is not.
    #[test]
    fn a_role_of_another_tenant_service_group_is_locked() {
        let roles = product("iam", "custom-roles");
        let mut raw = vec![
            json!({"name": "own", "tsg_id": "1"}),
            json!({"name": "up", "tsg_id": "2"}),
            json!({"name": "none"}),
        ];
        roles.own_tenant(&mut raw, "1");
        let out = roles.canonicalize(raw);
        assert_eq!(
            out,
            [
                json!({"name": "none"}),
                json!({"name": "own"}),
                json!({"name": "up", "inherited_from": "2"}),
            ]
        );
        assert_eq!(
            out.iter().map(|v| roles.is_locked(v)).collect::<Vec<_>>(),
            [false, false, true]
        );
    }

    fn duplicates() -> Vec<Value> {
        let body = json::parse(include_str!(
            "../tests/fixtures/api/posture-checks-duplicates.json"
        ));
        match body.unwrap().get_mut("data").map(Value::take) {
            Some(Value::Array(items)) => items,
            _ => panic!("fixture shape"),
        }
    }

    /// A posture check is identified by its name, management type, and
    /// object type together.
    #[test]
    fn a_posture_check_is_keyed_by_name_management_type_and_object_type() {
        let checks = product("posture", "checks");
        let keys: Vec<Option<String>> = duplicates().iter().map(|v| checks.key_of(v)).collect();
        assert_eq!(
            keys[0].as_deref(),
            Some("example-twice (cloud, security_rule)")
        );
        assert_eq!(
            keys[1].as_deref(),
            Some("example-twice (panorama, panorama_security_rule)")
        );
        assert_eq!(
            checks.key_of(&json!({"name": "n"})).as_deref(),
            Some("n (-, -)")
        );
        assert_eq!(checks.key_of(&json!({"type": "custom"})), None);
        assert_eq!(
            checks.key_names(),
            "`name`, `management_type`, and `object_type`"
        );
        let topics = AIRS.collection("topics").unwrap();
        assert_eq!(
            topics.key_of(&json!({"topic_name": "t"})).as_deref(),
            Some("t")
        );
        assert_eq!(topics.key_names(), "`topic_name`");
        let listed = checks.listed(&duplicates()[0]).unwrap();
        assert_eq!(listed.name, "example-twice (cloud, security_rule)");
    }

    /// Copies with one key that are equal after canonicalization are one
    /// object; locked copies with other content are both kept; writable
    /// ones with one key still fail.
    #[test]
    fn copies_of_one_posture_check_merge_or_stay_by_their_content_and_lock() {
        let checks = product("posture", "checks");
        let current = checks.current(duplicates()).unwrap();
        let mut keys: Vec<String> = current.iter().filter_map(|v| checks.key_of(v)).collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "example-differ (cloud, address)",
                "example-differ (cloud, address)",
                "example-equal (ngfw, address)",
                "example-twice (cloud, security_rule)",
                "example-twice (panorama, panorama_security_rule)",
            ]
        );
        let mut custom = duplicates();
        custom.retain(|v| v["name"] == "example-differ");
        for v in custom.iter_mut() {
            v.as_object_mut()
                .unwrap()
                .insert("type".to_string(), json!("custom"));
        }
        assert_eq!(
            checks.current(custom).unwrap_err(),
            "item 1 has the name of an earlier item"
        );
        let out = checks.canonicalize(checks.current(duplicates()).unwrap());
        let again = {
            let mut reversed = duplicates();
            reversed.reverse();
            checks.canonicalize(checks.current(reversed).unwrap())
        };
        assert_eq!(out, again, "the order of the listing does not matter");
    }
    /// Item 45, from a tenant's listing of 75,915 browser applications
    /// (75,832 `catalog`, 77 `localdesktopcatalog`, 6 `private`, and 26
    /// names held twice, all in the catalog): the catalog is shipped
    /// content, and two of its entries may share a name.
    #[test]
    fn a_catalog_application_of_the_browser_is_shipped_and_may_repeat_a_name() {
        let apps = product("browser", "applications");
        let app = |name: &str, kind: Option<&str>, catalog: &str| {
            let mut v = json!({"id": (format!("id-{name}-{catalog}")), "name": name,
                               "classification": "Sanctioned", "tags": [],
                               "catalog_name": catalog});
            if let Some(kind) = kind {
                v.as_object_mut()
                    .unwrap()
                    .insert("type".to_string(), json!(kind));
            }
            v
        };
        for kind in ["custom", "private", "non-web", "localdesktopcustom"] {
            let own = app("mine", Some(kind), "");
            assert!(!apps.is_locked(&own), "{kind}");
            assert!(!apps.ships(&own, &BTreeSet::new()), "{kind}");
        }
        // The vendor's types, and a type this version does not know.
        for kind in ["catalog", "localdesktopcatalog", "something-new"] {
            let shipped = app("theirs", Some(kind), "c");
            assert!(apps.is_locked(&shipped), "{kind}");
            assert!(apps.ships(&shipped, &BTreeSet::new()), "{kind}");
        }
        // Two catalog entries of one name do not stop the listing. A
        // snapshot keeps the name, type, classification, and tags of a
        // catalog entry, so two that differ only in their catalog are one
        // entry there, and two that differ in what is kept are both kept.
        let mut blocked = app("Portal", Some("catalog"), "portal-ap");
        blocked
            .as_object_mut()
            .unwrap()
            .insert("classification".to_string(), json!("Unsanctioned"));
        let listing = vec![
            app("Portal", Some("catalog"), "portal-eu"),
            app("mine", Some("private"), ""),
            app("Portal", Some("catalog"), "portal-us"),
            blocked,
        ];
        let current = apps.current(listing.clone()).unwrap();
        assert_eq!(current.len(), 3);
        let portals = current.iter().filter(|v| v["name"] == "Portal");
        assert_eq!(portals.count(), 2);
        let mut reversed = listing.clone();
        reversed.reverse();
        assert_eq!(
            apps.canonicalize(current),
            apps.canonicalize(apps.current(reversed).unwrap())
        );
        // Two applications of a tenant's own with one name still stop it.
        let twice = vec![
            app("mine", Some("private"), ""),
            app("mine", Some("custom"), "x"),
        ];
        assert_eq!(
            apps.current(twice).unwrap_err(),
            "item 1 has the name of an earlier item"
        );
        assert_eq!(crate::scope::api("browser").unwrap().page_size, 1000);
    }

    /// Security review of item 45.
    mod rev45_sec {
        use super::*;

        /// A lock fails safe: an application whose listing gives no
        /// `type` (or one that is no string) is not known to be the
        /// tenant's own, so it is locked, as every other `Lock::Other`
        /// of this file is paired with `Lock::Empty`.
        #[test]
        fn rev45_sec_a_browser_application_without_a_type_is_locked() {
            let apps = product("browser", "applications");
            for (case, item) in [
                ("no type", json!({"id": "a-1", "name": "unknown"})),
                (
                    "null",
                    json!({"id": "a-1", "name": "unknown", "type": null}),
                ),
                ("empty", json!({"id": "a-1", "name": "unknown", "type": ""})),
            ] {
                assert!(apps.is_locked(&item), "{case}");
                assert!(apps.ships(&item, &BTreeSet::new()), "{case}");
            }
        }
    }

    mod item_27 {
        use super::*;

        /// The names of the fixture objects of an API by collection and id,
        /// as an export knows them from the listings.
        pub(super) fn names(api: &'static str) -> impl Fn(&str, &str) -> Option<String> {
            let mut known: BTreeMap<(String, String), String> = BTreeMap::new();
            let own = super::super::api(api).unwrap();
            for c in own.collections {
                for item in raw(api, c.name) {
                    let id = item.get(c.id_key).and_then(Value::as_str);
                    if let (Some(id), Some(name)) = (id, c.key_of(&item)) {
                        known.insert((c.name.to_string(), id.to_string()), name);
                    }
                }
            }
            // What the collections name in another API.
            let targets = own.collections.iter().flat_map(|c| c.refs);
            for to in targets.map(|r| r.to).filter(|to| to.contains(':')) {
                let (home, of) = home_of(api, to);
                let home = super::super::api(home).unwrap();
                let c = home.collection(of).unwrap();
                for item in raw(home.name, of) {
                    let id = item.get(c.id_key).and_then(Value::as_str);
                    if let (Some(id), Some(name)) = (id, c.key_of(&item)) {
                        known.insert((to.to_string(), id.to_string()), name);
                    }
                }
            }
            move |from: &str, id: &str| known.get(&(from.to_string(), id.to_string())).cloned()
        }

        /// The snapshot form of a fixture.
        pub(super) fn exported(api: &'static str, name: &str) -> Vec<Value> {
            let c = product(api, name);
            let mut items = raw(api, name);
            c.localize(&mut items, &names(api)).unwrap();
            c.canonicalize(c.current(items).unwrap())
        }

        #[test]
        fn an_api_no_tenant_answered_counts_every_first_page_failure_but_401_as_absent() {
            let unseen: Vec<&str> = TENANT_APIS
                .iter()
                .filter(|a| a.unseen)
                .map(|a| a.name)
                .collect();
            assert_eq!(
                unseen,
                [
                    "agentless-access",
                    "ztna-connector",
                    "airs-model-security",
                    "tls-protect",
                ]
            );
            for api in TENANT_APIS.iter().filter(|a| a.unseen) {
                assert_eq!(api.absent_when, [403, 404], "{}", api.name);
                for status in [400, 403, 404, 424, 500, 503] {
                    assert!(api.absent(status), "{} {status}", api.name);
                }
                assert!(!api.absent(401) && !api.absent(429), "{}", api.name);
            }
            // An API that was seen to answer fails on what no tenant
            // without the product was seen to give.
            let seen: Vec<&str> = TENANT_APIS
                .iter()
                .filter(|a| !a.unseen)
                .map(|a| a.name)
                .collect();
            assert_eq!(
                seen,
                [
                    "airs",
                    "setup",
                    "dlp",
                    "iot",
                    "log-forwarding",
                    "posture",
                    "iam",
                    "adns",
                    "compliance",
                    "airs-red-teaming",
                    "browser",
                    "sdwan"
                ]
            );
            for api in TENANT_APIS.iter().filter(|a| !a.unseen) {
                for status in [424, 500, 502, 503] {
                    assert!(!api.absent(status), "{} {status}", api.name);
                }
                let optional = api.name != "setup";
                assert_eq!(api.absent(403) && api.absent(404), optional, "{}", api.name);
            }
            // One request tells that a tenant lacks a product of item 27,
            // seen or not, and every API with a session call is asked so.
            for api in TENANT_APIS {
                let once = api.unseen || api.session_path.is_some();
                assert!(!once || api.asked_once, "{}", api.name);
            }
            let once: Vec<&str> = TENANT_APIS
                .iter()
                .filter(|a| a.asked_once && !a.unseen)
                .map(|a| a.name)
                .collect();
            assert_eq!(
                once,
                ["adns", "compliance", "airs-red-teaming", "browser", "sdwan"]
            );
        }

        /// Prisma SD-WAN answered the lab tenant on 2026-12-15, and a
        /// tenant service group without it answered the profile call with
        /// HTTP 400, so that status means the product is absent and a 5xx
        /// is a failure again.
        #[test]
        fn sdwan_was_seen_and_counts_400_403_and_404_as_absent() {
            let api = &crate::sdwan::SDWAN;
            assert!(!api.unseen);
            assert_eq!(api.absent_when, [400, 403, 404]);
            for status in [400, 403, 404] {
                assert!(api.absent(status), "{status}");
            }
            for status in [401, 424, 429, 500, 502, 503] {
                assert!(!api.absent(status), "{status}");
            }
        }

        /// What each collection of the APIs of item 27 lets an import do.
        #[test]
        fn the_apis_of_item_27_say_what_is_written_and_what_never_is() {
            let table: Vec<(&str, &str, bool, bool, bool)> = TENANT_APIS[ITEM_27..]
                .iter()
                .flat_map(|a| {
                    a.collections
                        .iter()
                        .map(move |c| (a.name, c.name, c.creates, c.changes, c.deletes))
                })
                .collect();
            assert_eq!(
                table,
                [
                    ("adns", "ca-certs", true, false, true),
                    ("adns", "edls", true, true, true),
                    ("adns", "custom-fqdns", true, true, true),
                    ("adns", "internal-domains", true, true, true),
                    ("adns", "misconfigured-domains", true, true, true),
                    ("adns", "profiles", true, true, true),
                    ("adns", "connection-sources", true, true, true),
                    ("adns", "connection-source-subnets", true, false, true),
                    ("adns", "security-policy-rules", true, true, true),
                    ("agentless-access", "application-profiles", true, true, true),
                    ("agentless-access", "applications", true, true, true),
                    ("agentless-access", "application-groups", true, true, true),
                    ("agentless-access", "application-policies", true, true, true),
                    ("compliance", "definitions", true, true, true),
                    ("ztna-connector", "connector-groups", true, true, false),
                    ("ztna-connector", "connectors", true, true, false),
                    ("ztna-connector", "applications", true, true, true),
                    ("ztna-connector", "subnets", true, true, true),
                    ("ztna-connector", "wildcards", true, true, true),
                    ("airs-model-security", "security-groups", true, true, true),
                    (
                        "airs-model-security",
                        "supply-chain-security-groups",
                        true,
                        true,
                        true
                    ),
                    ("airs-model-security", "custom-rules", true, true, false),
                    (
                        "airs-model-security",
                        "custom-rule-assignments",
                        true,
                        false,
                        true
                    ),
                    ("airs-model-security", "rule-instances", true, true, false),
                    ("airs-red-teaming", "adapters", true, true, true),
                    ("airs-red-teaming", "targets", true, true, true),
                    ("airs-red-teaming", "property-names", true, false, false),
                    ("airs-red-teaming", "property-values", true, false, false),
                    ("airs-red-teaming", "custom-prompt-sets", true, true, false),
                    ("airs-red-teaming", "custom-prompts", true, true, true),
                    ("browser", "user-groups", true, false, true),
                    ("browser", "users", false, false, false),
                    ("browser", "user-group-members", true, false, true),
                    ("browser", "tags", true, false, true),
                    ("browser", "applications", true, true, true),
                    ("browser", "catalog-applications", false, true, false),
                    ("browser", "application-groups", true, true, true),
                    ("browser", "device-groups", true, true, true),
                    ("browser", "cloud-storage", true, true, true),
                    ("browser", "sign-in-policy", true, true, true),
                    ("browser", "sign-in-policy-order", false, true, false),
                    ("browser", "security-policy", true, true, true),
                    ("browser", "security-policy-order", false, true, false),
                    ("browser", "access-and-data-policy", true, true, true),
                    (
                        "browser",
                        "access-and-data-policy-order",
                        false,
                        true,
                        false
                    ),
                    ("browser", "customization-policy", true, true, true),
                    ("browser", "customization-policy-order", false, true, false),
                    ("tls-protect", "tags", true, false, true),
                    ("tls-protect", "issuer-policies", true, true, true),
                    ("tls-protect", "tag-values", true, false, false),
                    ("tls-protect", "issuing-templates", false, false, false),
                    ("tls-protect", "request-approval-rules", false, false, false),
                    (
                        "tls-protect",
                        "revocation-approval-rules",
                        false,
                        false,
                        false
                    ),
                    ("tls-protect", "auto-renewal", false, true, false),
                    (
                        "tls-protect",
                        "expiration-notifications",
                        false,
                        true,
                        false
                    ),
                    ("tls-protect", "updates-config", false, true, false),
                    ("sdwan", "networkcontexts", true, true, true),
                    ("sdwan", "securityzones", true, true, true),
                    ("sdwan", "natzones", true, true, true),
                    ("sdwan", "natpolicypools", true, true, true),
                    ("sdwan", "natglobalprefixes", true, true, true),
                    ("sdwan", "natlocalprefixes", true, true, true),
                    ("sdwan", "networkpolicyglobalprefixes", true, true, true),
                    ("sdwan", "networkpolicylocalprefixes", true, true, true),
                    ("sdwan", "prioritypolicyglobalprefixes", true, true, true),
                    ("sdwan", "prioritypolicylocalprefixes", true, true, true),
                    (
                        "sdwan",
                        "ngfwsecuritypolicyglobalprefixes",
                        true,
                        true,
                        true
                    ),
                    ("sdwan", "ngfwsecuritypolicylocalprefixes", true, true, true),
                    ("sdwan", "globalprefixfilters", true, true, true),
                    ("sdwan", "localprefixfilters", true, true, true),
                    ("sdwan", "ipfixcollectorcontexts", true, true, true),
                    ("sdwan", "ipfixfiltercontexts", true, true, true),
                    ("sdwan", "ipfixglobalprefixes", true, true, true),
                    ("sdwan", "ipfixlocalprefixes", true, true, true),
                    ("sdwan", "ipfixtemplates", true, true, true),
                    ("sdwan", "ipfixprofiles", true, true, true),
                    ("sdwan", "dnsserviceroles", true, true, true),
                    ("sdwan", "dnsserviceprofiles", true, true, true),
                    ("sdwan", "elementsystemlimitprofiles", true, true, true),
                    ("sdwan", "pathgroups", true, true, true),
                    ("sdwan", "wannetworks", true, true, true),
                    ("sdwan", "wanoverlays", true, true, true),
                    ("sdwan", "vrfcontexts", true, true, true),
                    ("sdwan", "vrfcontextprofiles", true, true, true),
                    ("sdwan", "probeconfigs", true, true, true),
                    ("sdwan", "probeprofiles", true, true, true),
                    ("sdwan", "waninterfacelabels", false, true, false),
                    ("sdwan", "perfmgmtthresholdprofiles", true, true, true),
                    ("sdwan", "natpolicysets", true, true, true),
                    ("sdwan", "networkpolicysets", true, true, true),
                    ("sdwan", "prioritypolicysets", true, true, true),
                    ("sdwan", "ngfwsecuritypolicysets", true, true, true),
                    ("sdwan", "perfmgmtpolicysets", true, true, true),
                    ("sdwan", "natpolicysetstacks", true, true, true),
                    ("sdwan", "networkpolicysetstacks", true, true, true),
                    ("sdwan", "prioritypolicysetstacks", true, true, true),
                    ("sdwan", "ngfwsecuritypolicysetstacks", true, true, true),
                    ("sdwan", "perfmgmtpolicysetstacks", true, true, true),
                    ("sdwan", "securityprofilegroups", true, true, true),
                    ("sdwan", "syslogserverprofiles", true, true, true),
                    ("sdwan", "ntp-templates", true, true, true),
                    ("sdwan", "apnprofiles", true, true, true),
                    ("sdwan", "deviceidprofiles", true, true, true),
                    ("sdwan", "ipsecprofiles", true, true, true),
                    ("sdwan", "tacacs-plus-profiles", true, true, true),
                    ("sdwan", "servicelabels", true, true, true),
                    ("sdwan", "multicastpeergroups", true, true, true),
                    ("sdwan", "securitypolicysets", true, true, true),
                    ("sdwan", "policysets", true, true, true),
                    ("sdwan", "sites", true, true, false),
                    ("sdwan", "serviceendpoints", true, true, true),
                    ("sdwan", "servicebindingmaps", true, true, true),
                    ("sdwan", "sites-service-binding", false, true, false),
                    ("sdwan", "useridagents", true, true, true),
                    ("sdwan", "appdefs", false, false, false),
                    ("sdwan", "appdefs-custom", true, true, true),
                    ("sdwan", "networkpolicyrules", true, true, true),
                    ("sdwan", "prioritypolicyrules", true, true, true),
                    ("sdwan", "natpolicyrules", true, true, true),
                    ("sdwan", "ngfwsecuritypolicyrules", true, true, true),
                    ("sdwan", "perfmgmtpolicyrules", true, true, true),
                    ("sdwan", "natpolicyset-order", false, true, false),
                    ("sdwan", "ngfwsecuritypolicyset-order", false, true, false),
                    ("sdwan", "perfmgmtpolicyset-order", false, true, false),
                    ("sdwan", "securitypolicyrules", true, true, true),
                    ("sdwan", "securitypolicyset-order", false, true, false),
                    ("sdwan", "policyrules", true, true, true),
                    ("sdwan", "eventcorrelationpolicysets", true, true, true),
                    ("sdwan", "eventcorrelationpolicyrules", true, true, true),
                    (
                        "sdwan",
                        "eventcorrelationpolicyset-order",
                        false,
                        true,
                        false
                    ),
                    ("sdwan", "enterpriseprefixset", false, true, false),
                    ("sdwan", "site-waninterfaces", true, true, true),
                    ("sdwan", "site-lannetworks", true, true, true),
                    ("sdwan", "site-dhcpservers", true, true, true),
                    ("sdwan", "site-hubclusters", true, true, true),
                    ("sdwan", "site-spokeclusters", true, true, true),
                    ("sdwan", "site-securityzones", true, true, true),
                    ("sdwan", "site-natlocalprefixes", true, true, true),
                    ("sdwan", "site-networkpolicylocalprefixes", true, true, true),
                    (
                        "sdwan",
                        "site-prioritypolicylocalprefixes",
                        true,
                        true,
                        true
                    ),
                    (
                        "sdwan",
                        "site-ngfwsecuritypolicylocalprefixes",
                        true,
                        true,
                        true
                    ),
                    ("sdwan", "site-ipfixlocalprefixes", true, true, true),
                    ("sdwan", "site-prefixfilters", true, true, true),
                    ("sdwan", "site-multicastsourcesiteconfigs", true, true, true),
                    ("sdwan", "site-demsiteconfigs", true, true, false),
                    ("sdwan", "site-deviceidconfigs", true, true, false),
                    ("sdwan", "site-extensions", true, true, true),
                    (
                        "sdwan",
                        "site-pathprefixdistributionfilters",
                        true,
                        true,
                        true
                    ),
                    (
                        "sdwan",
                        "site-pathprefixdistributionfilterassociation",
                        true,
                        true,
                        true
                    ),
                    (
                        "sdwan",
                        "site-prefixdistributionspokelists",
                        true,
                        true,
                        true
                    ),
                    ("sdwan", "site-prismaaccess-configs", true, true, true),
                    ("sdwan", "site-ciphers", true, true, false),
                ]
            );
            for a in &TENANT_APIS[ITEM_27..] {
                for c in a.collections {
                    let refuses = !(c.creates && c.changes && c.deletes);
                    assert_eq!(refuses, !c.reason.is_empty(), "{}/{}", a.name, c.name);
                    assert_eq!(c.id_shape, IdShape::Token, "{}/{}", a.name, c.name);
                    assert!(!c.every_revision_listed, "{}/{}", a.name, c.name);
                }
            }
            let effects: Vec<(&str, Effect, Option<&str>)> = TENANT_APIS[ITEM_27..]
                .iter()
                .map(|a| (a.name, a.effect, a.region_header))
                .collect();
            assert_eq!(
                effects,
                [
                    ("adns", Effect::Unknown, None),
                    ("agentless-access", Effect::Unknown, None),
                    ("compliance", Effect::Candidate, Some("X-PANW-Region")),
                    ("ztna-connector", Effect::Unknown, Some("x-panw-region")),
                    ("airs-model-security", Effect::Unknown, None),
                    ("airs-red-teaming", Effect::Unknown, None),
                    ("browser", Effect::Candidate, None),
                    ("tls-protect", Effect::Unknown, None),
                    ("sdwan", Effect::Unknown, None),
                ]
            );
        }

        /// The ids the fixtures use all have this form, so the check below
        /// finds one that was left in a file.
        const FIXTURE_ID: &str = "00000000-0000-4000-8000-";

        /// No id a listing gives reaches a snapshot: a reference holds the
        /// name of its object. The exceptions are ids of catalogs and
        /// directories no listing of the API holds, which `id_keys` mark
        /// where a write would carry them into another tenant.
        /// What the review of the rest of item 28 took out of a snapshot,
        /// from the fixtures: the relay agent ids of a LAN network, the
        /// resource ids of an event correlation rule, the DLP profile id of
        /// a browser rule, and the script of an adapter.
        #[test]
        fn the_fixtures_lose_what_the_review_took_out() {
            let text = |api: &'static str, name: &'static str| {
                crate::yaml::emit(&Value::Array(exported(api, name)))
            };
            let lan = text("sdwan", "site-lannetworks");
            assert!(
                lan.contains("option_82") && lan.contains("reforwarding_policy"),
                "{lan}"
            );
            // Item 71: the ids a relay adds are config like the rest.
            assert!(
                lan.contains("remote_id") && lan.contains("circuit_id"),
                "{lan}"
            );
            let event = text("sdwan", "eventcorrelationpolicyrules");
            assert!(
                event.contains("resource_type") && event.contains("resource_ids"),
                "{event}"
            );
            let rule = text("browser", "access-and-data-policy");
            assert!(rule.contains("profileId: example-profile"), "{rule}");
            assert!(
                rule.contains("customHeaderName: X-Managed-Browser")
                    && rule.contains("customHeaderValue: <secret not exported>"),
                "{rule}"
            );
            let adapter = text("airs-red-teaming", "adapters");
            assert!(
                adapter.contains("script_b64: <secret not exported>"),
                "{adapter}"
            );
            assert!(
                adapter.contains("key: API_KEY") && adapter.contains("type: SECRET"),
                "{adapter}"
            );
            // Every URL of a rule that carries user info is hidden.
            for policy in [
                "security-policy",
                "access-and-data-policy",
                "customization-policy",
            ] {
                let rule = text("browser", policy);
                assert!(!rule.contains("user:"), "{policy}: {rule}");
            }
        }

        #[test]
        fn no_listed_id_of_a_fixture_reaches_the_snapshot() {
            let kept: &[(&str, &str, &str)] = &[
                ("adns", "profiles", "category_id"),
                // The ids of the customer's own Entra tenant and client.
                ("browser", "cloud-storage", "tenantId"),
                ("browser", "cloud-storage", "clientId"),
            ];
            for api in &TENANT_APIS[ITEM_27..] {
                for c in api.collections {
                    let items = exported(api.name, c.name);
                    assert!(!items.is_empty(), "{}/{}", api.name, c.name);
                    for item in &items {
                        assert!(c.key_of(item).is_some(), "{}/{}", api.name, c.name);
                        let mut text = item.to_string();
                        for (_, _, key) in kept
                            .iter()
                            .filter(|(a, n, _)| *a == api.name && *n == c.name)
                        {
                            assert!(text.contains(key), "{}/{}: no {key}", api.name, c.name);
                            text = text
                                .split_inclusive(',')
                                .filter(|part| !part.contains(key))
                                .collect();
                        }
                        // An id under one of the collection's `id_keys`
                        // stays, and marks the object for its own tenant.
                        for key in c.id_keys {
                            text = text
                                .split_inclusive(',')
                                .filter(|part| !part.contains(&format!("\"{key}\"")))
                                .collect();
                        }
                        assert!(
                            !text.contains(FIXTURE_ID),
                            "{}/{} keeps an id: {text}",
                            api.name,
                            c.name
                        );
                        assert!(!text.contains("example-secret-value"), "{text}");
                        for key in c.strip.iter().filter(|k| !k.contains('.')) {
                            assert!(item.get(key).is_none(), "{}/{}: {key}", api.name, c.name);
                        }
                    }
                }
            }
        }

        #[test]
        fn a_listed_id_becomes_the_name_of_its_object_and_a_write_puts_the_id_back() {
            let sources = exported("adns", "connection-sources");
            assert_eq!(
                sources,
                [
                    json!({"name": "example-source", "description": "example-description",
                    "is_dynamic_ip": true, "profile_id": "example-profile", "type": "Custom"})
                ]
            );
            let c = product("adns", "connection-sources");
            assert_eq!(
                c.referenced(&sources[0])
                    .iter()
                    .map(|(r, n)| (r.to, *n))
                    .collect::<Vec<_>>(),
                [("profiles", "example-profile")]
            );
            let known = |to: &str, name: &str| match (to, name) {
                ("profiles", "example-profile") => Some(("target-id".to_string(), None)),
                _ => None,
            };
            let body = c.write_body(&sources[0], &known).unwrap();
            assert_eq!(body["profile_id"], "target-id");
            let err = c.write_body(&sources[0], &|_, _| None).unwrap_err();
            assert_eq!(
                err,
                "a reference under `` names an object of `profiles` whose id in the tenant is \
                 not known"
            );
            assert!(!err.contains("example"));
            // A raw item holds ids, which are no names of other objects.
            let raw = &raw("adns", "connection-sources")[0];
            assert!(c.listed(raw).unwrap().names.is_empty());
        }

        #[test]
        fn an_array_of_ids_and_a_comma_list_of_ids_are_swapped_member_by_member() {
            let groups = exported("agentless-access", "application-groups");
            assert_eq!(
                groups[0]["app_ids"],
                json!(["example-web-app", "example-ssh-app"])
            );
            let c = product("agentless-access", "application-groups");
            let body = c
                .write_body(&groups[0], &|_, name| Some((format!("id-of-{name}"), None)))
                .unwrap();
            assert_eq!(
                body["app_ids"],
                json!(["id-of-example-web-app", "id-of-example-ssh-app"])
            );
            let mut holder = json!({"group": "a1, b2"});
            swap_each(
                RefForm::IdsWithCommas,
                true,
                holder.as_object_mut().unwrap(),
                "group",
                &mut |id| Ok(format!("<{id}>")),
            )
            .unwrap();
            assert_eq!(holder, json!({"group": "<a1>,<b2>"}));
            assert_eq!(
                swap_values(RefForm::IdsWithCommas, holder.get("group")),
                ["<a1>", "<b2>"]
            );
        }

        /// An id the listings do not hold stays as it is, and a write of
        /// the object then finds no object of that name.
        #[test]
        fn an_id_no_listing_holds_stays_and_cannot_be_written() {
            let c = product("adns", "connection-sources");
            let mut items = vec![json!({"id": "s1", "name": "s", "profile_id": "gone-id"})];
            c.localize(&mut items, &|_, _| None).unwrap();
            assert_eq!(items[0]["profile_id"], "gone-id");
            let wanted = c.canonical_one(items.remove(0));
            assert!(c.write_body(&wanted, &|_, _| None).is_err());
        }

        /// A DNS profile names its lists by id and name; a snapshot keeps
        /// the name, and a write sends the id alone, as the request schema
        /// has it.
        #[test]
        fn an_override_keeps_the_name_and_is_sent_with_the_id_alone() {
            let profiles = exported("adns", "profiles");
            let custom = profiles
                .iter()
                .find(|p| p["name"] == "example-profile")
                .unwrap();
            assert_eq!(
                custom["edl_overrides"],
                json!([{"action": "allow", "is_custom_sinkhole": true, "name": "example-edl"}])
            );
            let c = product("adns", "profiles");
            let body = c
                .write_body(custom, &|to, name| Some((format!("{to}:{name}"), None)))
                .unwrap();
            assert_eq!(
                body["edl_overrides"],
                json!([{"action": "allow", "is_custom_sinkhole": true, "id": "edls:example-edl"}])
            );
            assert_eq!(
                body["custom_fqdn_overrides"][0]["id"],
                "custom-fqdns:example-fqdns"
            );
            assert!(c.is_locked(&profiles[0]) != c.is_locked(&profiles[1]));
            assert!(c.holds_ids(&json!({"edl_overrides": [{"custom_sinkhole_id": "x"}]})));
            assert!(!c.holds_ids(custom));
        }

        /// A listing says that an object has a secret without giving it:
        /// the snapshot then holds the placeholder, so the object is never
        /// written.
        #[test]
        fn a_flag_for_a_secret_the_listing_leaves_out_becomes_the_placeholder() {
            let hidden = crate::snapshot::SECRET_PLACEHOLDER;
            let edls = exported("adns", "edls");
            let c = product("adns", "edls");
            let with: Vec<bool> = edls.iter().map(|e| c.has_secret(e)).collect();
            assert_eq!(with, [true, false, true], "{edls:?}");
            assert_eq!(edls[2]["url"], hidden, "a URL with user info is a secret");
            assert_eq!(edls[0]["password"], hidden);
            assert_eq!(edls[0]["ca_cert_id"], "example-ca");
            assert!(edls.iter().all(|e| e.get("has_password").is_none()));
            let apps = exported("agentless-access", "applications");
            let ssh = apps.iter().find(|a| a["type"] == "ssh").unwrap();
            assert_eq!(
                ssh["ssh_settings"],
                json!({"credentials": {"username": "example-username"},
                    "host_key": "example-host-key", "private_key": hidden})
            );
            let apps_c = product("agentless-access", "applications");
            assert!(apps_c.has_secret(ssh));
            let web = apps.iter().find(|a| a["type"] == "private_webapp").unwrap();
            assert!(!apps_c.has_secret(web));
            let domain = &web["webapp_settings"]["access_domains"][0];
            assert!(domain.get("fqdn_id").is_none() && domain.get("generated_cname").is_none());
            assert!(web["destinations"][0].get("id").is_none());
            assert!(web.get("app_group_ids").is_none());
        }

        /// A connector's tokens and addresses never reach a snapshot, and
        /// what names connector groups holds their names.
        #[test]
        fn a_connector_keeps_its_name_and_group_and_an_application_names_its_groups() {
            assert_eq!(
                exported("ztna-connector", "connectors"),
                [
                    json!({"name": "example-connector", "description": "example-description",
                    "group": "example-connector-group"})
                ]
            );
            let apps = exported("ztna-connector", "applications");
            assert_eq!(
                apps[0]["group"],
                "example-connector-group,example-second-group"
            );
            let c = product("ztna-connector", "applications");
            let named: Vec<&str> = c.referenced(&apps[0]).iter().map(|(_, n)| *n).collect();
            assert_eq!(named, ["example-connector-group", "example-second-group"]);
            let body = c
                .write_body(&apps[0], &|_, name| Some((format!("<{name}>"), None)))
                .unwrap();
            assert_eq!(
                body["group"],
                "<example-connector-group>,<example-second-group>"
            );
            let groups = exported("ztna-connector", "connector-groups");
            assert!(groups.iter().all(|g| g.get("token_secret").is_none()));
        }

        /// What the server keeps after a delete or an archive is no config.
        #[test]
        fn tombstones_and_archived_objects_are_left_out() {
            for (api, name, kept) in [
                (
                    "airs-model-security",
                    "security-groups",
                    "example-security-group",
                ),
                ("airs-model-security", "custom-rules", "example-custom-rule"),
                (
                    "airs-red-teaming",
                    "custom-prompt-sets",
                    "example-prompt-set",
                ),
            ] {
                assert_eq!(raw(api, name).len(), 2, "{api}/{name}");
                let names: Vec<String> = exported(api, name)
                    .iter()
                    .map(|v| v["name"].as_str().unwrap().to_string())
                    .collect();
                assert_eq!(names, [kept], "{api}/{name}");
            }
            let sets = exported("airs-red-teaming", "custom-prompt-sets");
            assert_eq!(sets[0]["language"], "example-code");
            let targets = exported("airs-red-teaming", "targets");
            assert_eq!(targets[0]["adapter_uuid"], "example-adapter");
        }

        /// scmuggler never pushes, publishes, or discards: no path of any
        /// tenant API names such an action.
        #[test]
        fn no_tenant_api_path_publishes_pushes_or_discards() {
            for api in TENANT_APIS {
                for c in api.collections {
                    for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                        let lower = path.to_ascii_lowercase();
                        // The upload of a certificate is the create.
                        let lower = lower.replace("ca-certs:upload", "ca-certs");
                        for action in ["publish", "discard", "push", ":", "release", "enable"] {
                            assert!(!lower.contains(action), "{path}");
                        }
                    }
                }
            }
        }

        /// A browser policy is the list of its rules and sections with
        /// their positions; a baseline rule is locked.
        #[test]
        fn a_browser_policy_keeps_its_order_as_positions() {
            let order = exported("browser", "security-policy-order");
            assert_eq!(
                order[0]["positions"],
                json!([
                    {"type": "Rule", "id": "example-security-rule (Rule)"},
                    {"type": "Section", "id": "example-section (Section)"},
                ])
            );
            let policy = exported("browser", "security-policy");
            let c = product("browser", "security-policy");
            assert!(c.stands(&policy[0]) && !c.stands(&policy[2]));
            assert!(!c.is_locked(&policy[0]), "item 72: a baseline is changed");
            let groups = exported("browser", "application-groups");
            assert_eq!(
                groups[0]["applications"],
                json!(["example-private-app", "example-custom-app"])
            );
            let apps = exported("browser", "applications");
            assert_eq!(apps[0]["tags"], json!(["example-app-tag"]));
            let users = product("browser", "user-groups");
            assert!(users.is_locked(&json!({"name": "g", "provider": "sso"})));
            assert!(!users.is_locked(&json!({"name": "g", "provider": "local"})));
            let devices = exported("browser", "device-groups");
            assert_eq!(
                devices[0]["attributes"]["serialNumber"]["serials"],
                json!([(crate::snapshot::SECRET_PLACEHOLDER)])
            );
            assert!(devices[0].get("devices").is_none());
        }

        /// A policy set stack holds its sets in order, by name, and a
        /// site names its stacks and profiles by name.
        #[test]
        fn an_sdwan_stack_names_its_sets_and_a_site_names_its_stacks() {
            let stacks = exported("sdwan", "natpolicysetstacks");
            assert_eq!(stacks[0]["policyset_ids"], json!(["example-natpolicysets"]));
            let site = &exported("sdwan", "sites")[0];
            assert_eq!(site["nat_policysetstack_id"], "example-natpolicysetstacks");
            assert_eq!(site["vrf_context_profile_id"], "example-vrfcontextprofiles");
            let sites = product("sdwan", "sites");
            assert!(!sites.holds_ids(site), "item 71: every id is a name");
            assert!(sites.creates && sites.changes && !sites.deletes);
            let endpoints = exported("sdwan", "serviceendpoints");
            assert_eq!(endpoints[0]["site_id"], "example-sites");
            for c in crate::sdwan::SDWAN.collections {
                for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                    let rest = path.strip_prefix("/sdwan/v").unwrap_or(path);
                    // Only the id of the object a rule belongs to is a
                    // variable part of a path.
                    let fixed = |family: &str| match c.within {
                        Some(_) => family.matches('{').count() == 1 && family.contains(PARENT),
                        None => !family.contains('{'),
                    };
                    let versioned = rest.split_once("/api/").is_some_and(|(version, family)| {
                        version.split('.').all(|n| n.parse::<u8>().is_ok()) && fixed(family)
                    });
                    assert!(path.is_empty() || versioned, "{path}");
                }
                assert_eq!(c.body_etag, Some("_etag"), "{}", c.name);
                assert!(
                    c.strip.contains(&"_etag") && c.strip.contains(&"id"),
                    "{}",
                    c.name
                );
            }
            let stacks = product("sdwan", "natpolicysetstacks");
            assert!(stacks.is_locked(&json!({"name": "s", "default_policysetstack": true})));
            assert!(!stacks.is_locked(&json!({"name": "s", "default_policysetstack": false})));
        }

        #[test]
        fn a_predefined_framework_and_a_read_only_profile_are_locked() {
            let frameworks = product("compliance", "definitions");
            assert!(!frameworks.is_locked(&json!({"name": "f", "category": "CCF"})));
            assert!(frameworks.is_locked(&json!({"name": "f", "category": "PCF"})));
            assert!(frameworks.is_locked(&json!({"name": "f", "category": "NEW"})));
            assert!(frameworks.is_locked(&json!({"name": "f"})));
            let exported = exported("compliance", "definitions");
            assert!(exported.iter().all(|f| f.get("status").is_none()));
            let profiles = product("agentless-access", "application-profiles");
            assert!(profiles.is_locked(&json!({"name": "p", "is_read_only": true})));
            assert!(profiles.is_locked(&json!({"name": "p", "is_read_only": "yes"})));
            assert!(!profiles.is_locked(&json!({"name": "p", "is_read_only": false})));
            let policies = product("agentless-access", "application-policies");
            assert!(policies.holds_ids(&json!({"rules": {"actions": [{"users": [{"id": "u"}]}]}})));
            assert!(!policies.holds_ids(&json!({"rules": {"actions": [{"action": "allow"}]}})));
        }

        /// An object with one key and one value.
        fn only(key: &str, value: Value) -> Value {
            Value::Object([(key.to_string(), value)].into_iter().collect())
        }

        /// Review of item 27: each of the eight flags of an agentless
        /// application puts the placeholder where its secret would be, so
        /// such an application is never written. The fixture has only the
        /// private key of an SSH application.
        #[test]
        fn review_every_credential_flag_of_an_agentless_application_hides_its_secret() {
            let c = product("agentless-access", "applications");
            let hidden = crate::snapshot::SECRET_PLACEHOLDER;
            let cases: [(&str, &str, &[&str]); 8] = [
                ("rdp_settings", "has_password", &["credentials", "password"]),
                ("ssh_settings", "has_password", &["credentials", "password"]),
                ("ssh_settings", "has_passphrase", &["passphrase"]),
                ("ssh_settings", "has_private_key", &["private_key"]),
                ("vnc_settings", "has_password", &["credentials", "password"]),
                ("vnc_settings", "has_sftp_password", &["sftp_password"]),
                ("vnc_settings", "has_sftp_passphrase", &["sftp_passphrase"]),
                (
                    "vnc_settings",
                    "has_sftp_private_key",
                    &["sftp_private_key"],
                ),
            ];
            for (settings, flag, path) in cases {
                for set in [true, false] {
                    let flags = only("has_credentials", only(flag, Value::Bool(set)));
                    let mut app = json!({"app_id": "a1", "name": "a", "type": "t"});
                    app.as_object_mut()
                        .unwrap()
                        .insert(settings.to_string(), flags);
                    let mut items = vec![app];
                    c.localize(&mut items, &|_, _| None).unwrap();
                    let app = c.canonical_one(items.remove(0));
                    let at = path.iter().fold(&app[settings], |v, key| &v[*key]);
                    let what = format!("{settings} {flag} {set}: {app}");
                    assert_eq!(c.has_secret(&app), set, "{what}");
                    assert_eq!(at.as_str() == Some(hidden), set, "{what}");
                    assert!(app[settings].get("has_credentials").is_none(), "{what}");
                }
                // A value typed into a snapshot at that place is a secret too.
                let typed = path
                    .iter()
                    .rev()
                    .fold(Value::from("typed-by-hand"), |v, key| only(key, v));
                let app = only(settings, typed);
                assert!(c.has_secret(&app), "{settings} {flag}: {app}");
            }
        }

        /// Review of item 27: a reserved tag of TLS Protect Cloud is locked.
        #[test]
        fn review_a_reserved_tls_protect_tag_is_locked() {
            let c = product("tls-protect", "tags");
            let locked: Vec<(String, bool)> = raw("tls-protect", "tags")
                .iter()
                .map(|tag| (tag["name"].as_str().unwrap().to_string(), c.is_locked(tag)))
                .collect();
            assert_eq!(
                locked,
                [
                    ("example-tls-tag".to_string(), false),
                    ("example-reserved-tag".to_string(), true),
                ]
            );
            assert!(c.is_locked(&json!({"name": "t", "isReserved": "yes"})));
            assert!(!c.is_locked(&json!({"name": "t"})));
        }

        /// Review of item 27: a subnet of the resolver is identified by its
        /// CIDR and its connection source, so one CIDR under two sources is
        /// two objects and no duplicate.
        #[test]
        fn review_a_resolver_subnet_is_keyed_by_its_cidr_and_its_source() {
            let c = product("adns", "connection-source-subnets");
            let listed = exported("adns", "connection-source-subnets");
            assert_eq!(
                c.key_of(&listed[0]).unwrap(),
                "192.0.2.0/24 (example-source)"
            );
            let two = vec![
                json!({"id": "s1", "cidr": "192.0.2.0/24", "connection_source_id": "a"}),
                json!({"id": "s2", "cidr": "192.0.2.0/24", "connection_source_id": "b"}),
            ];
            let kept = c.current(two).unwrap();
            let keys: Vec<String> = kept.iter().map(|s| c.key_of(s).unwrap()).collect();
            assert_eq!(keys, ["192.0.2.0/24 (a)", "192.0.2.0/24 (b)"]);
            let same = vec![
                json!({"id": "s1", "cidr": "192.0.2.0/24", "connection_source_id": "a"}),
                json!({"id": "s2", "cidr": "192.0.2.0/24", "connection_source_id": "a"}),
            ];
            assert!(c.current(same).is_err());
        }

        /// Review of item 27: the client refuses a write by the flags of a
        /// collection, and the registry also leaves the path of a request
        /// that is never sent empty, so neither check stands alone.
        #[test]
        fn review_a_request_that_is_never_sent_has_no_path() {
            for api in &TENANT_APIS[ITEM_27..] {
                for c in api.collections {
                    let what = format!("{}/{}", api.name, c.name);
                    assert_eq!(c.creates, !c.create_path.is_empty(), "{what}");
                    assert_eq!(c.changes, !c.update_path.is_empty(), "{what}");
                    assert_eq!(c.deletes, !c.delete_path.is_empty(), "{what}");
                }
            }
        }

        /// Review of item 27: an update sends only the keys its request
        /// takes, where the spec gives the update a smaller schema than
        /// the create.
        #[test]
        fn review_an_update_leaves_out_the_keys_only_a_create_takes() {
            let cases: [(&str, &str, Value, &[&str]); 4] = [
                (
                    "adns",
                    "connection-sources",
                    json!({"name": "s", "description": "d", "is_dynamic_ip": true,
                        "profile_id": "p"}),
                    &["is_dynamic_ip"],
                ),
                (
                    "ztna-connector",
                    "connector-groups",
                    json!({"name": "g", "description": "d", "is_autoscale": true,
                        "preserve_user_id": true, "is_ngfw": true, "pba_project_name": "p"}),
                    &["name", "is_autoscale", "preserve_user_id", "is_ngfw"],
                ),
                (
                    "airs-model-security",
                    "custom-rules",
                    json!({"name": "r", "description": "d", "artifact_type": "MODEL",
                        "compatible_sources": ["LOCAL"], "condition": "c",
                        "remediation_message": "m", "rule_action": "BLOCK",
                        "violation_message": "v"}),
                    &["artifact_type", "compatible_sources"],
                ),
                (
                    "airs-red-teaming",
                    "custom-prompt-sets",
                    json!({"name": "s", "description": "d", "language": "en",
                        "property_names": ["p"]}),
                    &["language"],
                ),
            ];
            for (api, name, object, left_out) in cases {
                let c = product(api, name);
                assert_eq!(c.sent_for(false, &object), object, "{api}/{name}");
                let mut update = object.clone();
                for key in left_out {
                    update.as_object_mut().unwrap().remove(*key);
                }
                assert_eq!(c.sent_for(true, &object), update, "{api}/{name}");
            }
        }

        /// Review of item 27: the resolver answers every create and update
        /// with the stored object under `item` (spec), and both AIRS model
        /// security group listings leave out what the server keeps of a
        /// deleted group.
        #[test]
        fn review_the_resolver_replies_under_item_and_tombstones_are_no_groups() {
            for name in [
                "edls",
                "internal-domains",
                "misconfigured-domains",
                "profiles",
                "connection-sources",
            ] {
                let c = product("adns", name);
                assert_eq!(
                    (c.create_reply, c.update_reply),
                    (Reply::Under("item"), Reply::Under("item")),
                    "{name}"
                );
            }
            for name in ["security-groups", "supply-chain-security-groups"] {
                let gone = product("airs-model-security", name).archived.unwrap();
                assert!(gone(&json!({"name": "g", "is_tombstone": true})), "{name}");
                assert!(
                    !gone(&json!({"name": "g", "is_tombstone": false})),
                    "{name}"
                );
                assert!(!gone(&json!({"name": "g"})), "{name}");
            }
        }

        /// Review of item 27: the generated table of `src/sdwan.rs`, family
        /// by family: the API version and the path of its requests, the
        /// flag that locks an object, and how many secret paths, keys with
        /// ids of other products, and references to other families it
        /// declares. A change to a family shows here; the table itself was
        /// copied from the code and not checked against the spec again.
        #[test]
        fn review_the_sdwan_table_states_version_lock_secrets_and_ids_of_each_family() {
            let expected: [(&str, &str, &str, &str, usize, usize, usize); 96] = [
                ("networkcontexts", "v2.0", "networkcontexts", "", 0, 0, 0),
                ("securityzones", "v2.2", "securityzones", "", 0, 0, 0),
                (
                    "natzones",
                    "v2.0",
                    "natzones",
                    "default_for_public_interfaces",
                    0,
                    0,
                    0,
                ),
                ("natpolicypools", "v2.0", "natpolicypools", "", 0, 0, 0),
                (
                    "natglobalprefixes",
                    "v2.0",
                    "natglobalprefixes",
                    "",
                    0,
                    0,
                    0,
                ),
                ("natlocalprefixes", "v2.0", "natlocalprefixes", "", 0, 0, 0),
                (
                    "networkpolicyglobalprefixes",
                    "v2.1",
                    "networkpolicyglobalprefixes",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "networkpolicylocalprefixes",
                    "v2.0",
                    "networkpolicylocalprefixes",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "prioritypolicyglobalprefixes",
                    "v2.1",
                    "prioritypolicyglobalprefixes",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "prioritypolicylocalprefixes",
                    "v2.0",
                    "prioritypolicylocalprefixes",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "ngfwsecuritypolicyglobalprefixes",
                    "v2.1",
                    "ngfwsecuritypolicyglobalprefixes",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "ngfwsecuritypolicylocalprefixes",
                    "v2.0",
                    "ngfwsecuritypolicylocalprefixes",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "globalprefixfilters",
                    "v2.0",
                    "globalprefixfilters",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "localprefixfilters",
                    "v2.0",
                    "localprefixfilters",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "ipfixcollectorcontexts",
                    "v2.0",
                    "ipfixcollectorcontexts",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "ipfixfiltercontexts",
                    "v2.0",
                    "ipfixfiltercontexts",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "ipfixglobalprefixes",
                    "v2.0",
                    "ipfixglobalprefixes",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "ipfixlocalprefixes",
                    "v2.0",
                    "ipfixlocalprefixes",
                    "",
                    0,
                    0,
                    0,
                ),
                ("ipfixtemplates", "v2.0", "ipfixtemplates", "", 0, 0, 0),
                ("ipfixprofiles", "v2.0", "ipfixprofiles", "", 0, 3, 3),
                ("dnsserviceroles", "v2.0", "dnsserviceroles", "", 0, 0, 0),
                (
                    "dnsserviceprofiles",
                    "v2.1",
                    "dnsserviceprofiles",
                    "",
                    0,
                    0,
                    3,
                ),
                (
                    "elementsystemlimitprofiles",
                    "v2.0",
                    "elementsystemlimitprofiles",
                    "",
                    0,
                    0,
                    0,
                ),
                ("pathgroups", "v2.1", "pathgroups", "", 0, 0, 0),
                ("wannetworks", "v2.1", "wannetworks", "", 0, 0, 0),
                ("wanoverlays", "v2.0", "wanoverlays", "", 0, 0, 0),
                (
                    "vrfcontexts",
                    "v2.0",
                    "vrfcontexts",
                    "default_vrf_context",
                    0,
                    0,
                    0,
                ),
                (
                    "vrfcontextprofiles",
                    "v2.0",
                    "vrfcontextprofiles",
                    "default_vrf_context_profile",
                    0,
                    0,
                    3,
                ),
                ("probeconfigs", "v2.1", "probeconfigs", "", 0, 0, 0),
                ("probeprofiles", "v2.0", "probeprofiles", "", 0, 0, 1),
                (
                    "waninterfacelabels",
                    "v2.6",
                    "waninterfacelabels",
                    "",
                    0,
                    0,
                    2,
                ),
                (
                    "perfmgmtthresholdprofiles",
                    "v2.1",
                    "perfmgmtthresholdprofiles",
                    "is_default",
                    0,
                    0,
                    0,
                ),
                ("natpolicysets", "v2.0", "natpolicysets", "", 0, 0, 0),
                (
                    "networkpolicysets",
                    "v2.0",
                    "networkpolicysets",
                    "defaultrule_policyset",
                    0,
                    0,
                    0,
                ),
                (
                    "prioritypolicysets",
                    "v2.0",
                    "prioritypolicysets",
                    "defaultrule_policyset",
                    0,
                    0,
                    0,
                ),
                (
                    "ngfwsecuritypolicysets",
                    "v2.0",
                    "ngfwsecuritypolicysets",
                    "defaultrule_policyset",
                    0,
                    0,
                    0,
                ),
                (
                    "perfmgmtpolicysets",
                    "v2.0",
                    "perfmgmtpolicysets",
                    "defaultrule_policyset",
                    0,
                    0,
                    0,
                ),
                (
                    "natpolicysetstacks",
                    "v2.0",
                    "natpolicysetstacks",
                    "default_policysetstack",
                    0,
                    0,
                    1,
                ),
                (
                    "networkpolicysetstacks",
                    "v2.0",
                    "networkpolicysetstacks",
                    "default_policysetstack",
                    0,
                    0,
                    2,
                ),
                (
                    "prioritypolicysetstacks",
                    "v2.0",
                    "prioritypolicysetstacks",
                    "default_policysetstack",
                    0,
                    0,
                    2,
                ),
                (
                    "ngfwsecuritypolicysetstacks",
                    "v2.0",
                    "ngfwsecuritypolicysetstacks",
                    "",
                    0,
                    0,
                    2,
                ),
                (
                    "perfmgmtpolicysetstacks",
                    "v2.0",
                    "perfmgmtpolicysetstacks",
                    "default_policysetstack",
                    0,
                    0,
                    2,
                ),
                (
                    "securityprofilegroups",
                    "v2.0",
                    "securityprofilegroups",
                    "predefined",
                    0,
                    0,
                    0,
                ),
                (
                    "syslogserverprofiles",
                    "v2.1",
                    "syslogserverprofiles",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "ntp-templates",
                    "v2.0",
                    "templates/ntp",
                    "default_template",
                    0,
                    0,
                    0,
                ),
                ("apnprofiles", "v2.0", "apnprofiles", "", 1, 0, 0),
                ("deviceidprofiles", "v2.0", "deviceidprofiles", "", 5, 0, 0),
                (
                    "ipsecprofiles",
                    "v2.3",
                    "ipsecprofiles",
                    "name: Auto_PA_SDWAN_IPSecCrypto",
                    18,
                    4,
                    0,
                ),
                (
                    "tacacs-plus-profiles",
                    "v2.0",
                    "tacacs_plus_profiles",
                    "",
                    1,
                    0,
                    0,
                ),
                ("servicelabels", "v2.1", "servicelabels", "", 0, 0, 0),
                (
                    "multicastpeergroups",
                    "v2.1",
                    "multicastpeergroups",
                    "",
                    0,
                    1,
                    0,
                ),
                (
                    "securitypolicysets",
                    "v2.0",
                    "securitypolicysets",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "policysets",
                    "v3.0",
                    "policysets",
                    "default_policy",
                    0,
                    0,
                    0,
                ),
                ("sites", "v4.13", "sites", "", 0, 0, 10),
                (
                    "serviceendpoints",
                    "v3.1",
                    "serviceendpoints",
                    "is_sase",
                    0,
                    0,
                    1,
                ),
                (
                    "servicebindingmaps",
                    "v2.1",
                    "servicebindingmaps",
                    "is_default",
                    0,
                    0,
                    2,
                ),
                ("sites-service-binding", "v4.13", "sites", "", 0, 0, 1),
                ("useridagents", "v2.0", "useridagents", "", 4, 0, 1),
                ("appdefs", "v2.6", "appdefs", "", 0, 0, 0),
                ("appdefs-custom", "v2.6", "appdefs", "", 0, 0, 6),
                (
                    "networkpolicyrules",
                    "v2.5",
                    "networkpolicysets/{parent}/networkpolicyrules",
                    "",
                    0,
                    4,
                    7,
                ),
                (
                    "prioritypolicyrules",
                    "v2.2",
                    "prioritypolicysets/{parent}/prioritypolicyrules",
                    "",
                    0,
                    4,
                    4,
                ),
                (
                    "natpolicyrules",
                    "v2.0",
                    "natpolicysets/{parent}/natpolicyrules",
                    "",
                    0,
                    0,
                    5,
                ),
                (
                    "ngfwsecuritypolicyrules",
                    "v2.3",
                    "ngfwsecuritypolicysets/{parent}/ngfwsecuritypolicyrules",
                    "",
                    0,
                    4,
                    6,
                ),
                (
                    "perfmgmtpolicyrules",
                    "v2.3",
                    "perfmgmtpolicysets/{parent}/perfmgmtpolicyrules",
                    "",
                    0,
                    0,
                    4,
                ),
                ("natpolicyset-order", "v2.0", "natpolicysets", "", 0, 0, 2),
                (
                    "ngfwsecuritypolicyset-order",
                    "v2.0",
                    "ngfwsecuritypolicysets",
                    "defaultrule_policyset",
                    0,
                    0,
                    1,
                ),
                (
                    "perfmgmtpolicyset-order",
                    "v2.0",
                    "perfmgmtpolicysets",
                    "defaultrule_policyset",
                    0,
                    0,
                    1,
                ),
                (
                    "securitypolicyrules",
                    "v2.0",
                    "securitypolicysets/{parent}/securitypolicyrules",
                    "",
                    0,
                    0,
                    5,
                ),
                (
                    "securitypolicyset-order",
                    "v2.0",
                    "securitypolicysets",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "policyrules",
                    "v3.1",
                    "policysets/{parent}/policyrules",
                    "default_rule",
                    0,
                    1,
                    4,
                ),
                (
                    "eventcorrelationpolicysets",
                    "v2.0",
                    "eventcorrelationpolicysets",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "eventcorrelationpolicyrules",
                    "v2.1",
                    "eventcorrelationpolicysets/{parent}/eventcorrelationpolicyrules",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "eventcorrelationpolicyset-order",
                    "v2.0",
                    "eventcorrelationpolicysets",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "enterpriseprefixset",
                    "v2.1",
                    "enterpriseprefixset",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "site-waninterfaces",
                    "v2.10",
                    "sites/{parent}/waninterfaces",
                    "",
                    0,
                    0,
                    5,
                ),
                (
                    "site-lannetworks",
                    "v3.3",
                    "sites/{parent}/lannetworks",
                    "",
                    0,
                    0,
                    2,
                ),
                (
                    "site-dhcpservers",
                    "v2.3",
                    "sites/{parent}/dhcpservers",
                    "",
                    0,
                    0,
                    2,
                ),
                (
                    "site-hubclusters",
                    "v4.0",
                    "sites/{parent}/hubclusters",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-spokeclusters",
                    "v2.0",
                    "sites/{parent}/spokeclusters",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "site-securityzones",
                    "v2.1",
                    "sites/{parent}/sitesecurityzones",
                    "",
                    0,
                    0,
                    2,
                ),
                (
                    "site-natlocalprefixes",
                    "v2.0",
                    "sites/{parent}/natlocalprefixes",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-networkpolicylocalprefixes",
                    "v2.1",
                    "sites/{parent}/networkpolicylocalprefixes",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-prioritypolicylocalprefixes",
                    "v2.1",
                    "sites/{parent}/prioritypolicylocalprefixes",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-ngfwsecuritypolicylocalprefixes",
                    "v2.1",
                    "sites/{parent}/ngfwsecuritypolicylocalprefixes",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-ipfixlocalprefixes",
                    "v2.0",
                    "sites/{parent}/ipfixlocalprefixes",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-prefixfilters",
                    "v2.0",
                    "sites/{parent}/prefixfilters",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-multicastsourcesiteconfigs",
                    "v2.0",
                    "sites/{parent}/multicastsourcesiteconfigs",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "site-demsiteconfigs",
                    "v2.0",
                    "sites/{parent}/demsiteconfigs",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "site-deviceidconfigs",
                    "v2.1",
                    "sites/{parent}/deviceidconfigs",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-extensions",
                    "v2.0",
                    "sites/{parent}/extensions",
                    "",
                    1,
                    0,
                    1,
                ),
                (
                    "site-pathprefixdistributionfilters",
                    "v2.0",
                    "sites/{parent}/pathprefixdistributionfilters",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-pathprefixdistributionfilterassociation",
                    "v2.0",
                    "sites/{parent}/pathprefixdistributionfilterassociation",
                    "",
                    0,
                    0,
                    2,
                ),
                (
                    "site-prefixdistributionspokelists",
                    "v2.0",
                    "sites/{parent}/prefixdistributionspokelists",
                    "",
                    0,
                    0,
                    1,
                ),
                (
                    "site-prismaaccess-configs",
                    "v2.0",
                    "sites/{parent}/prismaaccess_configs",
                    "",
                    0,
                    0,
                    0,
                ),
                (
                    "site-ciphers",
                    "v2.1",
                    "sites/{parent}/siteciphers",
                    "",
                    0,
                    0,
                    0,
                ),
            ];
            let families = crate::sdwan::SDWAN.collections;
            assert_eq!(families.len(), expected.len());
            for (c, (name, version, family, lock, secrets, ids, refs)) in
                families.iter().zip(expected)
            {
                let path = format!("/sdwan/{version}/api/{family}");
                let flag = match c.locked {
                    [] => "",
                    [Lock::Flag(key)] => key,
                    // The profile Prisma Access makes itself, which no
                    // listed field marks (seen live).
                    [Lock::In("name", ["Auto_PA_SDWAN_IPSecCrypto"])] => {
                        "name: Auto_PA_SDWAN_IPSecCrypto"
                    }
                    _ => "another kind of lock",
                };
                assert_eq!(
                    (c.name, c.list_path, flag),
                    (name, path.as_str(), lock),
                    "{name}"
                );
                assert_eq!(
                    (c.secrets.len(), c.id_keys.len(), c.refs.len()),
                    (secrets, ids, refs),
                    "{name}"
                );
                // Every request of a family goes to the version it is listed at.
                for written in [c.create_path, c.update_path, c.delete_path] {
                    assert!(written.is_empty() || written == path, "{name}: {written}");
                }
                if let Some(named) = lock.strip_prefix("name: ") {
                    assert!(c.is_locked(&json!({"name": named})), "{name}");
                    assert!(!c.is_locked(&json!({"name": "x"})), "{name}");
                } else if !lock.is_empty() {
                    let with = |value: Value| {
                        let mut object = json!({"name": "x"});
                        object
                            .as_object_mut()
                            .unwrap()
                            .insert(lock.to_string(), value);
                        object
                    };
                    assert!(c.is_locked(&with(Value::Bool(true))), "{name}");
                    assert!(!c.is_locked(&with(Value::Bool(false))), "{name}");
                    assert!(!c.is_locked(&json!({"name": "x"})), "{name}");
                    assert!(
                        c.keep.is_some_and(|keys| keys.contains(&lock)),
                        "{name}: the flag must reach the snapshot, or a locked object is \
                         planned from it"
                    );
                    assert!(
                        !c.sends.is_some_and(|keys| keys.contains(&lock)),
                        "{name}: the flag is not sent"
                    );
                }
            }
        }
    }

    /// The resolver's connection sources: the one the lab tenant has is
    /// `Predefined`, and the spec gives no other type.
    #[test]
    fn a_connection_source_of_any_type_but_custom_is_locked() {
        let sources = product("adns", "connection-sources");
        let source = |kind: Value| {
            let mut v = json!({"name": "s", "profile_id": "p"});
            if !matches!(kind, Value::Null) {
                v.as_object_mut().unwrap().insert("type".to_string(), kind);
            }
            v
        };
        assert!(sources.is_locked(&source(json!("Predefined"))));
        assert!(sources.is_locked(&source(json!("predefined"))));
        assert!(sources.is_locked(&source(json!("a later kind"))));
        assert!(sources.is_locked(&source(json!(7))));
        assert!(!sources.is_locked(&source(json!("Custom"))));
        assert!(
            sources.is_locked(&source(Value::Null)),
            "a missing type locks, as an unknown one does"
        );
        assert!(sources.keep.unwrap().contains(&"type"));
        for sent in [sources.sends, sources.update_sends] {
            assert!(!sent.unwrap().contains(&"type"), "the server sets it");
        }
        // The profile id the lab tenant listed is no UUID.
        assert!(product("adns", "profiles").usable_id("1"));
        assert!(sources.usable_id("7"));
    }

    /// The documentation review of the four products the lab will not have
    /// (ZTNA Connector, Prisma Access Browser, Secure Agentless Access, TLS
    /// Protect Cloud): what the specs and guides said that the registry now
    /// holds as data.
    mod docs_review {
        use super::item_27::exported;
        use super::*;

        fn keys(v: &Value) -> Vec<&str> {
            v.as_object().unwrap().keys().map(String::as_str).collect()
        }

        /// The update request of a ZTNA application marks the `fqdn` of
        /// each `spec` entry read-only, so a change there is found, and a
        /// change of a port next to it is not one.
        #[test]
        fn the_fqdn_of_a_ztna_application_is_fixed_and_its_notes_are_data() {
            let apps = product("ztna-connector", "applications");
            assert_eq!(apps.update_fixed, ["spec.fqdn"]);
            let app = |fqdn: &str, port: &str| {
                json!({"name": "a",
                "spec": [{"fqdn": fqdn, "tcp_port": port}, {"fqdn": "two.example.com"}]})
            };
            let same =
                apps.fixed_differences(&app("a.example.com", "443"), &app("a.example.com", "8443"));
            assert!(same.is_empty());
            assert_eq!(
                apps.fixed_differences(&app("a.example.com", "443"), &app("b.example.com", "443")),
                ["spec.fqdn"]
            );
            let fewer = json!({"name": "a", "spec": [{"fqdn": "a.example.com"}]});
            assert_eq!(
                apps.fixed_differences(&app("a.example.com", "443"), &fewer),
                ["spec.fqdn"]
            );
            assert!(apps.many_deletes.contains("at least 30 seconds apart"));
            let wildcards = product("ztna-connector", "wildcards");
            assert!(wildcards
                .side_effect
                .contains("commit on the Prisma Access side"));
            assert!(wildcards.update_sends.is_some_and(|k| !k.contains(&"fqdn")));
            // No other collection got one of these by accident.
            let with: Vec<(&str, &str)> = TENANT_APIS
                .iter()
                .flat_map(|a| a.collections.iter().map(move |c| (a.name, c)))
                .filter(|(_, c)| {
                    !c.update_fixed.is_empty()
                        || !c.many_deletes.is_empty()
                        || !c.side_effect.is_empty()
                        || !c.no_rename.is_empty()
                        || c.member_lock.is_some()
                        || c.keep_by.is_some()
                        || !c.send_as.is_empty()
                        || c.membership.is_some()
                })
                .map(|(a, c)| (a, c.name))
                .collect();
            assert_eq!(
                with,
                [
                    ("iot", "custom-attributes"),
                    ("adns", "connection-source-subnets"),
                    ("agentless-access", "applications"),
                    ("ztna-connector", "connectors"),
                    ("ztna-connector", "applications"),
                    ("ztna-connector", "wildcards"),
                    ("airs-red-teaming", "targets"),
                    ("browser", "tags"),
                    ("browser", "applications"),
                    ("browser", "application-groups"),
                ]
            );
        }

        /// Test review of 2026-12-15: an FQDN that only one side has is a
        /// difference in the fixed path (the update would add or remove
        /// it), and two entries without one are none.
        #[test]
        fn mutation_review_a_fixed_value_that_only_one_side_has_is_a_difference() {
            let apps = product("ztna-connector", "applications");
            let with = json!({"name": "a", "spec": [{"fqdn": "a.example.com", "tcp_port": "443"}]});
            let without = json!({"name": "a", "spec": [{"tcp_port": "443"}]});
            assert_eq!(apps.fixed_differences(&with, &without), ["spec.fqdn"]);
            assert_eq!(apps.fixed_differences(&without, &with), ["spec.fqdn"]);
            assert!(apps.fixed_differences(&without, &without).is_empty());
            let no_spec = json!({"name": "a"});
            assert_eq!(apps.fixed_differences(&with, &no_spec), ["spec.fqdn"]);
            assert!(apps.fixed_differences(&no_spec, &no_spec).is_empty());
        }

        /// An application of the browser's catalog keeps only what a
        /// tenant sets on it; every other type keeps its config, and a tag
        /// an application carries is a name of the tags collection.
        #[test]
        fn a_catalog_application_keeps_four_keys_and_the_others_keep_their_config() {
            let apps = exported("browser", "applications");
            let by_name = |name: &str| apps.iter().find(|a| a["name"] == name).unwrap();
            assert_eq!(
                by_name("example-catalog-app"),
                &json!({"name": "example-catalog-app", "type": "catalog",
                    "classification": "Sanctioned", "tags": ["example-app-tag"]})
            );
            assert_eq!(
                keys(by_name("example-desktop-catalog-app")),
                ["classification", "name", "tags", "type"]
            );
            let desktop = by_name("example-desktop-app");
            assert_eq!(desktop["executables"][0]["processName"], "example.exe");
            assert!(desktop.get("description").is_some());
            let custom = by_name("example-custom-app");
            assert!(custom.get("urls").is_some() && custom.get("description").is_some());
            let c = product("browser", "applications");
            for key in [
                "rdsGatewayHostname",
                "bypassRdsGatewayForLocalAddresses",
                "catalog_name",
                "tenant_condition_key",
                "executables",
            ] {
                assert!(c.keep.unwrap().contains(&key), "{key}");
            }
            let named = c.referenced(by_name("example-catalog-app"));
            assert_eq!(named[0].1, "example-app-tag");
            assert!(c.creates && c.changes && c.deletes);
            // A group names a catalog application like any other.
            let groups = exported("browser", "application-groups");
            let catalog = groups.iter().find(|g| g["name"] == "example-catalog-group");
            assert_eq!(
                catalog.unwrap()["applications"],
                json!(["example-catalog-app"])
            );
        }

        /// A group whose applications are all of the catalog is never
        /// written; one with any other application, or with none, is.
        #[test]
        fn a_group_of_only_catalog_applications_is_locked_by_what_it_holds() {
            let groups = product("browser", "application-groups");
            let lock = groups.member_lock.unwrap();
            assert_eq!(
                (lock.key, lock.of, lock.field),
                ("applications", "applications", "type")
            );
            assert_eq!(
                lock.open,
                ["custom", "private", "non-web", "localdesktopcustom"]
            );
            let kind = |_: &str, name: &str, field: &str| -> Option<String> {
                assert_eq!(field, "type");
                match name {
                    "docs" | "mail" => Some("catalog".to_string()),
                    "wiki" => Some("custom".to_string()),
                    "notes" => Some("localdesktopcatalog".to_string()),
                    _ => None,
                }
            };
            let group = |members: Value| json!({"name": "g", "applications": members});
            assert!(groups.locked_by_members(&group(json!(["docs", "mail"])), &kind));
            assert!(groups.locked_by_members(&group(json!(["docs"])), &kind));
            // Changed by the second review of item 45: a member of the
            // desktop catalog, and one whose type is not known, lock too.
            assert!(groups.locked_by_members(&group(json!(["docs", "unknown"])), &kind));
            assert!(groups.locked_by_members(&group(json!(["notes"])), &kind));
            for open in [json!(["docs", "wiki"]), json!([]), Value::Null] {
                assert!(
                    !groups.locked_by_members(&group(open.clone()), &kind),
                    "{open}"
                );
            }
            assert!(
                !groups.is_locked(&group(json!(["docs"]))),
                "no field marks it"
            );
            let users = product("browser", "user-groups");
            assert!(!users.locked_by_members(&group(json!(["docs"])), &kind));
            assert!(users.reason.contains("user-group-members"));
            assert!(!users.changes && users.creates);
            let tags = product("browser", "tags");
            assert!(!tags.changes && tags.no_rename.contains("a delete and a create"));
            let hinted: Vec<&str> = TENANT_APIS
                .iter()
                .filter(|a| !a.refusal_hint.is_empty())
                .map(|a| a.name)
                .collect();
            assert_eq!(hinted, ["browser"]);
            assert!(BROWSER
                .refusal_hint
                .contains("Super User and View-Only Administrator"));
        }

        /// The subdomain of an agentless web application is kept as the
        /// listing names it and sent as the request names it.
        #[test]
        fn an_agentless_subdomain_is_kept_and_sent_under_the_request_name() {
            let apps = exported("agentless-access", "applications");
            let web = apps
                .iter()
                .find(|a| a["name"] == "example-web-app")
                .unwrap();
            let domain = &web["webapp_settings"]["access_domains"][0];
            assert_eq!(domain["assigned_subdomain"], "example-assigned-subdomain");
            assert!(domain.get("fqdn_id").is_none() && domain.get("generated_cname").is_none());
            let c = product("agentless-access", "applications");
            let body = c.write_body(&c.sent(web), &|_, _| None).unwrap();
            let sent = &body["webapp_settings"]["access_domains"][0];
            assert_eq!(sent["subdomain"], "example-assigned-subdomain");
            assert!(sent.get("assigned_subdomain").is_none());
            assert_eq!(sent["custom_domain"], "example-custom-domain");
            // An update body goes the same way.
            let update = c.fill_refs(c.sent_for(true, web), &|_, _| None).unwrap();
            assert_eq!(update, body);
            let m = c.membership.unwrap();
            assert_eq!((m.by, m.key), ("application-groups", "app_ids"));
            assert!(SAA.unseen, "seen in part only");
        }

        /// The TLS Protect Cloud listings the review found to be lists or
        /// settings objects: what a snapshot keeps of each, without an id
        /// of an account, a workspace, an application, or a person.
        #[test]
        fn the_tls_protect_collections_keep_config_and_no_id() {
            let names: Vec<&str> = TLS_PROTECT.collections.iter().map(|c| c.name).collect();
            assert_eq!(
                names,
                [
                    "tags",
                    "issuer-policies",
                    "tag-values",
                    "issuing-templates",
                    "request-approval-rules",
                    "revocation-approval-rules",
                    "auto-renewal",
                    "expiration-notifications",
                    "updates-config",
                ]
            );
            for c in TLS_PROTECT.collections {
                assert!(c.keep.is_some(), "{}", c.name);
            }
            let policy = &exported("tls-protect", "issuer-policies")[0];
            assert_eq!(policy["shareWithAll"], json!(false));
            for gone in [
                "sharedWithSubTsgIds",
                "sharedWithWorkspaceIds",
                "configurations",
            ] {
                assert!(policy.get(gone).is_none(), "{gone}");
            }
            assert_eq!(
                exported("tls-protect", "tag-values"),
                [
                    json!({"value": "example-value", "tag": "example-reserved-tag"}),
                    json!({"value": "example-value", "tag": "example-tls-tag"}),
                ]
            );
            let values = product("tls-protect", "tag-values");
            assert_eq!(
                values.key_of(&json!({"value": "v", "tag": "t"})).as_deref(),
                Some("v (t)")
            );
            let template = &exported("tls-protect", "issuing-templates")[0];
            assert_eq!(template["name"], "example-issuing-template");
            assert_eq!(template["product"]["validityPeriod"], "P90D");
            assert_eq!(
                template["recommendedSettings"]["key"]["length"],
                json!(2048)
            );
            for gone in [
                "certificateAuthorityAccountId",
                "certificateAuthorityProductOptionId",
                "consumerTsgIds",
                "consumerWorkspaceIds",
                "driverId",
                "driverIds",
                "keyPairId",
                "locationId",
                "referencingApplicationIds",
                "resourceConsumerTeamIds",
                "resourceConsumerUserIds",
                "status",
                "reason",
                "trackingData",
                "id",
                "companyId",
            ] {
                assert!(template.get(gone).is_none(), "{gone}");
            }
            assert_eq!(
                exported("tls-protect", "request-approval-rules"),
                [
                    json!({"name": "example-request-rule", "type": "AT_LEAST", "priority": 1,
                    "atLeast": 1, "autoApproveOnRenew": true, "autoRejectionThreshold": 7})
                ]
            );
            assert_eq!(
                exported("tls-protect", "revocation-approval-rules"),
                [
                    json!({"name": "example-revocation-rule", "type": "AT_LEAST", "priority": 1,
                    "atLeast": 1, "autoRejectionThreshold": 7})
                ]
            );
            // A settings object is one item named `settings`.
            assert_eq!(
                exported("tls-protect", "auto-renewal"),
                [
                    json!({"name": "settings", "defaultIssuingTemplateId": "example-issuing-template",
                    "renewalActions": {"provision": true, "renew": true},
                    "renewalWindow": {"days": 30}})
                ]
            );
            assert_eq!(
                exported("tls-protect", "expiration-notifications"),
                [
                    json!({"name": "settings", "channels": ["EMAIL"], "enabled": true,
                    "fallbackToPKIAdmin": true, "includeCertificateDetails": false,
                    "personas": ["OWNER"]})
                ]
            );
            assert_eq!(
                exported("tls-protect", "updates-config"),
                [json!({"name": "settings",
                    "updateConfigSchedulerPattern": {"type": "DAILY", "time": "02:00"}})]
            );
            for name in ["auto-renewal", "expiration-notifications", "updates-config"] {
                assert_eq!(product("tls-protect", name).paging, Some(Paging::Object));
            }
        }
    }

    /// Item 28: collections whose objects belong to objects of another
    /// collection (the rules of the Prisma SD-WAN policy sets), references
    /// into more than one collection, collections read only for names, and
    /// second views of a listing.
    mod item_28 {
        use super::item_27::{exported, names};
        use super::*;

        fn sdwan(name: &str) -> &'static TenantCollection {
            product("sdwan", name)
        }

        const RULES: [(&str, &str); 5] = [
            ("networkpolicyrules", "networkpolicysets"),
            ("prioritypolicyrules", "prioritypolicysets"),
            ("natpolicyrules", "natpolicysets"),
            ("ngfwsecuritypolicyrules", "ngfwsecuritypolicysets"),
            ("perfmgmtpolicyrules", "perfmgmtpolicysets"),
        ];

        /// What every collection below a parent must declare, for every
        /// API: the parent comes first and is keyed by its name alone, the
        /// parent's name is part of the item's identity and a name of the
        /// parent collection, a snapshot keeps it, no write sends it, and
        /// every path holds the parent's id exactly once.
        #[test]
        fn a_collection_below_a_parent_declares_its_parent_in_every_place() {
            let mut found = Vec::new();
            let mut read_only = Vec::new();
            for api in TENANT_APIS {
                for (at, c) in api.collections.iter().enumerate() {
                    let Some(within) = c.within else {
                        for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                            let path = path.replace(KIND, "").replace(NAMED, "");
                            assert!(!path.contains('{'), "{}/{}: {path}", api.name, c.name);
                        }
                        continue;
                    };
                    let written = c.creates || c.changes || c.deletes;
                    match written {
                        true => found.push((c.name, within.parent)),
                        false => read_only.push((api.name, c.name, within.parent)),
                    }
                    let before = &api.collections[..at];
                    let parent = before
                        .iter()
                        .find(|p| p.name == within.parent)
                        .unwrap_or_else(|| panic!("{}: its parent is not listed first", c.name));
                    assert!(parent.key_also.is_empty() && parent.within.is_none());
                    assert!(!parent.lookup && parent.view_of.is_none());
                    assert_eq!(parent.name_key, "name", "{}", c.name);
                    // The parent's name is part of what identifies the
                    // item: as the name itself (one object per site) or
                    // next to it.
                    assert!(
                        c.key_also.contains(&within.key) || c.name_key == within.key,
                        "{}",
                        c.name
                    );
                    assert!(c.names.contains(&(within.key, within.parent)), "{}", c.name);
                    assert!(
                        c.keep.is_some_and(|k| k.contains(&within.key)),
                        "{}",
                        c.name
                    );
                    assert_eq!(c.list_path.matches(PARENT).count(), 1, "{}", c.name);
                    assert_eq!(c.list_path.matches('{').count(), 1, "{}", c.name);
                    assert!(c.detail.is_empty() && c.etag.is_none(), "{}", c.name);
                    if !written {
                        let paths = [c.create_path, c.update_path, c.delete_path];
                        assert!(paths.iter().all(|p| p.is_empty()), "{}", c.name);
                        assert!(c.sends.is_none() && !c.reason.is_empty(), "{}", c.name);
                        continue;
                    }
                    // A prompt of a red teaming set is created with the id
                    // of its set in the body and at a path without it: the
                    // key that holds the set's name is a reference that a
                    // create sends and an update does not.
                    let in_body = c.refs.iter().any(|r| r.id_key == within.key);
                    assert_eq!(in_body, (api.name, c.name) == PARENT_IN_BODY, "{}", c.name);
                    let sent = c.sends.unwrap_or_default().contains(&within.key);
                    assert_eq!(sent, in_body, "{}", c.name);
                    if !c.deletes {
                        // What the server makes with its site is updated.
                        assert!(c.server_made && c.delete_path.is_empty(), "{}", c.name);
                        assert_eq!(c.update_path.matches(PARENT).count(), 1, "{}", c.name);
                        continue;
                    }
                    if in_body {
                        assert_eq!(c.create_path.matches('{').count(), 0, "{}", c.name);
                        let later = c.update_sends.unwrap_or_default();
                        assert!(!later.contains(&within.key), "{}", c.name);
                    }
                    // A member of a group is only there or not.
                    let update = c.changes.then_some(c.update_path);
                    for path in [c.delete_path]
                        .into_iter()
                        .chain(update)
                        .chain((!in_body).then_some(c.create_path))
                    {
                        assert_eq!(path.matches(PARENT).count(), 1, "{}: {path}", c.name);
                        assert_eq!(path.matches('{').count(), 1, "{}: {path}", c.name);
                    }
                }
            }
            let written = |name: &str| found.iter().any(|(n, _)| *n == name);
            assert!(written("custom-prompts"));
            assert!(RULES.iter().all(|(name, _)| written(name)));
            let sites = found.iter().filter(|(_, parent)| *parent == "sites");
            assert_eq!(
                sites.count(),
                21,
                "item 71: the config of a site is written"
            );
            let below = |api: &str| -> Vec<(&str, &str)> {
                let of_api = read_only.iter().filter(|(a, _, _)| *a == api);
                of_api.map(|(_, c, p)| (*c, *p)).collect()
            };
            assert!(below("airs-model-security").is_empty(), "item 72");
            assert!(below("sdwan").is_empty());
            assert!(read_only.is_empty(), "{read_only:?}");
        }

        /// Each file a rule can name is an id key too, is sent below the
        /// prefix of its API, and is found at any depth with its place.
        #[test]
        fn the_files_a_browser_rule_names_are_found_with_their_places() {
            let c = product("browser", "customization-policy");
            let keys: Vec<_> = c.assets.iter().map(|a| (a.key, a.path, a.reply)).collect();
            let at = |kind: &str| format!("/seb-api/v1/assets/{kind}");
            let want = [
                ("companyLogoId", at("company-logo"), "companyLogoId"),
                ("browserIconId", at("browser-icon"), "browserIconId"),
                (
                    "backgroundImageId",
                    at("background-image"),
                    "backgroundImageId",
                ),
                ("pacFileId", at("pac-file"), "pacFileId"),
                ("webAppIconId", at("web-app-icon"), "webAppIconId"),
                ("shortcutIconId", String::new(), "shortcutIconId"),
                ("contentId", at("eula"), "eulaId"),
            ];
            assert_eq!(keys.len(), want.len());
            for ((key, path, reply), (k, p, r)) in keys.iter().zip(&want) {
                assert_eq!((key, *path, reply), (k, p.as_str(), r));
                assert!(c.id_keys.contains(key));
                assert!(path.is_empty() || path.starts_with(BROWSER.prefix));
            }
            for other in BROWSER.collections {
                let policy = other.name.ends_with("-policy");
                assert_eq!(!other.assets.is_empty(), policy, "{}", other.name);
            }
            let rule = json!({"name": "r", "controls": {
                "companyLogo": {"companyLogoId": "a"},
                "none": {"companyLogoId": "", "pacFileId": null},
                "webAppForceList": {"webApps": [{"x": 1}, {"webAppIcon": {"webAppIconId": "b"}}]},
                "twice": [{"name": "n", "pacFileId": "d"}, {"name": "n", "pacFileId": "e"}],
                "managedShortcuts": {"shortcuts": [{"name": "s", "shortcutIconId": "c"}]}}});
            let found: Vec<_> = c
                .assets_of(&rule)
                .into_iter()
                .map(|(at, _, id)| (at, id))
                .collect();
            let want = [
                ("controls.companyLogo.companyLogoId", "a"),
                (
                    "controls.managedShortcuts.shortcuts[=s].shortcutIconId",
                    "c",
                ),
                ("controls.twice[0].pacFileId", "d"),
                ("controls.twice[1].pacFileId", "e"),
                (
                    "controls.webAppForceList.webApps[1].webAppIcon.webAppIconId",
                    "b",
                ),
            ];
            assert_eq!(found, want.map(|(at, id)| (at.to_string(), id.to_string())));
            assert!(!c.holds_ids(&c.without_assets(&rule)));
            let other = json!({"controls": {"x": {"idpAppsProviderId": "i", "pacFileId": "p"}}});
            assert!(
                c.holds_ids(&c.without_assets(&other)),
                "no file, so it stays an id"
            );
        }

        /// Second review of item 74 (r74b): a member whose name reads like
        /// an index and a member that goes by its index must not share a
        /// place, or one file goes to both and one of the tenant's files
        /// stands for the other.
        #[test]
        fn r74b_two_members_of_a_list_never_share_a_place() {
            let c = product("browser", "customization-policy");
            let app = |name: &str, icon: &str| json!({"displayName": (name), "webAppIcon": {"webAppIconId": (icon)}});
            let list = vec![app("1", "a"), app("dup", "b"), app("dup", "c")];
            let rule = json!({"controls": {"webAppForceList": {"webApps": (list)}}});
            let places: Vec<String> = c.assets_of(&rule).into_iter().map(|(at, ..)| at).collect();
            let distinct: std::collections::BTreeSet<&String> = places.iter().collect();
            assert_eq!(places.len(), 3, "{places:?}");
            assert_eq!(distinct.len(), 3, "two files share a place: {places:?}");
        }

        /// A collection that no tenant showed, in an API that tenants did
        /// answer, is marked so, is never written, and is one of the
        /// Prisma SD-WAN families of item 28.
        #[test]
        fn a_collection_first_written_in_item_71_is_marked() {
            let unseen: Vec<(&str, &str)> = TENANT_APIS
                .iter()
                .flat_map(|a| a.collections.iter().map(move |c| (a, c)))
                .filter(|(_, c)| c.unseen)
                .map(|(a, c)| {
                    assert!(!a.unseen, "{}: the API is unseen as a whole", a.name);
                    assert!(
                        c.changes && c.whole_schema && c.sends.is_some(),
                        "{}",
                        c.name
                    );
                    (a.name, c.name)
                })
                .collect();
            assert_eq!(unseen.len(), 30, "{unseen:?}");
            assert!(unseen.iter().all(|(api, _)| *api == "sdwan"));
            let seen = sdwan("appdefs-custom");
            assert!(!seen.unseen && seen.only.is_some());
            assert!(seen.holds(&json!({"display_name": "x", "app_type": "custom"})));
            assert!(!seen.holds(&json!({"display_name": "x", "app_type": "system"})));
            assert!(!seen.holds(&json!({"display_name": "x"})));
        }

        /// The one collection whose create names its parent in the body.
        const PARENT_IN_BODY: (&str, &str) = ("airs-red-teaming", "custom-prompts");

        /// A rule is identified by the name of its set and its own name,
        /// so two sets may hold rules of one name, and one set may not.
        #[test]
        fn a_rule_is_keyed_by_its_set_and_its_name() {
            let rules = sdwan("natpolicyrules");
            let rule = |id: &str, set: &str| json!({"id": id, "name": "web", "policyset": set});
            assert_eq!(
                rules.key_of(&rule("1", "Branch")).as_deref(),
                Some("web (Branch)")
            );
            assert_eq!(rules.key_names(), "`name`, and `policyset`");
            assert_eq!(rules.parent_of(&rule("1", "Branch")), Some("Branch"));
            assert_eq!(sdwan("natpolicysets").parent_of(&rule("1", "Branch")), None);
            let two = rules.current(vec![rule("1", "Branch"), rule("2", "Hub")]);
            assert_eq!(two.unwrap().len(), 2);
            let twice = rules.current(vec![rule("1", "Branch"), rule("2", "Branch")]);
            assert_eq!(twice.unwrap_err(), "item 1 has the name of an earlier item");
            let listed = rules.listed(&rule("17", "Branch")).unwrap();
            assert_eq!(
                (listed.name.as_str(), listed.id.as_str()),
                ("web (Branch)", "17")
            );
        }

        /// The snapshot form of each rule fixture: the set by name, every
        /// reference by name, the application by its display name, and
        /// only the ids of devices and directory users left, under keys
        /// that keep the rule in its own tenant.
        #[test]
        fn a_rule_names_its_set_and_everything_it_refers_to() {
            let network = &exported("sdwan", "networkpolicyrules")[0];
            assert_eq!(network["policyset"], "example-networkpolicysets");
            assert_eq!(network["app_def_ids"], json!(["example-appdefs"]));
            assert_eq!(
                network["source_prefixes_id"],
                "example-networkpolicyglobalprefixes"
            );
            assert_eq!(
                network["destination_prefixes_id"],
                "example-networkpolicylocalprefixes"
            );
            assert_eq!(network["network_context_id"], "example-networkcontexts");
            assert_eq!(
                network["best_path_config"]["probe_config_id"],
                "example-probeconfigs"
            );
            assert_eq!(
                network["service_context"]["active_service_label_id"],
                "example-servicelabels"
            );
            assert_eq!(
                network["service_context"]["backup_service_label_id"],
                Value::Null
            );
            assert_eq!(network["order_number"], json!(1024));
            assert!(network.get("id").is_none() && network.get("_etag").is_none());
            let c = sdwan("networkpolicyrules");
            assert!(c.holds_ids(network), "device and user ids stay");
            let mut plain = network.clone();
            for key in ["dest_device_ids", "src_device_ids"] {
                plain
                    .as_object_mut()
                    .unwrap()
                    .insert(key.to_string(), json!([]));
            }
            plain.as_object_mut().unwrap().insert(
                "user_or_group".to_string(),
                json!({"user_ids": [], "user_group_ids": null}),
            );
            assert!(!c.holds_ids(&plain), "an empty list holds no id");

            let priority = &exported("sdwan", "prioritypolicyrules")[0];
            assert_eq!(
                priority["source_prefixes_id"],
                "example-prioritypolicyglobalprefixes"
            );
            assert_eq!(
                priority["destination_prefixes_id"],
                "example-prioritypolicylocalprefixes"
            );
            assert_eq!(priority["priority_number"], json!(1));

            let nat = &exported("sdwan", "natpolicyrules")[0];
            assert_eq!(nat["policyset"], "example-natpolicysets");
            assert_eq!(nat["actions"][0]["nat_pool_id"], "example-natpolicypools");
            assert_eq!(nat["source_zone_id"], "example-natzones");
            assert_eq!(nat["source_prefixes_id"], "example-natglobalprefixes");
            assert_eq!(nat["destination_prefixes_id"], "example-natlocalprefixes");
            assert!(!sdwan("natpolicyrules").holds_ids(nat));

            let security = &exported("sdwan", "ngfwsecuritypolicyrules")[0];
            assert_eq!(
                security["source_zone_ids"],
                json!(["example-securityzones"])
            );
            assert_eq!(
                security["source_prefix_ids"],
                json!(["example-ngfwsecuritypolicyglobalprefixes"])
            );
            assert_eq!(
                security["destination_prefix_ids"],
                json!(["example-ngfwsecuritypolicylocalprefixes"])
            );
            assert_eq!(
                security["security_profile_group_id"],
                "example-securityprofilegroups"
            );

            let perf = &exported("sdwan", "perfmgmtpolicyrules")[0];
            assert_eq!(
                perf["app_filters"]["application_ids"],
                json!(["example-appdefs"])
            );
            assert_eq!(perf["service_label_ids"], json!(["example-servicelabels"]));
            assert_eq!(
                perf["thresholdprofile_id"],
                "example-perfmgmtthresholdprofiles"
            );
            assert_eq!(
                perf["network_context_ids"],
                json!(["example-networkcontexts"])
            );
        }

        /// A write of a rule sends no `policyset`, and puts the target
        /// tenant's ids back, also for a prefix filter that is a local one.
        #[test]
        fn a_rule_write_puts_the_ids_of_the_target_back_and_sends_no_set_name() {
            let c = sdwan("natpolicyrules");
            let rule = &exported("sdwan", "natpolicyrules")[0];
            let known = |to: &str, name: &str| {
                let id = match (to, name) {
                    ("natpolicypools", "example-natpolicypools") => "pool-9",
                    ("natzones", "example-natzones") => "zone-9",
                    ("natglobalprefixes", "example-natglobalprefixes") => "global-9",
                    ("natlocalprefixes", "example-natlocalprefixes") => "local-9",
                    _ => return None,
                };
                Some((id.to_string(), None))
            };
            let body = c.write_body(&c.sent(rule), &known).unwrap();
            assert!(body.get("policyset").is_none());
            assert_eq!(body["actions"][0]["nat_pool_id"], "pool-9");
            assert_eq!(body["source_zone_id"], "zone-9");
            assert_eq!(body["source_prefixes_id"], "global-9");
            assert_eq!(body["destination_prefixes_id"], "local-9");
            let err = c.write_body(&c.sent(rule), &|_, _| None).unwrap_err();
            assert!(err.contains("whose id in the tenant is not known"), "{err}");
            assert!(!err.contains("example"), "{err}");
            // A name that a global and a local prefix filter both have
            // does not say which one is meant.
            let both = |to: &str, name: &str| match to {
                "natglobalprefixes" | "natlocalprefixes" => Some((format!("{to}-{name}"), None)),
                other => known(other, name),
            };
            let err = c.write_body(&c.sent(rule), &both).unwrap_err();
            assert!(err.contains("more than one of the collections"), "{err}");
        }

        /// A data profile whose name is a number is a name in a snapshot,
        /// told apart from an id no listing had.
        #[test]
        fn rev71_bug_a_data_profile_named_by_digits_stays_a_name() {
            let c = super::super::api("dlp")
                .and_then(|a| a.collection("data-filtering-profiles"))
                .unwrap();
            let name_of = |to: &str, id: &str| {
                ((to, id) == ("data-profiles", "7")).then(|| "2024".to_string())
            };
            let mut items = vec![json!({"name": "2024", "data_profile_id": 7})];
            c.localize_with(&mut items, &name_of, &|_, _| false)
                .unwrap();
            assert!(
                !c.holds_ids(&items[0]),
                "the name is taken for an id of the source tenant: {}",
                items[0]
            );
        }

        /// A name that starts like the form that says the collection names
        /// the object it was exported for.
        #[test]
        fn rev71_bug_a_name_that_looks_like_a_told_collection_means_itself() {
            let c = super::super::api("dlp")
                .and_then(|a| a.collection("data-profiles"))
                .unwrap();
            let name_of = |to: &str, id: &str| {
                ((to, id) == ("data-patterns", "1")).then(|| "dictionaries/acme".to_string())
            };
            let mut items =
                vec![json!({"name": "p", "detection_rules": [{"rule_item": {"id": "1"}}]})];
            c.localize_with(&mut items, &name_of, &|_, _| false)
                .unwrap();
            let known = |to: &str, name: &str| match (to, name) {
                ("data-patterns", "dictionaries/acme") => Some(("901".to_string(), None)),
                ("dictionaries", "acme") => Some(("902".to_string(), None)),
                _ => None,
            };
            let sent = c.fill_refs(items.remove(0), &known).unwrap();
            assert_eq!(sent["detection_rules"][0]["rule_item"]["id"], "901");
        }

        /// In a listing, an id whose name two of the collections of a
        /// reference hold stays an id, and so does an id no listing has.
        #[test]
        fn an_id_whose_name_is_in_two_collections_says_which() {
            let c = sdwan("natpolicyrules");
            let name_of = |from: &str, id: &str| match (from, id) {
                ("natglobalprefixes", "g1") => Some("lan".to_string()),
                ("natlocalprefixes", "l1") => Some("lan".to_string()),
                ("natlocalprefixes", "l2") => Some("dmz".to_string()),
                _ => None,
            };
            let has_name = |from: &str, name: &str| {
                matches!(
                    (from, name),
                    ("natglobalprefixes", "lan") | ("natlocalprefixes", "lan" | "dmz")
                )
            };
            let mut items = vec![
                json!({"name": "a", "source_prefixes_id": "g1", "destination_prefixes_id": "l1"}),
                json!({"name": "b", "source_prefixes_id": "l2", "destination_prefixes_id": "x9"}),
            ];
            c.localize_with(&mut items, &name_of, &has_name).unwrap();
            // Item 71: the collection in front says which one is meant.
            assert_eq!(items[0]["source_prefixes_id"], "natglobalprefixes/lan");
            assert_eq!(items[0]["destination_prefixes_id"], "natlocalprefixes/lan");
            assert_eq!(items[1]["source_prefixes_id"], "dmz");
            assert_eq!(items[1]["destination_prefixes_id"], "x9");
            let reference = &c.refs[1];
            assert_eq!(
                reference.targets().collect::<Vec<_>>(),
                ["natglobalprefixes", "natlocalprefixes"]
            );
            assert!(reference.names("natlocalprefixes") && !reference.names("natzones"));
        }

        /// Every collection a reference can point into is listed before
        /// the collection that holds the reference, also the second one.
        #[test]
        fn every_collection_a_reference_can_name_is_listed_first() {
            for api in TENANT_APIS {
                for (at, c) in api.collections.iter().enumerate() {
                    for reference in c.refs {
                        for to in reference.targets().filter(|to| !to.contains(':')) {
                            let earlier = api.collections[..at].iter().any(|p| p.name == to);
                            assert!(
                                earlier || to == c.name,
                                "{}/{} refers to {to}, which is not listed first",
                                api.name,
                                c.name
                            );
                        }
                    }
                }
            }
        }

        /// The application definitions are read for their names alone.
        #[test]
        fn a_lookup_collection_is_never_written_and_has_no_file() {
            let lookups: Vec<(&str, &str)> = TENANT_APIS
                .iter()
                .flat_map(|a| a.collections.iter().map(move |c| (a.name, c)))
                .filter(|(_, c)| c.lookup)
                .map(|(api, c)| {
                    assert!(!c.creates && !c.changes && !c.deletes, "{}", c.name);
                    assert!(c.within.is_none() && c.view_of.is_none(), "{}", c.name);
                    assert!(c.refs.is_empty() && c.secrets.is_empty(), "{}", c.name);
                    (api, c.name)
                })
                .collect();
            assert_eq!(
                lookups,
                [
                    ("iot", "filters"),
                    ("browser", "users"),
                    ("sdwan", "appdefs")
                ]
            );
            let c = sdwan("appdefs");
            assert_eq!(
                (c.list_path, c.name_key),
                ("/sdwan/v2.6/api/appdefs", "display_name")
            );
            assert!(!fixtures::has_file("sdwan", "appdefs"));
            assert!(fixtures::has_file("sdwan", "natpolicyrules"));
        }

        /// The rule order of a set is a second view of the sets listing:
        /// only updated, after the deletes of a plan, and its lists hold
        /// the rules by their keys.
        #[test]
        fn the_rule_order_of_a_set_is_a_view_that_is_only_updated() {
            let views: Vec<(&str, &str)> = crate::sdwan::SDWAN
                .collections
                .iter()
                .filter(|c| c.changes)
                .filter_map(|c| Some((c.name, c.view_of?)))
                .collect();
            assert_eq!(
                views,
                [
                    ("sites-service-binding", "sites"),
                    ("natpolicyset-order", "natpolicysets"),
                    ("ngfwsecuritypolicyset-order", "ngfwsecuritypolicysets"),
                    ("perfmgmtpolicyset-order", "perfmgmtpolicysets"),
                    ("securitypolicyset-order", "securitypolicysets"),
                    (
                        "eventcorrelationpolicyset-order",
                        "eventcorrelationpolicysets"
                    ),
                ]
            );
            for (name, of) in views.into_iter().skip(1) {
                let (view, viewed) = (sdwan(name), sdwan(of));
                assert_eq!(view.list_path, viewed.list_path, "{name}");
                assert_eq!(view.update_path, viewed.update_path, "{name}");
                assert!(view.create_path.is_empty() && view.delete_path.is_empty());
                assert!(!view.creates && view.changes && !view.deletes, "{name}");
                // The NAT set refuses the delete of a rule its order names
                // (seen live), so its order is written before the deletes.
                // The security set took such a delete, and the performance
                // set was not seen either way; both keep the late update.
                assert_eq!(view.blocks_deletes, name == "natpolicyset-order", "{name}");
                // The lists of a view are top-level lists of names, the
                // form `without_listed` takes names out of.
                assert!(view
                    .refs
                    .iter()
                    .all(|r| r.path.is_empty() && r.form == RefForm::Id));
                assert!(
                    view.after_deletes != view.blocks_deletes && view.body_etag == Some("_etag"),
                    "{name}"
                );
                assert_eq!(
                    (view.name_key, view.id_key),
                    (viewed.name_key, viewed.id_key)
                );
                assert!(view.key_also.is_empty() && viewed.key_also.is_empty());
                // The view sends its lists and nothing the set sends.
                let sent = view.sends.unwrap();
                assert!(
                    sent.iter().all(|k| k.ends_with("policyrule_order")),
                    "{name}"
                );
                assert!(
                    sent.iter().all(|k| !viewed.sends.unwrap().contains(k)),
                    "{name}"
                );
                assert!(view.refs.iter().all(|r| sent.contains(&r.id_key)), "{name}");
                // A lock of the set locks its order too.
                let locks = |c: &TenantCollection| format!("{:?}", c.locked);
                assert_eq!(locks(view), locks(viewed), "{name}");
            }
            assert_eq!(
                exported("sdwan", "natpolicyset-order"),
                [json!({"name": "example-natpolicysets",
                    "destination_zone_policyrule_order":
                        ["example-natpolicyrules (example-natpolicysets)"],
                    "source_zone_policyrule_order":
                        ["example-natpolicyrules (example-natpolicysets)"]})]
            );
            assert_eq!(
                exported("sdwan", "ngfwsecuritypolicyset-order"),
                [
                    json!({"name": "example-ngfwsecuritypolicysets", "defaultrule_policyset": false,
                    "policyrule_order":
                        ["example-ngfwsecuritypolicyrules (example-ngfwsecuritypolicysets)"]})
                ]
            );
            let order = sdwan("perfmgmtpolicyset-order");
            let listed = &exported("sdwan", "perfmgmtpolicyset-order")[0];
            let known = |to: &str, name: &str| {
                let rule = "example-perfmgmtpolicyrules (example-perfmgmtpolicysets)";
                ((to, name) == ("perfmgmtpolicyrules", rule)).then(|| ("r-5".to_string(), None))
            };
            let body = order
                .fill_refs(order.sent_for(true, listed), &known)
                .unwrap();
            assert_eq!(body, json!({"link_health_policyrule_order": ["r-5"]}));
            // The names of an API are those an export knows.
            assert_eq!(
                names("sdwan")("natpolicyrules", "00000000-0000-4000-8000-0000000020c2"),
                Some("example-natpolicyrules (example-natpolicysets)".to_string())
            );
        }

        /// The priority policy set keeps the keys the live listing has
        /// besides the ones every set has; none of them holds an id.
        #[test]
        fn a_priority_policy_set_keeps_its_template_flag_and_its_mappings() {
            let set = &exported("sdwan", "prioritypolicysets")[0];
            for key in [
                "template",
                "default_rule_dscp_mappings",
                "business_priority_names",
                "bandwidth_allocation_schemes",
            ] {
                assert!(set.get(key).is_some(), "{key}");
                assert!(sdwan("prioritypolicysets").sends.unwrap().contains(&key));
            }
        }
    }

    /// Mutation review of item 72.
    mod rev72_mut {
        use super::item_27::{exported, names};
        use super::*;

        fn changed(v: &Value, change: fn(&mut Value)) -> Value {
            let mut v = v.clone();
            change(&mut v);
            v
        }

        /// The id every object gets that a snapshot names, by its
        /// collection and name.
        fn new_id(to: &str, name: &str) -> Option<Known> {
            Some((format!("{to}/{name}"), None))
        }

        /// The rule of the access and data policy as a tenant lists it,
        /// with a reference of every kind.
        fn full_rule() -> Value {
            let person = "00000000-0000-4000-8000-0000000004f1";
            let group = "00000000-0000-4000-8000-000000000401";
            let app = "00000000-0000-4000-8000-000000000404";
            json!({"id": "r", "name": "rule", "type": "Rule", "mode": "active",
                "scope": {
                    "users": {
                        "users": [{"id": person, "name": "P"}],
                        "excludedUsers": [{"id": person, "name": "P"}],
                        "userGroups": [{"id": group, "name": "G"}],
                        "excludedUserGroups": [{"id": group, "name": "G"}]
                    },
                    "deviceGroups": {"deviceGroups": [
                        {"id": "00000000-0000-4000-8000-00000000040c", "name": "D"}]}
                },
                "applications": {
                    "saas": {"specific": {"applicationIds": [{"id": app, "name": "A"}],
                        "urls": ["https://a.example"]}},
                    "private": {"specific": {"applicationIds": [{"id": app, "name": "A"}]}},
                    "nonWeb": {"specific": {"applicationIds": [{"id": app, "name": "A"}]}},
                    "localDesktop": {"specific": {"applicationIds": [{"id": app, "name": "A"}]}},
                    "applicationGroups": {"specific": {"applicationGroupIds": [
                        {"id": "00000000-0000-4000-8000-000000000409", "name": "AG"}]}}
                },
                "dlp": {"profileId": "2001", "profile": {"id": "2001", "name": "x"}},
                "dataControls": {"dlpProfileId": "2001",
                    "dlpProfile": {"id": "2001", "name": "x"}}})
        }

        /// Every object a rule names is a name in the snapshot and the id
        /// of the target tenant in the request, at each of the twelve
        /// places, and the URLs go out as objects.
        #[test]
        fn rev72_mut_every_reference_of_a_browser_rule_becomes_a_name_and_an_id_again() {
            let c = product("browser", "access-and-data-policy");
            let mut items = vec![full_rule()];
            c.localize(&mut items, &names("browser")).unwrap();
            let held = c.canonical_one(items.remove(0));
            let person = json!(["person@example.com"]);
            let group = json!(["example-local-group"]);
            let app = json!(["example-custom-app"]);
            let users = &held["scope"]["users"];
            assert_eq!(users["users"], person);
            assert_eq!(users["excludedUsers"], person);
            assert_eq!(users["userGroups"], group);
            assert_eq!(users["excludedUserGroups"], group);
            assert_eq!(
                held["scope"]["deviceGroups"]["deviceGroups"],
                json!(["example-device-group"])
            );
            for kind in ["saas", "private", "nonWeb", "localDesktop"] {
                let named = &held["applications"][kind]["specific"]["applicationIds"];
                assert_eq!(*named, app, "{kind}");
            }
            assert_eq!(held["dlp"], json!({"profileId": "example-profile"}));
            assert_eq!(
                held["dataControls"],
                json!({"dlpProfileId": "example-profile"})
            );
            let sent = c.fill_refs(c.sent(&held), &new_id).unwrap();
            let person = json!(["users/person@example.com"]);
            let group = json!(["user-groups/example-local-group"]);
            let app = json!(["applications/example-custom-app"]);
            assert_eq!(
                sent,
                json!({"name": "rule", "type": "Rule", "mode": "active",
                    "scope": {
                        "users": {"users": (person.clone()), "excludedUsers": person,
                            "userGroups": (group.clone()), "excludedUserGroups": group},
                        "deviceGroups": {
                            "deviceGroups": ["device-groups/example-device-group"]}
                    },
                    "applications": {
                        "saas": {"specific": {"applicationIds": (app.clone()),
                            "urls": [{"url": "https://a.example"}]}},
                        "private": {"specific": {"applicationIds": (app.clone())}},
                        "nonWeb": {"specific": {"applicationIds": (app.clone())}},
                        "localDesktop": {"specific": {"applicationIds": app}},
                        "applicationGroups": {"specific": {"applicationGroupIds": [
                            "application-groups/example-browser-app-group"]}}
                    },
                    "dlp": {"profileId": "dlp:data-profiles/example-profile"},
                    "dataControls": {
                        "dlpProfileId": "dlp:data-profiles/example-profile"}})
            );
        }

        /// The two controls the API refuses in the form it lists for them
        /// go only when they are off.
        #[test]
        fn rev72_mut_a_control_that_is_off_is_left_out_of_a_rule_request() {
            use crate::browser::policy_request;
            let off = json!({
                "dataControls": {"webpageDataMasking": {"action": "disable"}, "print": 1},
                "controls": {"customHttpHeader": {"mode": "default"}, "eula": 1}});
            assert_eq!(
                changed(&off, policy_request),
                json!({"dataControls": {"print": 1}, "controls": {"eula": 1}})
            );
            let on = json!({
                "dataControls": {"webpageDataMasking": {"action": "mask"}},
                "controls": {"customHttpHeader": {"mode": "enabled"}}});
            assert_eq!(changed(&on, policy_request), on);
        }

        /// The vendor's application counts as changed when it has a tag, or
        /// a classification other than the one it comes with, and an
        /// application of the tenant never does.
        #[test]
        fn rev72_mut_a_catalog_application_is_changed_by_a_tag_or_a_classification() {
            use crate::browser::is_changed_catalog;
            let app = |kind: &str, tags: Value, class: Value| json!({"type": kind, "tags": tags, "classification": class});
            let none = || json!([]);
            let tag = || json!([{"id": "t"}]);
            for kind in ["catalog", "localdesktopcatalog"] {
                assert!(is_changed_catalog(&app(kind, tag(), json!("Unclassified"))));
                assert!(is_changed_catalog(&app(kind, none(), json!("Sanctioned"))));
                assert!(!is_changed_catalog(&app(
                    kind,
                    none(),
                    json!("Unclassified")
                )));
                assert!(!is_changed_catalog(&app(kind, none(), Value::Null)));
            }
            assert!(!is_changed_catalog(&app(
                "custom",
                tag(),
                json!("Sanctioned")
            )));
        }

        /// A snapshot holds no `null` of an application and not the URL the
        /// server makes for a non-web one; a request has the URLs as
        /// objects, one that is an object stays, and the tags are `tagIDs`.
        #[test]
        fn rev72_mut_an_application_loses_its_nulls_and_gets_the_request_form() {
            use crate::browser::{application_listed, application_request};
            assert_eq!(
                changed(
                    &json!({"type": "non-web", "urls": ["u"], "category": null, "port": 1}),
                    application_listed
                ),
                json!({"type": "non-web", "port": 1})
            );
            let custom = json!({"type": "custom", "urls": ["u"]});
            assert_eq!(changed(&custom, application_listed), custom);
            assert_eq!(
                changed(
                    &json!({"urls": ["u", {"url": "v", "strict_mode": true}], "tags": ["t"]}),
                    application_request
                ),
                json!({"urls": [{"url": "u"}, {"url": "v", "strict_mode": true}],
                    "tagIDs": ["t"]})
            );
        }

        /// The order of a policy names the section a rule is in, in each of
        /// the four policies, and goes back with the ids.
        #[test]
        fn rev72_mut_the_section_of_a_rule_is_a_reference_of_every_policy_order() {
            for policy in [
                "sign-in-policy",
                "security-policy",
                "access-and-data-policy",
                "customization-policy",
            ] {
                let name = format!("{policy}-order");
                let c = product("browser", &name);
                let mut items = crate::browser::policy_order(vec![
                    json!({"id": "s", "type": "Section"}),
                    json!({"id": "r", "type": "Rule", "section": {"id": "s", "name": "x"}}),
                ])
                .unwrap();
                let known = |to: &str, id: &str| (to == policy).then(|| format!("name of {id}"));
                c.localize(&mut items, &known).unwrap();
                assert_eq!(
                    items[0]["positions"],
                    json!([{"type": "Section", "id": "name of s"},
                        {"type": "Rule", "id": "name of r", "sectionId": "name of s"}]),
                    "{policy}"
                );
                assert_eq!(
                    (c.reuse, c.after_deletes, c.update_at),
                    (Some(policy), true, At::Path),
                    "{policy}"
                );
            }
            assert_eq!(
                product("browser", "catalog-applications").reuse,
                Some("applications")
            );
        }

        /// The body that takes a user out of a group.
        #[test]
        fn rev72_mut_a_member_is_removed_by_its_id() {
            assert_eq!(
                crate::browser::member_removed("u1"),
                json!({"users": [{"userId": "u1", "action": "remove"}]})
            );
        }

        /// Which collections an older snapshot holds in part, because their
        /// objects have more in them since item 72.
        #[test]
        fn rev72_mut_the_collections_older_snapshots_hold_in_part_are_marked() {
            let marked: Vec<String> = TENANT_APIS
                .iter()
                .flat_map(|a| a.collections.iter().map(move |c| (a, c)))
                .filter(|(_, c)| c.whole_since == WHOLE_72)
                .map(|(a, c)| format!("{}/{}", a.name, c.name))
                .collect();
            assert_eq!(
                marked,
                [
                    "airs/profiles",
                    "dlp/document-types",
                    "iot/custom-attributes",
                    "adns/security-policy-rules",
                    "airs-red-teaming/adapters",
                    "airs-red-teaming/targets",
                    "browser/applications",
                    "browser/cloud-storage",
                    "browser/sign-in-policy",
                    "browser/security-policy",
                    "browser/access-and-data-policy",
                    "browser/customization-policy",
                    "tls-protect/tag-values",
                ]
            );
        }

        /// The segment of a path by the type in the body, or by the type at
        /// the end of the key, also of a numbered copy.
        #[test]
        fn rev72_mut_the_kind_of_a_numbered_copy_is_read_from_its_key() {
            let kind = crate::browser::POLICY_KIND;
            assert_eq!(kind.segment(None, "a (Rule)"), Some("rules"));
            assert_eq!(kind.segment(None, "a (Section) (copy 2)"), Some("sections"));
            assert_eq!(kind.segment(None, "a (Rule) b"), None);
            let section = json!({"type": "Section"});
            assert_eq!(kind.segment(Some(&section), "a (Rule)"), Some("sections"));
        }

        /// What clears a description: a blank for a folder, and no key for
        /// a label. Any other text goes as it is.
        #[test]
        fn rev72_mut_an_empty_description_has_its_own_request_form() {
            let known = |_: &str, _: &str| None;
            let sent = |name: &str, text: &str| {
                let c = product("setup", name);
                c.fill_refs(json!({"name": "n", "description": text}), &known)
                    .unwrap()
            };
            assert_eq!(
                sent("folders", ""),
                json!({"name": "n", "description": " "})
            );
            assert_eq!(sent("labels", ""), json!({"name": "n"}));
            for name in ["folders", "labels"] {
                assert_eq!(sent(name, "d"), json!({"name": "n", "description": "d"}));
            }
        }

        /// An AI Security profile holds the names of its DLP profiles and
        /// nothing of what the server fills in, and a request has the empty
        /// list the server wants.
        #[test]
        fn rev72_mut_an_airs_profile_names_its_dlp_profiles_alone() {
            let c = product("airs", "profiles");
            let leak = |member: Value| {
                json!([{"model-configuration": {"data-protection": {
                    "data-leak-detection": {"action": "block", "member": [member]}}}}])
            };
            let mut items = vec![json!({"profile_name": "p", "revision": 1, "policy": {
                "ai-security-profiles":
                    (leak(json!({"text": "one", "id": "7", "version": "2"}))),
                "dlp-data-profiles": [{"name": "one", "uuid": "7"}]}})];
            c.localize(&mut items, &|_, _| None).unwrap();
            let held = c.canonical_one(items.remove(0));
            assert_eq!(
                held["policy"],
                json!({"ai-security-profiles": (leak(json!({"text": "one"})))})
            );
            let sent = c.fill_refs(held.clone(), &|_, _| None).unwrap();
            assert_eq!(sent["policy"]["dlp-data-profiles"], json!([]));
            let (path, target) = c.needs[0];
            assert_eq!(target, "dlp:data-profiles");
            assert_eq!(texts_at(&held, path), ["one"]);
        }

        /// The name of the training file is taken from the metadata of a
        /// listing, and the files a create needs follow the technique.
        #[test]
        fn rev72_mut_a_document_type_says_which_files_it_is_made_from() {
            let c = product("dlp", "document-types");
            let mut items = vec![json!({"id": "1", "name": "d", "type": "custom",
                "metadata": {"original_file_name": "a.pdf", "size": 1}})];
            c.localize(&mut items, &|_, _| None).unwrap();
            assert_eq!(
                c.canonical_one(items.remove(0)),
                json!({"name": "d", "type": "custom", "original_file_name": "a.pdf"})
            );
            let parts = c.upload.unwrap().training.unwrap();
            let of = |t: &str| parts(&json!({"detection_technique": t}));
            assert_eq!(of("document_fingerprint"), ["file"]);
            assert_eq!(of("trainable_classifier"), ["positive", "negative"]);
            // The planner asks no text of such an upload.
            assert_eq!(c.upload_text(&json!({"name": "d"})), Ok(None));
        }

        /// A custom attribute names its saved filters, and nothing the
        /// server gives a rule stays.
        #[test]
        fn rev72_mut_a_custom_attribute_names_its_filters_and_is_sent_under_another_key() {
            let held = exported("iot", "custom-attributes");
            assert_eq!(
                held[0]["ruleOrders"],
                json!([{"customAttributeValue": "example-value", "filterId": "example-filter"}])
            );
            let c = product("iot", "custom-attributes");
            let sent = c.fill_refs(held[0].clone(), &new_id).unwrap();
            assert!(sent.get("ruleOrders").is_none(), "{sent:?}");
            assert_eq!(
                sent["valueFilterMapping"],
                json!([{"customAttributeValue": "example-value",
                    "filterId": "filters/example-filter"}])
            );
            assert_eq!(c.delete_at, At::IdInQuery("customAttributeId"));
            assert!(c.uses_id());
            // An update or a delete that names the object by its id in the
            // body or the query needs that id, also on its own.
            let body = TenantCollection {
                changes: true,
                update_at: At::Body(&[("id", Part::Id)]),
                deletes: false,
                ..PLAIN
            };
            assert!(body.uses_id());
            let query = TenantCollection {
                changes: false,
                delete_at: At::IdInQuery("id"),
                deletes: true,
                ..PLAIN
            };
            assert!(query.uses_id());
        }

        /// The groups of a DNS rule condition are the texts a request takes.
        #[test]
        fn rev72_mut_the_groups_of_a_dns_rule_are_texts() {
            let held = exported("adns", "security-policy-rules");
            assert_eq!(
                held[0]["rule"]["conditions"],
                json!([{"type": "usergroup", "values": ["example-value"]}])
            );
        }

        /// The keys that differ between a create and an update, or that the
        /// request wants besides the object.
        #[test]
        fn rev72_mut_the_request_forms_of_the_new_writes_are_pinned() {
            let connectors = product("ztna-connector", "connectors");
            let v = json!({"name": "n", "description": "d", "group": "g"});
            assert_eq!(connectors.sent_for(false, &v), v);
            assert_eq!(connectors.sent_for(true, &v), json!({"description": "d"}));
            let storage = product("browser", "cloud-storage");
            let v = json!({"displayName": "n", "type": "google", "google": {}});
            assert_eq!(storage.sent_for(false, &v), v);
            assert_eq!(storage.sent_for(true, &v), json!({"google": {}}));
            let adapters = product("airs-red-teaming", "adapters");
            let sent = adapters
                .fill_refs(json!({"name": "a"}), &|_, _| None)
                .unwrap();
            assert_eq!(sent, json!({"name": "a", "prompt": "Hello"}));
            let targets = product("airs-red-teaming", "targets");
            assert_eq!(targets.write_query, [("validate", "false")]);
            assert_eq!(targets.id_keys, ["network_broker_channel_uuid"]);
            let sets = product("airs-red-teaming", "custom-prompt-sets");
            assert_eq!(sets.names, [("property_names", "property-names")]);
            let apps = product("browser", "applications");
            assert_eq!(apps.update_fixed, ["type"]);
            let subnets = product("adns", "connection-source-subnets");
            assert_eq!(subnets.create_reply, Reply::Under("item"));
            let segments = product("iot", "network-segments");
            assert_eq!(segments.carried, ["firewallsList"]);
            assert_eq!(segments.update_at, At::Body(&[("segmentId", Part::Id)]));
            let verb = |api: &str, name: &str| product(api, name).update_verb;
            assert_eq!(verb("tls-protect", "issuer-policies"), Verb::Patch);
            assert_eq!(verb("tls-protect", "updates-config"), Verb::Patch);
            assert_eq!(verb("tls-protect", "auto-renewal"), Verb::Put);
            assert_eq!(product("tls-protect", "tags").delete_at, At::NameInPath);
        }

        /// The credentials of a target are secret fields, and the command
        /// line that repeats them is no part of a snapshot.
        #[test]
        fn rev72_mut_the_credentials_of_a_red_teaming_target_are_hidden() {
            let c = product("airs-red-teaming", "targets");
            let text = "example-secret-value";
            let held = c.canonical_one(json!({"name": "t",
                "auth_config": {"token": text},
                "adapter_variable_overrides": [{"key": "k", "value": text}],
                "connection_params": {"request_headers": {"X-Api-Key": text},
                    "target_connection_config": {"password": text},
                    "curl": text, "audio_curl": text, "response_key": "a"}}));
            let whole = held.to_string();
            assert!(!whole.contains(text), "{whole}");
            let params = held["connection_params"].as_object().unwrap();
            assert!(!params.contains_key("curl") && !params.contains_key("audio_curl"));
        }

        /// The secret of a storage integration is asked for although no
        /// answer holds it, and one the server echoes is not replaced
        /// before it is seen as a secret.
        #[test]
        fn rev72_mut_a_secret_no_answer_holds_gets_the_placeholder() {
            let c = product("browser", "cloud-storage");
            let hidden = crate::snapshot::SECRET_PLACEHOLDER;
            let mut items = vec![
                json!({"displayName": "m", "microsoft": {"clientId": "c"}}),
                json!({"displayName": "g", "google": {"serviceAccountKey": "echoed"}}),
            ];
            c.localize(&mut items, &|_, _| None).unwrap();
            assert_eq!(
                items,
                [
                    json!({"displayName": "m",
                        "microsoft": {"clientId": "c", "clientSecret": hidden}}),
                    json!({"displayName": "g", "google": {"serviceAccountKey": "echoed"}}),
                ]
            );
        }

        /// Two objects of one name get numbers by their content, whatever
        /// the order of the listing, and the number is in the key, in the
        /// snapshot, and in no request.
        #[test]
        fn rev72_mut_two_objects_of_one_name_are_numbered_by_content() {
            let groups = product("browser", "application-groups");
            let a = json!({"id": "2", "name": "n", "description": "a"});
            let b = json!({"id": "1", "name": "n", "description": "b"});
            let c = json!({"id": "3", "name": "n", "description": "c"});
            let numbers = |mut raw: Vec<Value>| -> Vec<(String, Option<u64>)> {
                groups.number_copies(&mut raw);
                let mut found: Vec<_> = raw
                    .iter()
                    .map(|v| {
                        let text = v["description"].as_str().unwrap().to_string();
                        (text, v.get(COPY).and_then(Value::as_u64))
                    })
                    .collect();
                found.sort();
                found
            };
            let wanted = [
                ("a".to_string(), None),
                ("b".to_string(), Some(2)),
                ("c".to_string(), Some(3)),
            ];
            assert_eq!(numbers(vec![a.clone(), b.clone(), c.clone()]), wanted);
            assert_eq!(numbers(vec![c, b.clone(), a]), wanted);
            let mut second = b;
            second
                .as_object_mut()
                .unwrap()
                .insert(COPY.to_string(), json!(2));
            assert_eq!(groups.key_of(&second).as_deref(), Some("n (copy 2)"));
            let held = groups.canonical_one(second);
            assert_eq!(held[COPY], json!(2));
            assert!(groups.sent(&held).get(COPY).is_none());
            // Also where a request holds the whole object.
            let whole = TenantCollection {
                sends: None,
                ..PLAIN
            };
            assert_eq!(
                whole.sent(&json!({"name": "n", "copy": 2})),
                json!({"name": "n"})
            );
        }

        /// The vendor's object keeps the plain name, so the one of the
        /// tenant is the copy, equal copies of a collection that may list
        /// an object twice are one, and a listing of revisions or of a
        /// lookup collection is left alone.
        #[test]
        fn rev72_mut_shipped_equal_and_listed_only_objects_get_no_number() {
            let copies = |c: &TenantCollection, mut raw: Vec<Value>| -> Vec<Option<u64>> {
                c.number_copies(&mut raw);
                raw.iter()
                    .map(|v| v.get(COPY).and_then(Value::as_u64))
                    .collect()
            };
            let patterns = product("dlp", "data-patterns");
            let shipped = json!({"id": "1", "name": "n", "type": "predefined"});
            let own = json!({"id": "2", "name": "n", "type": "custom"});
            assert_eq!(copies(patterns, vec![own, shipped]), [Some(2), None]);
            let apps = product("browser", "catalog-applications");
            let app = |id: &str, class: &str| json!({"id": id, "name": "n", "type": "catalog", "classification": class});
            assert!(apps.same_name_twice);
            assert_eq!(
                copies(apps, vec![app("1", "a"), app("2", "a"), app("3", "b")]),
                [None, None, Some(2)]
            );
            let users = product("browser", "users");
            let user = |id: &str| json!({"id": id, "email": "e"});
            assert_eq!(copies(users, vec![user("1"), user("2")]), [None, None]);
            let profiles = product("airs", "profiles");
            let revision = |n: u64| json!({"profile_id": "x", "profile_name": "p", "revision": n});
            assert_eq!(
                copies(profiles, vec![revision(1), revision(2)]),
                [None, None]
            );
        }

        /// A key that a snapshot holds a name under is found in a raw item
        /// under the id, and one that is flattened under its field.
        #[test]
        fn rev72_mut_the_key_of_a_raw_item_reads_the_id_and_the_flattened_field() {
            let values = product("tls-protect", "tag-values");
            assert_eq!(
                values
                    .key_of(&json!({"value": "v", "tagId": "t1"}))
                    .as_deref(),
                Some("v (t1)")
            );
            assert_eq!(
                values
                    .key_of(&json!({"value": "v", "tag": "name", "tagId": "t1"}))
                    .as_deref(),
                Some("v (name)")
            );
            let flat = TenantCollection {
                key_also: &["kind"],
                flatten: &[("kind", "code")],
                ..PLAIN
            };
            assert_eq!(
                flat.key_of(&json!({"name": "n", "kind": {"code": "x", "name": "X"}}))
                    .as_deref(),
                Some("n (x)")
            );
        }

        /// A URL with a credential is kept in the plain form next to the
        /// other secrets, and a side that compares none hands it out as the
        /// placeholder; another URL stays as it is.
        #[test]
        fn rev72_mut_a_url_with_a_credential_is_kept_like_a_secret() {
            let c = product("browser", "applications");
            let url = "https://svc:hunter2@intranet.example.com/";
            let app = json!({"name": "a", "type": "custom", "urls": [url, "https://b.example"]});
            let held = c.canonical_one_keeping(app, true);
            assert_eq!(
                held["urls"],
                json!([(crate::snapshot::plain(url)), "https://b.example"])
            );
            assert_eq!(
                c.without_secrets(held)["urls"],
                json!([(crate::snapshot::SECRET_PLACEHOLDER), "https://b.example"])
            );
        }

        /// The id of an Enterprise DLP profile is a short number, so one no
        /// listing resolved is told from a name by the target alone.
        #[test]
        fn rev72_mut_a_short_number_is_an_unresolved_id_only_for_another_api() {
            let c = product("browser", "access-and-data-policy");
            let rule = json!({"dlp": {"profileId": "2001"},
                "dataControls": {"dlpProfileId": "a-name"},
                "scope": {"users": {"userGroups": ["2002"]}}});
            assert_eq!(c.unresolved_ids(&rule), ["2001"]);
        }
    }
}

/// The fixtures of the collections of the product APIs of item 26, in the
/// order a pull lists them.
#[cfg(test)]
pub mod fixtures {
    use crate::http::fake::FakeTransport;

    /// The fixture of one collection of an API of item 27.
    macro_rules! fx {
        ($api:literal, $collection:literal) => {
            (
                $api,
                $collection,
                include_str!(concat!(
                    "../tests/fixtures/api/",
                    $api,
                    "-",
                    $collection,
                    ".json"
                )),
            )
        };
    }

    pub const PRODUCTS: &[(&str, &str, &str)] = &[
        (
            "dlp",
            "data-patterns",
            include_str!("../tests/fixtures/api/dlp-data-patterns.json"),
        ),
        (
            "dlp",
            "dictionaries",
            include_str!("../tests/fixtures/api/dlp-dictionaries.json"),
        ),
        (
            "dlp",
            "document-types",
            include_str!("../tests/fixtures/api/dlp-document-types.json"),
        ),
        (
            "dlp",
            "edm-datasets",
            include_str!("../tests/fixtures/api/dlp-edm-datasets.json"),
        ),
        (
            "dlp",
            "data-profiles",
            include_str!("../tests/fixtures/api/dlp-data-profiles.json"),
        ),
        (
            "dlp",
            "data-filtering-profiles",
            include_str!("../tests/fixtures/api/dlp-data-filtering-profiles.json"),
        ),
        (
            "dlp",
            "peripherals",
            include_str!("../tests/fixtures/api/dlp-peripherals.json"),
        ),
        (
            "dlp",
            "endpoint-policies",
            include_str!("../tests/fixtures/api/dlp-endpoint-policies.json"),
        ),
        (
            "dlp",
            "ocr",
            include_str!("../tests/fixtures/api/dlp-ocr.json"),
        ),
        (
            "iot",
            "groups",
            include_str!("../tests/fixtures/api/iot-groups.json"),
        ),
        (
            "iot",
            "sites",
            include_str!("../tests/fixtures/api/iot-sites.json"),
        ),
        (
            "iot",
            "network-segments",
            include_str!("../tests/fixtures/api/iot-network-segments.json"),
        ),
        (
            "iot",
            "subnets",
            include_str!("../tests/fixtures/api/iot-subnets.json"),
        ),
        (
            "iot",
            "filters",
            include_str!("../tests/fixtures/api/iot-filters.json"),
        ),
        (
            "iot",
            "custom-attributes",
            include_str!("../tests/fixtures/api/iot-custom-attributes.json"),
        ),
        (
            "log-forwarding",
            "syslog-profiles",
            include_str!("../tests/fixtures/api/log-forwarding-syslog-profiles.json"),
        ),
        (
            "log-forwarding",
            "https-profiles",
            include_str!("../tests/fixtures/api/log-forwarding-https-profiles.json"),
        ),
        (
            "log-forwarding",
            "email-profiles",
            include_str!("../tests/fixtures/api/log-forwarding-email-profiles.json"),
        ),
        (
            "posture",
            "checks",
            include_str!("../tests/fixtures/api/posture-checks.json"),
        ),
        (
            "iam",
            "custom-roles",
            include_str!("../tests/fixtures/api/iam-custom-roles.json"),
        ),
        fx!("adns", "ca-certs"),
        fx!("adns", "edls"),
        fx!("adns", "custom-fqdns"),
        fx!("adns", "internal-domains"),
        fx!("adns", "misconfigured-domains"),
        fx!("adns", "profiles"),
        fx!("adns", "connection-sources"),
        fx!("adns", "connection-source-subnets"),
        fx!("adns", "security-policy-rules"),
        fx!("agentless-access", "application-profiles"),
        fx!("agentless-access", "applications"),
        fx!("agentless-access", "application-groups"),
        fx!("agentless-access", "application-policies"),
        fx!("compliance", "definitions"),
        fx!("ztna-connector", "connector-groups"),
        fx!("ztna-connector", "connectors"),
        fx!("ztna-connector", "applications"),
        fx!("ztna-connector", "subnets"),
        fx!("ztna-connector", "wildcards"),
        fx!("airs-model-security", "security-groups"),
        fx!("airs-model-security", "supply-chain-security-groups"),
        fx!("airs-model-security", "custom-rules"),
        fx!("airs-model-security", "custom-rule-assignments"),
        fx!("airs-model-security", "rule-instances"),
        fx!("airs-red-teaming", "adapters"),
        fx!("airs-red-teaming", "targets"),
        fx!("airs-red-teaming", "property-names"),
        fx!("airs-red-teaming", "property-values"),
        fx!("airs-red-teaming", "custom-prompt-sets"),
        fx!("airs-red-teaming", "custom-prompts"),
        fx!("browser", "user-groups"),
        fx!("browser", "users"),
        fx!("browser", "user-group-members"),
        fx!("browser", "tags"),
        fx!("browser", "applications"),
        fx!("browser", "catalog-applications"),
        fx!("browser", "application-groups"),
        fx!("browser", "device-groups"),
        fx!("browser", "cloud-storage"),
        fx!("browser", "sign-in-policy"),
        fx!("browser", "sign-in-policy-order"),
        fx!("browser", "security-policy"),
        fx!("browser", "security-policy-order"),
        fx!("browser", "access-and-data-policy"),
        fx!("browser", "access-and-data-policy-order"),
        fx!("browser", "customization-policy"),
        fx!("browser", "customization-policy-order"),
        fx!("tls-protect", "tags"),
        fx!("tls-protect", "issuer-policies"),
        fx!("tls-protect", "tag-values"),
        fx!("tls-protect", "issuing-templates"),
        fx!("tls-protect", "request-approval-rules"),
        fx!("tls-protect", "revocation-approval-rules"),
        fx!("tls-protect", "auto-renewal"),
        fx!("tls-protect", "expiration-notifications"),
        fx!("tls-protect", "updates-config"),
        fx!("sdwan", "networkcontexts"),
        fx!("sdwan", "securityzones"),
        fx!("sdwan", "natzones"),
        fx!("sdwan", "natpolicypools"),
        fx!("sdwan", "natglobalprefixes"),
        fx!("sdwan", "natlocalprefixes"),
        fx!("sdwan", "networkpolicyglobalprefixes"),
        fx!("sdwan", "networkpolicylocalprefixes"),
        fx!("sdwan", "prioritypolicyglobalprefixes"),
        fx!("sdwan", "prioritypolicylocalprefixes"),
        fx!("sdwan", "ngfwsecuritypolicyglobalprefixes"),
        fx!("sdwan", "ngfwsecuritypolicylocalprefixes"),
        fx!("sdwan", "globalprefixfilters"),
        fx!("sdwan", "localprefixfilters"),
        fx!("sdwan", "ipfixcollectorcontexts"),
        fx!("sdwan", "ipfixfiltercontexts"),
        fx!("sdwan", "ipfixglobalprefixes"),
        fx!("sdwan", "ipfixlocalprefixes"),
        fx!("sdwan", "ipfixtemplates"),
        fx!("sdwan", "ipfixprofiles"),
        fx!("sdwan", "dnsserviceroles"),
        fx!("sdwan", "dnsserviceprofiles"),
        fx!("sdwan", "elementsystemlimitprofiles"),
        fx!("sdwan", "pathgroups"),
        fx!("sdwan", "wannetworks"),
        fx!("sdwan", "wanoverlays"),
        fx!("sdwan", "vrfcontexts"),
        fx!("sdwan", "vrfcontextprofiles"),
        fx!("sdwan", "probeconfigs"),
        fx!("sdwan", "probeprofiles"),
        fx!("sdwan", "waninterfacelabels"),
        fx!("sdwan", "perfmgmtthresholdprofiles"),
        fx!("sdwan", "natpolicysets"),
        fx!("sdwan", "networkpolicysets"),
        fx!("sdwan", "prioritypolicysets"),
        fx!("sdwan", "ngfwsecuritypolicysets"),
        fx!("sdwan", "perfmgmtpolicysets"),
        fx!("sdwan", "natpolicysetstacks"),
        fx!("sdwan", "networkpolicysetstacks"),
        fx!("sdwan", "prioritypolicysetstacks"),
        fx!("sdwan", "ngfwsecuritypolicysetstacks"),
        fx!("sdwan", "perfmgmtpolicysetstacks"),
        fx!("sdwan", "securityprofilegroups"),
        fx!("sdwan", "syslogserverprofiles"),
        fx!("sdwan", "ntp-templates"),
        fx!("sdwan", "apnprofiles"),
        fx!("sdwan", "deviceidprofiles"),
        fx!("sdwan", "ipsecprofiles"),
        fx!("sdwan", "tacacs-plus-profiles"),
        fx!("sdwan", "servicelabels"),
        fx!("sdwan", "multicastpeergroups"),
        fx!("sdwan", "securitypolicysets"),
        fx!("sdwan", "policysets"),
        fx!("sdwan", "sites"),
        fx!("sdwan", "serviceendpoints"),
        fx!("sdwan", "servicebindingmaps"),
        fx!("sdwan", "sites-service-binding"),
        fx!("sdwan", "useridagents"),
        fx!("sdwan", "appdefs"),
        fx!("sdwan", "appdefs-custom"),
        fx!("sdwan", "networkpolicyrules"),
        fx!("sdwan", "prioritypolicyrules"),
        fx!("sdwan", "natpolicyrules"),
        fx!("sdwan", "ngfwsecuritypolicyrules"),
        fx!("sdwan", "perfmgmtpolicyrules"),
        fx!("sdwan", "natpolicyset-order"),
        fx!("sdwan", "ngfwsecuritypolicyset-order"),
        fx!("sdwan", "perfmgmtpolicyset-order"),
        fx!("sdwan", "securitypolicyrules"),
        fx!("sdwan", "securitypolicyset-order"),
        fx!("sdwan", "policyrules"),
        fx!("sdwan", "eventcorrelationpolicysets"),
        fx!("sdwan", "eventcorrelationpolicyrules"),
        fx!("sdwan", "eventcorrelationpolicyset-order"),
        fx!("sdwan", "enterpriseprefixset"),
        fx!("sdwan", "site-waninterfaces"),
        fx!("sdwan", "site-lannetworks"),
        fx!("sdwan", "site-dhcpservers"),
        fx!("sdwan", "site-hubclusters"),
        fx!("sdwan", "site-spokeclusters"),
        fx!("sdwan", "site-securityzones"),
        fx!("sdwan", "site-natlocalprefixes"),
        fx!("sdwan", "site-networkpolicylocalprefixes"),
        fx!("sdwan", "site-prioritypolicylocalprefixes"),
        fx!("sdwan", "site-ngfwsecuritypolicylocalprefixes"),
        fx!("sdwan", "site-ipfixlocalprefixes"),
        fx!("sdwan", "site-prefixfilters"),
        fx!("sdwan", "site-multicastsourcesiteconfigs"),
        fx!("sdwan", "site-demsiteconfigs"),
        fx!("sdwan", "site-deviceidconfigs"),
        fx!("sdwan", "site-extensions"),
        fx!("sdwan", "site-pathprefixdistributionfilters"),
        fx!("sdwan", "site-pathprefixdistributionfilterassociation"),
        fx!("sdwan", "site-prefixdistributionspokelists"),
        fx!("sdwan", "site-prismaaccess-configs"),
        fx!("sdwan", "site-ciphers"),
    ];

    /// The answers by id of the collections that take details
    /// (`TenantCollection::detail`): one answer per collection, which
    /// stands for the answer of every object that is read by id.
    pub const DETAILS: &[(&str, &str, &str)] = &[
        (
            "posture",
            "checks",
            include_str!("../tests/fixtures/api/posture-checks-detail.json"),
        ),
        (
            "adns",
            "custom-fqdns",
            include_str!("../tests/fixtures/api/adns-custom-fqdns-detail.json"),
        ),
        (
            "airs-model-security",
            "supply-chain-security-groups",
            include_str!(
                "../tests/fixtures/api/airs-model-security-supply-chain-security-groups-detail.json"
            ),
        ),
        (
            "airs-red-teaming",
            "adapters",
            include_str!("../tests/fixtures/api/airs-red-teaming-adapters-detail.json"),
        ),
        (
            "airs-red-teaming",
            "targets",
            include_str!("../tests/fixtures/api/airs-red-teaming-targets-detail.json"),
        ),
        (
            "browser",
            "sign-in-policy",
            include_str!("../tests/fixtures/api/browser-sign-in-policy-detail.json"),
        ),
        (
            "browser",
            "security-policy",
            include_str!("../tests/fixtures/api/browser-security-policy-detail.json"),
        ),
        (
            "browser",
            "access-and-data-policy",
            include_str!("../tests/fixtures/api/browser-access-and-data-policy-detail.json"),
        ),
        (
            "browser",
            "customization-policy",
            include_str!("../tests/fixtures/api/browser-customization-policy-detail.json"),
        ),
    ];

    /// The answer by id of an object of `collection`, when the collection
    /// takes details.
    pub fn detail(api: &str, collection: &str) -> Option<&'static str> {
        DETAILS
            .iter()
            .find(|(a, c, _)| *a == api && *c == collection)
            .map(|(_, _, body)| *body)
    }

    /// The text a download of a tenant-level object gives, when `url` asks
    /// for one (`TenantCollection::download`).
    pub fn download_at(method: &crate::http::Method, url: &str) -> Option<&'static str> {
        let asks = super::TENANT_APIS.iter().any(|a| {
            a.collections.iter().any(|c| {
                c.download.is_some_and(|(segment, _)| {
                    url.starts_with(&format!("{}{}/", a.base_url, c.list_path))
                        && url.ends_with(&format!("/{segment}"))
                })
            })
        });
        (asks && *method == crate::http::Method::Get)
            .then_some("-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----\n")
    }

    /// The detail fixture for a read by id at `path` (without the host) of
    /// an object of `api`, by the collection whose detail path it is below.
    pub fn detail_at(api: &str, path: &str) -> Option<&'static str> {
        let found = super::api(api)?.collections.iter().find(|c| {
            let below = match c.detail_path {
                "" => c.list_path,
                path => path,
            };
            !c.detail.is_empty()
                && path
                    .strip_prefix(below)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|id| !id.is_empty() && !id.contains('/'))
        })?;
        detail(api, found.name)
    }

    #[test]
    fn every_collection_that_takes_details_has_a_detail_fixture() {
        for api in &super::TENANT_APIS[2..] {
            for c in api.collections.iter().filter(|c| !c.detail.is_empty()) {
                assert!(
                    detail(api.name, c.name).is_some(),
                    "{}/{}",
                    api.name,
                    c.name
                );
            }
        }
        for (api, collection, body) in DETAILS {
            let c = super::api(api).and_then(|a| a.collection(collection));
            assert!(
                c.is_some_and(|c| !c.detail.is_empty()),
                "{api}/{collection}"
            );
            crate::json::parse(body).unwrap();
        }
    }

    pub fn body(api: &str, collection: &str) -> &'static str {
        PRODUCTS
            .iter()
            .find(|(a, c, _)| *a == api && *c == collection)
            .map(|(_, _, body)| *body)
            .unwrap_or_else(|| panic!("no fixture for {api}/{collection}"))
    }

    /// True when a snapshot holds a file for the collection (see
    /// `TenantCollection::lookup`).
    pub fn has_file(api: &str, collection: &str) -> bool {
        let c = super::api(api).and_then(|a| a.collection(collection));
        c.is_some_and(|c| !c.lookup)
    }

    /// What a parent of a `within` collection answers that holds nothing.
    static EMPTY: (&str, &str, &str) = (
        "browser",
        "user-group-members",
        r#"{"pageInfo": {"hasNextPage": false}, "data": []}"#,
    );

    /// The fixtures as a pull asks for them: none for a collection that
    /// uses the listing of another, and an empty answer for the second
    /// user group.
    pub fn listings() -> Vec<&'static (&'static str, &'static str, &'static str)> {
        let mut all = Vec::new();
        for fixture in PRODUCTS {
            let c = super::api(fixture.0)
                .unwrap()
                .collection(fixture.1)
                .unwrap();
            if c.reuse.is_none() {
                all.push(fixture);
            }
            if fixture.1 == EMPTY.1 {
                all.push(&EMPTY);
            }
        }
        all
    }

    /// Queues the fixture listings of one product API.
    pub fn queue(t: &FakeTransport, api: &'static str) {
        for (a, _, body) in listings().into_iter().filter(|f| f.0 == api) {
            t.respond_api(a, 200, body);
        }
    }

    /// Queues the fixture listings of every product API.
    pub fn queue_all(t: &FakeTransport) {
        for api in &super::TENANT_APIS[2..] {
            queue(t, api.name);
        }
    }

    #[test]
    fn there_is_a_fixture_for_every_collection_of_the_product_apis_in_pull_order() {
        let pulled: Vec<(&str, &str)> = super::TENANT_APIS[2..]
            .iter()
            .flat_map(|a| a.collections.iter().map(move |c| (a.name, c.name)))
            .collect();
        let held: Vec<(&str, &str)> = PRODUCTS.iter().map(|(a, c, _)| (*a, *c)).collect();
        assert_eq!(pulled, held);
    }

    #[test]
    fn review_an_archived_pattern_does_not_stop_the_export_or_come_back() {
        use crate::json::json;
        let c = crate::scope::DLP.collection("data-patterns").unwrap();
        let archived = json!({"id": "1001", "name": "p", "type": "custom", "status": "deleted",
            "detection_config": {}});
        let active = json!({"id": "1002", "name": "p", "type": "custom", "status": "active",
            "detection_config": {}});
        let got = c.current(vec![archived.clone(), active]);
        assert!(
            got.is_ok(),
            "a pattern re-created after a soft delete fails the export: {got:?}"
        );
        let kept = c.canonicalize(vec![archived]);
        assert!(
            kept.is_empty(),
            "an archived pattern is a snapshot object: {kept:?}"
        );
    }
}

#[cfg(test)]
mod sec_review {
    use super::*;
    use crate::json::json;

    #[test]
    fn sec_review_pkcs12_and_key_pair_of_an_ipsec_profile_are_hidden() {
        let c = crate::sdwan::SDWAN.collection("ipsecprofiles").unwrap();
        let raw = json!({"id": "1", "_etag": 1, "name": "p", "authentication": {
            "type": "x509",
            "x509Objects": {"pkcs12_certificate": "MIIK-PKCS12-WITH-KEY",
                "keyPair": {"private": "KEYPAIR-PRIVATE"}, "private_key": "x"}}});
        let out = c.canonicalize(vec![raw]);
        let text = crate::json::to_string(&out[0]);
        assert!(!text.contains("MIIK-PKCS12-WITH-KEY"), "{text}");
        assert!(!text.contains("KEYPAIR-PRIVATE"), "{text}");
    }

    #[test]
    fn sec_review_a_profile_with_only_a_pkcs12_bundle_counts_as_holding_a_secret() {
        let c = crate::sdwan::SDWAN.collection("ipsecprofiles").unwrap();
        let v = json!({"name": "p", "authentication": {
            "x509Objects": {"pkcs12_certificate": "MIIK", "keyPair": {"private": "k"}}}});
        assert!(c.has_secret(&v));
    }

    /// Mutation review of item 65. The relaxed check of `secret_blocks`
    /// is for an object that uses the secret scmuggler can make and no
    /// other. For any other object a `null` at a secret path counts, as
    /// for `has_secret`, whatever the caller passes.
    #[test]
    fn rev65_mut_a_null_secret_blocks_every_profile_that_does_not_use_the_made_secret_alone() {
        let c = crate::sdwan::SDWAN.collection("ipsecprofiles").unwrap();
        let new = c.new_secret.expect("the profiles have a secret to make");
        let psk = json!({"name": "p", "authentication": {"type": "psk", "secret": null}});
        assert!(new.applies(&psk));
        assert!(!c.secret_blocks(&psk, true) && !c.secret_blocks(&psk, false));
        for (xauth, uses) in [("secret", false), ("none", true), ("", true)] {
            let v = json!({"name": "p", "authentication": {"type": "psk", "secret": null,
                "ikev1_params": {"xauth_type": xauth, "xauth_secret": null}}});
            assert_eq!(new.applies(&v), uses, "{xauth:?}");
            for create in [true, false] {
                assert_eq!(c.secret_blocks(&v, create), !uses, "{xauth:?} {create}");
            }
        }
        let cert = json!({"name": "p", "authentication": {"type": "x509", "secret": null,
            "private_key": null}});
        assert!(!new.applies(&cert));
        for create in [true, false] {
            assert!(c.secret_blocks(&cert, create), "{create}");
        }
        // Another secret with a value blocks a profile with a made key too.
        let made = crate::snapshot::new_password(&[3u8; 16]);
        let both = json!({"name": "p", "authentication": {"type": "psk", "secret": (made.clone()),
            "passphrase": "typed"}});
        assert!(c.secret_blocks(&both, true));
        let only = json!({"name": "p", "authentication": {"type": "psk", "secret": (made)}});
        assert!(!c.secret_blocks(&only, true) && c.secret_blocks(&only, false));
    }

    /// Mutation review of item 65. A URL with a credential blocks an
    /// object that uses a made secret like any other object. No collection
    /// of the registry has both today, so the collection is made here.
    #[test]
    fn rev65_mut_a_secret_url_blocks_an_object_that_uses_a_made_secret() {
        let c = TenantCollection {
            name: "made",
            secrets: &["auth.secret"],
            secret_urls: &["url"],
            new_secret: Some(NewSecret {
                path: "auth.secret",
                when: ("auth.type", "psk"),
                base64: false,
                others: &[],
            }),
            ..PLAIN
        };
        let plain = json!({"name": "p", "url": "https://host.example/list",
            "auth": {"type": "psk", "secret": null}});
        assert!(!c.secret_blocks(&plain, true));
        let with = json!({"name": "p", "url": "https://user:pw@host.example/list",
            "auth": {"type": "psk", "secret": null}});
        assert!(c.secret_blocks(&with, true) && c.secret_blocks(&with, false));
    }

    /// Mutation review of item 67. The serial numbers of a browser device
    /// group (`never_kept`, a list, so a place ends in `[index]`) and the
    /// receiver of an HTTPS log forwarding profile (`not_given`) never
    /// come from the file of missing secrets; the other secrets of both
    /// collections may.
    #[test]
    fn rev67_mut_serial_numbers_and_a_log_receiver_never_come_from_the_file() {
        let groups = BROWSER.collection("device-groups").unwrap();
        assert!(!groups.may_be_given("attributes.serialNumber.serials[0]"));
        assert!(!groups.may_be_given("attributes.serialNumber.serials"));
        assert!(groups
            .may_be_given("attributes.mobileDeviceManagement.systems[Jamf].configurationValue"));
        let https = LOG_FORWARDING.collection("https-profiles").unwrap();
        assert!(!https.may_be_given("destination.uri"));
        assert!(https.may_be_given("destination.profileToken"));
    }

    /// Mutation review of item 67, a latent fault. `may_be_given` cuts a
    /// place at its first `[`, so a registry path that runs through a
    /// list of objects (`servers.token`, whose place is
    /// `servers[name].token`) never matches, and such a secret would come
    /// from the file. No collection of the registry has such a path under
    /// `not_given` or `never_kept` today.
    #[test]
    fn rev67_mut_bug_a_path_below_a_list_of_objects_is_kept_out_too() {
        let c = TenantCollection {
            name: "made",
            secrets: &["servers.token"],
            not_given: &["servers.token"],
            ..PLAIN
        };
        assert!(!c.may_be_given("servers[a].token"));
    }

    #[test]
    fn sec_review_a_cloud_storage_secret_the_server_echoes_is_hidden() {
        let c = BROWSER.collection("cloud-storage").unwrap();
        let raw = json!({"id": "1", "displayName": "d", "type": "microsoft",
            "microsoft": {"tenantId": "t", "clientId": "c", "clientSecret": "AZURE-SECRET"},
            "google": {"emailAddress": "a@b", "serviceAccountKey": "GOOGLE-KEY"}});
        let text = crate::json::to_string(&c.canonicalize(vec![raw])[0]);
        assert!(
            !text.contains("AZURE-SECRET") && !text.contains("GOOGLE-KEY"),
            "{text}"
        );
    }

    /// A credential flag this version does not know still marks the
    /// application as holding a secret.
    #[test]
    fn sec_review_an_unknown_credential_flag_fails_closed() {
        let c = SAA.collection("applications").unwrap();
        let app = |flags: Value| {
            let mut items = vec![json!({"app_id": "a", "name": "a", "type": "ssh",
                "ssh_settings": {"host_key": "k", "has_credentials": flags}})];
            c.localize(&mut items, &|_, _| None).unwrap();
            c.canonical_one(items.remove(0))
        };
        assert!(c.has_secret(&app(json!({"has_password": false, "has_otp_seed": true}))));
        assert!(c.has_secret(&app(json!("yes"))));
        let plain = app(json!({"has_password": false, "has_otp_seed": false}));
        assert!(!c.has_secret(&plain));
        assert_eq!(plain["ssh_settings"], json!({"host_key": "k"}));
    }

    /// A URL with user info is hidden and marks the object; a plain URL
    /// stays.
    #[test]
    fn sec_review_a_url_with_user_info_is_a_secret() {
        assert!(has_user_info("https://u:p@host/x"));
        assert!(has_user_info("u@host"));
        assert!(!has_user_info("https://host/x?mail=a@b"));
        assert!(!has_user_info("https://host/a@b"));
        let edls = ADNS.collection("edls").unwrap();
        let listed = json!({"id": "1", "name": "e", "url": "https://u:TOKEN@edl.example.com/l"});
        assert!(edls.has_secret(&listed));
        let kept = edls.canonical_one(listed);
        assert_eq!(kept["url"], crate::snapshot::SECRET_PLACEHOLDER);
        assert!(edls.has_secret(&kept));
        let endpoints = crate::sdwan::SDWAN.collection("serviceendpoints").unwrap();
        let probe = |url: &str| json!({"name": "e", "liveliness_probe": {"http": [{"url": url}]}});
        let kept = endpoints.canonical_one(probe("https://u:TOKEN@probe.example.com/"));
        assert!(!crate::json::to_string(&kept).contains("TOKEN"));
        assert!(endpoints.has_secret(&kept));
        assert!(!endpoints.has_secret(&probe("https://probe.example.com/")));
    }

    /// The device management settings of a browser device group and the
    /// whole of what a server adds to a cloud storage object are not kept.
    #[test]
    fn sec_review_device_management_values_and_extra_integration_keys_are_not_kept() {
        let groups = BROWSER.collection("device-groups").unwrap();
        let group = json!({"name": "g", "attributes": {"mobileDeviceManagement":
            {"systems": [{"name": "Jamf", "configurationValue": "MDM-TOKEN"}]}}});
        assert!(groups.has_secret(&group));
        assert!(!crate::json::to_string(&groups.canonical_one(group)).contains("MDM-TOKEN"));
        let storage = BROWSER.collection("cloud-storage").unwrap();
        let kept = storage.canonical_one(json!({"displayName": "d", "type": "google",
            "google": {"emailAddress": "a@example.com", "privateKeyId": "KEY-ID"}}));
        assert_eq!(kept["google"], json!({"emailAddress": "a@example.com"}));
    }

    /// The token goes to every path named here: the session call is under
    /// its API's prefix, names no key and no action, and only the known
    /// APIs have one or a region header.
    #[test]
    fn sec_review_session_paths_and_region_headers_are_pinned() {
        let special: Vec<(&str, Option<&str>, Option<&str>)> = TENANT_APIS
            .iter()
            .filter(|a| a.session_path.is_some() || a.region_header.is_some())
            .map(|a| (a.name, a.session_path, a.region_header))
            .collect();
        assert_eq!(
            special,
            [
                ("compliance", None, Some("X-PANW-Region")),
                ("ztna-connector", None, Some("x-panw-region")),
                ("sdwan", Some("/sdwan/v2.1/api/profile"), None),
            ]
        );
        for api in TENANT_APIS {
            if let Some(path) = api.session_path {
                let rest = path.strip_prefix(api.prefix);
                assert!(rest.is_some_and(|r| r.starts_with('/')), "{path}");
                let lower = path.to_ascii_lowercase();
                for word in [
                    "apikey", "publish", "discard", "push", ":", "release", "enable",
                ] {
                    assert!(!lower.contains(word), "{path}");
                }
            }
        }
    }

    /// A connector group whose name holds a comma cannot be told from two
    /// groups in a list with commas, so the listing is refused.
    #[test]
    fn sec_review_a_group_name_with_a_comma_is_refused_and_not_split() {
        let apps = ZTNA.collection("applications").unwrap();
        let mut items = vec![json!({"oid": "a", "name": "app", "group": "g1"})];
        let err = apps
            .localize(&mut items, &|_, _| Some("east,west".to_string()))
            .unwrap_err();
        assert!(err.contains("whose name holds a comma"), "{err}");
        assert!(!err.contains("east"), "{err}");
    }
}

/// Tests of the security review of 2026-12-15 (snapshot contents). Each
/// fails as long as the finding it names stands.
#[cfg(test)]
mod sec_review_1215 {
    use super::*;
    use crate::json::json;

    fn product(api_name: &str, name: &str) -> &'static TenantCollection {
        api(api_name).unwrap().collection(name).unwrap()
    }

    /// A URL with user info is a secret for a resolver EDL and an SD-WAN
    /// service endpoint (`secret_urls`), and the browser's applications
    /// keep `urls`, `primaryUrl`, and `address` as they are listed.
    #[test]
    fn sec_review_a_browser_application_url_with_user_info_reaches_the_snapshot() {
        let apps = product("browser", "applications");
        let out = apps.canonicalize(vec![
            json!({"id": "i", "name": "intranet", "type": "private",
            "urls": ["https://svc:hunter2@intranet.example.com/"],
            "primaryUrl": "https://svc:hunter2@intranet.example.com/"}),
        ]);
        let text = out[0].to_string();
        assert!(!text.contains("hunter2"), "{text}");
    }

    /// A prefix filter id whose name the global and the local family both
    /// hold stays in the rule as the source tenant's id (`IdRef::or`), and
    /// nothing marks the rule as holding an id.
    #[test]
    fn sec_review_an_ambiguous_prefix_reference_leaves_an_unmarked_id_in_the_rule() {
        let rules = product("sdwan", "natpolicyrules");
        let mut items = vec![json!({"id": "1700000000000000001", "name": "r",
            "policyset": "set", "source_prefixes_id": "1700000000000000042"})];
        let name_of = |to: &str, id: &str| {
            (to == "natglobalprefixes" && id == "1700000000000000042").then(|| "pfx".to_string())
        };
        let has_name = |to: &str, name: &str| to == "natlocalprefixes" && name == "pfx";
        rules
            .localize_with(&mut items, &name_of, &has_name)
            .unwrap();
        let out = rules.canonicalize(items);
        let kept = out[0].to_string().contains("1700000000000000042");
        assert!(
            !kept || rules.holds_ids(&out[0]),
            "the snapshot holds the id and the rule is not marked: {}",
            out[0]
        );
    }
}

/// Tests of the security audit of 2026-12-17 (tenant-level registries).
/// Each fails as long as the finding it names stands.
#[cfg(test)]
mod audit_sec {
    use super::*;
    use crate::json::json;

    /// An AIRS profile names DLP data profiles by name (item 72): the ids
    /// of the source tenant are not in a snapshot, and the request leaves
    /// the list the API fills empty.
    #[test]
    fn an_airs_profile_names_dlp_profiles_by_name() {
        let profiles = AIRS.collection("profiles").unwrap();
        let mut items = vec![
            json!({"profile_name": "p", "profile_id": "1", "revision": 1,
            "active": true, "policy": {
            "dlp-data-profiles": [{"name": "PCI", "uuid": "", "id": "11995", "version": "2"}],
            "ai-security-profiles": [{"model-configuration": {"data-protection": {
                "data-leak-detection": {"action": "block",
                    "member": [{"text": "PCI", "id": "11995", "version": "2"}]}}}}]}}),
        ];
        profiles.localize(&mut items, &|_, _| None).unwrap();
        let item = profiles.canonicalize(items).remove(0);
        let text = item.to_string();
        assert!(text.contains("PCI") && !text.contains("11995"), "{text}");
        let body = profiles.write_body(&item, &|_, _| None).unwrap();
        assert_eq!(body["policy"]["dlp-data-profiles"], json!([]));
        assert_eq!(texts_at(&body, profiles.needs[0].0), ["PCI"]);
    }

    /// A resolver connection source that is listed without `type` is not
    /// locked (`Lock::Other` alone), so a predefined source an API version
    /// lists without the field would be written and could be deleted. The
    /// rule is that an unknown value locks; a missing one should too, as
    /// posture checks, compliance frameworks, and DLP objects add
    /// `Lock::Empty`.
    #[test]
    fn audit_a_connection_source_without_a_type_is_locked() {
        let sources = ADNS.collection("connection-sources").unwrap();
        let listed = json!({"id": "1", "name": "Default", "profile_id": "1"});
        assert!(
            sources.is_locked(&listed),
            "a source without `type` is writable"
        );
    }

    /// A browser user group listed without `provider` is not locked, so a
    /// group of the identity provider that a listing gives without the
    /// field would be created as a local group in another tenant.
    #[test]
    fn audit_a_browser_user_group_without_a_provider_is_locked() {
        let groups = BROWSER.collection("user-groups").unwrap();
        assert!(
            groups.is_locked(&json!({"id": "g", "name": "Engineering"})),
            "a user group without `provider` is writable"
        );
    }

    /// `has_user_info` looks for the authority after `://` only, so a
    /// scheme-relative URL with credentials passes as plain and reaches the
    /// snapshot in a `secret_urls` field.
    #[test]
    fn audit_a_scheme_relative_url_with_user_info_is_a_secret() {
        assert!(has_user_info("//svc:hunter2@edl.example.com/list"));
        let edls = ADNS.collection("edls").unwrap();
        let kept = edls.canonical_one(
            json!({"id": "1", "name": "e", "url": "//svc:hunter2@edl.example.com/l"}),
        );
        assert!(!crate::json::to_string(&kept).contains("hunter2"), "{kept}");
    }

    /// A `secret_urls` field hides a URL only for user info. A token in the
    /// query (`?api_key=`, `?token=`) is written to the snapshot as it is,
    /// while the HTTP server profiles hide their URL format whole for that
    /// very reason.
    #[test]
    fn audit_a_url_with_a_token_in_its_query_is_not_written_to_the_snapshot() {
        let edls = ADNS.collection("edls").unwrap();
        let kept = edls.canonical_one(json!({"id": "1", "name": "e",
            "url": "https://edl.example.com/list.txt?api_key=EDL-TOKEN-1234"}));
        assert!(
            !crate::json::to_string(&kept).contains("EDL-TOKEN-1234"),
            "{kept}"
        );
        let apps = BROWSER.collection("applications").unwrap();
        let kept = apps.canonical_one(json!({"id": "i", "name": "wiki", "type": "private",
            "primaryUrl": "https://wiki.example.com/?access_token=WIKI-TOKEN-5678"}));
        assert!(
            !crate::json::to_string(&kept).contains("WIKI-TOKEN-5678"),
            "{kept}"
        );
    }

    /// The AI Security collections have no `keep` allowlist, so any key the
    /// listing adds beyond the stripped ones reaches the snapshot, a person's
    /// address included. The rule asks for an allowlist on a collection
    /// whose listing can describe more than the object's own config.
    #[test]
    fn audit_an_unknown_airs_key_with_a_person_does_not_reach_the_snapshot() {
        let profiles = AIRS.collection("profiles").unwrap();
        let out = profiles.canonicalize(vec![json!({"profile_name": "p", "profile_id": "x",
            "revision": 1, "policy": {}, "last_modified_by": "jdoe@example.com"})]);
        assert!(
            !out[0].to_string().contains("jdoe@example.com"),
            "{}",
            out[0]
        );
        let topics = AIRS.collection("topics").unwrap();
        let out = topics.canonicalize(vec![json!({"topic_name": "t", "topic_id": "x",
            "revision": 1, "owner_email": "jdoe@example.com"})]);
        assert!(
            !out[0].to_string().contains("jdoe@example.com"),
            "{}",
            out[0]
        );
    }
}

#[cfg(test)]
mod audit {
    use super::*;
    use crate::json::json;

    /// A Device Security group directly under the top-level group lists
    /// the tenant's name as its `parent`, which `localize` removes
    /// (`top_parent`). The update request of the spec
    /// (`UpdateOrganizationGroupItem`) says of `parent`: "Empty or `null`
    /// moves it directly under the top-level group. Omit it to leave the
    /// group where it is." An update of a group that the snapshot holds at
    /// the top and the tenant holds below another group therefore sends no
    /// `parent`, the API leaves the group where it is, the run reports the
    /// update as applied, and every later import plans it again.
    #[test]
    fn audit_an_update_of_a_top_group_moves_it_to_the_top() {
        let groups = IOT.collection("groups").unwrap();
        let mut raw = vec![
            json!({"name": "region", "parent": "Example Tenant", "type": "group"}),
            json!({"name": "g", "parent": "Example Tenant", "type": "group"}),
        ];
        groups.localize(&mut raw, &|_, _| None).unwrap();
        let wanted = groups.canonical_one(raw[1].clone());
        let current = json!({"name": "g", "parent": "region"});
        let body = groups.sent_for(true, &wanted);
        let old = groups.sent_for(true, &groups.canonical_one(current));
        assert_ne!(body, old, "the plan sees a difference to send");
        assert!(
            matches!(body.get("parent"), Some(Value::Null)) || body["parent"] == json!(""),
            "the update body {body} omits `parent`, which leaves the group under `region`"
        );
    }
}

/// Tests of the fixes that followed the audit of 2026-12-17.
#[cfg(test)]
mod audit_fixes {
    use super::*;
    use crate::json::json;

    #[test]
    fn a_url_with_user_info_after_one_slash_or_none_is_a_secret() {
        assert!(has_user_info("https:/svc:pw@host/x"));
        assert!(has_user_info("https:svc:pw@host/x"));
        assert!(has_user_info("///svc:pw@host"));
        assert!(!has_user_info("//host/a@b"));
        assert!(!has_user_info("https:/host/x?mail=a@b"));
    }

    #[test]
    fn a_query_parameter_named_like_a_credential_makes_a_url_secret() {
        for url in [
            "https://h/x?api_key=1",
            "https://h/x?a=1&Access_Token=2",
            "https://h/x?SIG=3#f",
            "https://h/x?x-amz-signature=4",
            "https://h/x?authorization=5",
            "https://h/x?client_secret=6",
            "https://h/x?Password=7",
            "https://h/x?creds;credential=8",
        ] {
            assert!(has_query_secret(url), "{url}");
            assert!(is_secret_url(url), "{url}");
        }
        for url in [
            "https://h/x",
            "https://h/x?page=2&limit=5",
            "https://h/x?keyword=a&design=b&monkey=c&author=d",
        ] {
            assert!(!has_query_secret(url), "{url}");
        }
        assert!(has_query_secret("https://h/x#token=1"));
    }

    #[test]
    fn a_group_at_the_top_sends_a_null_parent_only_with_an_update() {
        let groups = IOT.collection("groups").unwrap();
        let top = json!({"name": "g"});
        assert_eq!(groups.sent_for(true, &top), json!({"parent": null}));
        assert_eq!(groups.sent_for(false, &top), json!({"name": "g"}));
        let below = json!({"name": "g", "parent": "r"});
        assert_eq!(groups.sent_for(true, &below), json!({"parent": "r"}));
        let sites = IOT.collection("sites").unwrap();
        let site = json!({"external_id": "s"});
        assert_eq!(sites.sent_for(true, &site), sites.sent_for(false, &site));
    }

    #[test]
    fn the_airs_and_label_allowlists_keep_the_spec_keys() {
        let topics = AIRS.collection("topics").unwrap();
        let out = topics.canonicalize(vec![json!({"topic_name": "t", "topic_id": "x",
            "revision": 1, "description": "d", "examples": ["e"], "active": true})]);
        assert_eq!(
            out[0],
            json!({"topic_name": "t", "description": "d", "examples": ["e"], "active": true})
        );
        let labels = SETUP.collection("labels").unwrap();
        let out = labels.canonicalize(vec![json!({"id": "i", "name": "l",
            "description": "d", "owner": "jdoe@example.com"})]);
        assert_eq!(out[0], json!({"name": "l", "description": "d"}));
        let profiles = AIRS.collection("profiles").unwrap();
        let empty_member = json!({"profile_name": "p", "policy": {"ai-security-profiles": [{
            "model-configuration": {"data-protection": {"data-leak-detection": {
                "member": [{"text": "PCI", "id": "", "version": "2"}]}}}}]}});
        assert!(
            !profiles.holds_ids(&empty_member),
            "an empty id names nothing"
        );
    }
}

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec {
    use super::*;

    /// `has_query_secret` compares the raw parameter name. A server or a
    /// feed decodes a percent-encoded name before it reads it, so
    /// `%74oken` is `token` and `p%61ssword` is `password`, and the URL
    /// with that credential reaches the snapshot in clear. A credential in
    /// the fragment (`#access_token=`, the OAuth implicit form) is not
    /// looked at either.
    #[test]
    fn fix34sec_an_encoded_or_fragment_credential_makes_a_url_secret() {
        let missed = [
            "https://feeds.example/list.txt?%74oken=feedsecret",
            "https://feeds.example/list.txt?p%61ssword=feedsecret",
            "https://feeds.example/list.txt?%6Bey=feedsecret",
            "https://feeds.example/list.txt#access_token=feedsecret",
        ]
        .into_iter()
        .filter(|url| !is_secret_url(url))
        .collect::<Vec<_>>();
        assert!(missed.is_empty(), "not taken for secret URLs: {missed:?}");
    }
}

/// Bug review of the second fix pass of item 34 (fix34b-bug). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34b {
    use super::*;

    /// `secret_parameter` splits a name at characters that are no ASCII
    /// letter or digit and matches whole parts, so a camelCase or run-on
    /// name made of two words is no credential: `authToken`, `apiToken`,
    /// `sessionToken`, `clientSecret`, `privateKey`, `accessKey`,
    /// `authkey`, `apitoken`. The first fix pass, which matched the words
    /// anywhere in the name, took every one of them for a credential, so a
    /// tenant URL with one now reaches a snapshot in clear and is written
    /// back.
    #[test]
    fn fix34b_a_credential_name_of_two_joined_words_still_makes_a_url_secret() {
        let missed: Vec<&str> = [
            "https://feeds.example/list.txt?authToken=feedsecret",
            "https://feeds.example/list.txt?apiToken=feedsecret",
            "https://feeds.example/list.txt?sessionToken=feedsecret",
            "https://feeds.example/list.txt?clientSecret=feedsecret",
            "https://feeds.example/list.txt?privateKey=feedsecret",
            "https://feeds.example/list.txt?accessKey=feedsecret",
            "https://feeds.example/list.txt?authkey=feedsecret",
            "https://feeds.example/list.txt?apitoken=feedsecret",
        ]
        .into_iter()
        .filter(|url| !is_secret_url(url))
        .collect();
        assert!(missed.is_empty(), "not taken for secret URLs: {missed:?}");
    }

    /// The fragment is now checked like a query, and a fragment part
    /// without `=` counts as a nameless credential when one of its words is
    /// a credential word. A single-page application route
    /// (`#/auth/login`) or a heading anchor (`#key-features`) is no
    /// credential, but makes the URL secret: a `secret_urls` field (a
    /// browser application or a browser rule redirect) then holds the
    /// placeholder in a snapshot and the object is never written.
    #[test]
    fn fix34b_a_route_or_anchor_in_the_fragment_is_no_credential() {
        let hidden: Vec<&str> = [
            "https://app.example.com/#/auth/login",
            "https://portal.example.com/#/signature",
            "https://docs.example.com/product#key-features",
        ]
        .into_iter()
        .filter(|url| is_secret_url(url))
        .collect();
        assert!(
            hidden.is_empty(),
            "taken for secret URLs although they hold no credential: {hidden:?}"
        );
    }
}

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec {
    use super::*;

    /// The second fix pass changed the name match from "holds one of the
    /// words" to "has a part, split at every character that is no ASCII
    /// letter or digit, that is one of the words", so that `keyword` and
    /// `monkey` no longer match. A name written in camel case or run
    /// together is one part, so the common credential parameters below no
    /// longer match, where the tree before the second pass found every one
    /// of them. Such a URL reaches a snapshot (`secret_urls`, the `@url`
    /// of the external dynamic lists) and passes the Panorama refusal
    /// (`credential_parameter`). Splitting at a lower-to-upper case change
    /// and matching the longer words (`token`, `secret`, `password`,
    /// `passwd`, `credential`, `signature`) anywhere in a part would keep
    /// `keyword`, `design`, `monkey`, and `author` out.
    #[test]
    fn fix34bsec_a_credential_parameter_in_camel_case_or_run_together_is_found() {
        let missed: Vec<&str> = [
            "https://h/l.txt?clientSecret=s3cr3t",
            "https://h/l.txt?apiToken=t0k3n",
            "https://h/l.txt?authToken=t0k3n",
            "https://h/l.txt?sessionToken=t0k3n",
            "https://h/l.txt?privateKey=k3y",
            "https://h/l.txt?CLIENTSECRET=s3cr3t",
            "https://h/l.txt?userpassword=pw",
            "https://h/l.txt?sharedSecret=s3cr3t",
        ]
        .into_iter()
        .filter(|url| !has_query_secret(url))
        .collect();
        assert!(
            missed.is_empty(),
            "these URLs carry a credential in their query and are not secret: {missed:?}"
        );
        for url in [
            "https://h/x?keyword=a",
            "https://h/x?design=b",
            "https://h/x?monkey=c",
            "https://h/x?author=d",
        ] {
            assert!(!has_query_secret(url), "{url}");
        }
    }
}

/// Security review of the third fix pass of item 34 (fix34c-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34csec {
    use super::*;

    /// A path parameter (`;name=value` inside the path) is read by Java
    /// servlet containers: Tomcat and Jetty take `;jsessionid=` from the
    /// path as the session id, so a list URL with one carries a live
    /// session. `secret_parameter` looks only after `?` and `#`, so such a
    /// URL reaches a snapshot and passes the Panorama refusal, although
    /// its name holds the strong word `sessionid`. `docs/limitations.md`
    /// says a credential "in a path segment such as `/api/<key>/list.txt`"
    /// is not caught, which does not cover a named path parameter.
    #[test]
    fn fix34csec_a_named_path_parameter_is_a_credential() {
        for url in [
            "https://h.example/list.txt;jsessionid=0123ABCD",
            "https://h.example/feeds;token=abc/list.txt",
        ] {
            assert!(is_secret_url(url), "{url}");
        }
    }

    /// Credential parameter names in common use that hold none of the
    /// strong words and no weak word as a whole part: `jwt` (a JSON web
    /// token, as feed services take it), `bearer`, `passcode`, and `pw`.
    /// Each such URL reaches a snapshot and passes the Panorama refusal.
    #[test]
    fn fix34csec_common_credential_parameter_names_are_found() {
        let missed: Vec<&str> = ["jwt", "bearer", "passcode", "pw"]
            .into_iter()
            .filter(|n| !is_credential_name(n))
            .collect();
        assert!(missed.is_empty(), "not taken for credentials: {missed:?}");
    }

    /// Informational. ASP.NET (`HttpUtility.UrlDecode`, and with it
    /// `Request.QueryString`) decodes the IIS form `%uXXXX`, so
    /// `?%u0074oken=x` is the parameter `token` to such a server.
    /// `percent_decode` leaves `%u` as it is. Only an author who means to
    /// hide the credential writes this, so it matters for the Panorama
    /// refusal of a hostile config at most.
    #[test]
    fn fix34csec_an_iis_unicode_escape_in_a_parameter_name_is_decoded() {
        assert!(is_credential_name("%u0074oken"));
    }
}

/// Security review of the fourth fix pass of item 34 (fix34d-sec).
#[cfg(test)]
mod fix34dsec {
    use super::*;

    /// Low, a word list gap that the previous review named without a test.
    /// PHP's session id parameter is `PHPSESSID` (`session.use_trans_sid`
    /// puts it into URLs), which holds `sessid` but not `sessionid`, and
    /// `sid` is the session id parameter of many other servers. Since this
    /// pass a named path parameter is read, but `;jsessionid=` is the only
    /// session name of that kind the words cover.
    #[test]
    fn fix34dsec_common_session_id_parameter_names_are_found() {
        let missed: Vec<&str> = [
            "https://h.example/list.txt?PHPSESSID=0123abcd",
            "https://h.example/list.txt?sid=0123abcd",
        ]
        .into_iter()
        .filter(|u| !is_secret_url(u))
        .collect();
        assert!(missed.is_empty(), "not taken for credentials: {missed:?}");
    }
}

/// Security review of the fifth fix pass of item 34 (fix34e-sec).
#[cfg(test)]
mod fix34esec {
    use super::*;

    /// Info, a word list gap. The fifth pass added the strong word
    /// `phpsessid` where the last review suggested `sessid`. PHP takes any
    /// session name (`session_name()`, `session.name`), and servers that
    /// shorten it to `sessid` or prefix it with their own name
    /// (`MYAPPSESSID`) are not caught. `sessid` would cover `phpsessid` and
    /// these.
    #[test]
    fn fix34esec_a_session_id_named_sessid_is_found() {
        let missed: Vec<&str> = [
            "https://h.example/list.txt?sessid=0123abcd",
            "https://h.example/list.txt?MYAPPSESSID=0123abcd",
        ]
        .into_iter()
        .filter(|u| !is_secret_url(u))
        .collect();
        assert!(missed.is_empty(), "not taken for credentials: {missed:?}");
    }

    // Second security review of the fix pass of item 45 (2026-12-23). Goes at
    // the end of src/scope.rs, inside its last test module (it names what it uses by
    // full path, so any test module of the file will do).
    mod rev2_sec {
        use crate::json::json;

        /// Since item 45 an application is shipped content unless its `type`
        /// is one of the four a tenant can create, and a missing type locks
        /// too. The member lock of the application groups still unlocks by a
        /// list of the values known to be locked (`catalog` alone), against
        /// the rule that an unknown value locks: a group whose applications
        /// are all of the desktop catalog, or all without a type, is written.
        #[test]
        fn rev2_sec_a_group_of_only_shipped_applications_is_member_locked_whatever_their_type() {
            let api = crate::scope::api("browser").unwrap();
            let groups = api.collection("application-groups").unwrap();
            let apps = api.collection("applications").unwrap();
            let group = json!({"name": "G", "applications": ["A"]});
            for app in [
                json!({"name": "A", "type": "catalog"}),
                json!({"name": "A", "type": "localdesktopcatalog"}),
                json!({"name": "A"}),
                json!({"name": "A", "type": "a-type-of-a-later-version"}),
            ] {
                assert!(apps.is_locked(&app), "{app:?} is shipped content");
                let field_of = |_: &str, _: &str, field: &str| -> Option<String> {
                    app.get(field)?.as_str().map(str::to_string)
                };
                assert!(
                    groups.locked_by_members(&group, &field_of),
                    "a group of only {app:?} is not member-locked"
                );
            }
            // The control: a group with an application someone made.
            let own = json!({"name": "A", "type": "private"});
            let field_of = |_: &str, _: &str, field: &str| -> Option<String> {
                own.get(field)?.as_str().map(str::to_string)
            };
            assert!(!groups.locked_by_members(&group, &field_of));
        }
    }
}

/// Security review of item 52 (stored secrets). Each test fails as long as
/// the finding it names stands.
#[cfg(test)]
mod rev52_sec {
    use super::*;
    use crate::json::{self, Value};

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    /// An object that holds `leaf` at the dotted `path`.
    fn at(path: &str, leaf: Value) -> Value {
        path.rsplit('.').fold(leaf, |inner, key| {
            let mut map = json::Map::new();
            map.insert(key.to_string(), inner);
            Value::Object(map)
        })
    }

    /// Item 52 keeps and sends stored secrets for folder collections only;
    /// tenant-level secrets are "not built" and must stay hidden. But
    /// `TenantCollection::has_secret` calls `snapshot::has_secret_field`,
    /// which no longer counts a value in the stored form. Tenant-level files
    /// are not hidden on read (`diff::Snapshot::tenant_have`), and no
    /// `may_send` gate or manifest key covers a tenant-level write, so a
    /// `-AQ==` text at a tenant-level secret path of any snapshot (with or
    /// without `secrets: kept`) passes the secret check of the planner
    /// (`plan_tenant_api`) and of the client (`tenant_body`). Today only
    /// `canonical_one` in the planner still puts the placeholder into the
    /// body, which the client then refuses in the middle of an apply.
    #[test]
    fn rev52_sec_a_stored_form_at_a_tenant_level_secret_path_is_still_a_secret() {
        let mut passed = Vec::new();
        let mut checked = 0;
        for api in TENANT_APIS {
            for c in api.collections {
                for path in c.secrets.iter().filter(|p| !p.contains(['*', '@'])) {
                    // The control: a typed text there is a secret.
                    if !c.has_secret(&at(path, Value::from("typed by hand"))) {
                        continue;
                    }
                    checked += 1;
                    if !c.has_secret(&at(path, Value::from(STORED))) {
                        passed.push(format!("{}/{} {path}", api.name, c.name));
                    }
                }
            }
        }
        assert!(checked > 10, "{checked}");
        assert!(
            passed.is_empty(),
            "a stored-form text at these tenant-level secret paths is no secret any more, so a \
             write would carry it ({} of {checked}): {passed:?}",
            passed.len()
        );
    }
}

/// Security review of item 53 (tenant-level secrets kept in a snapshot).
#[cfg(test)]
mod rev53_sec {
    use super::*;
    use crate::json;

    /// `attributes.serialNumber.serials` of a browser device group is a
    /// `secrets` path only so that the serial numbers of devices stay out
    /// of a snapshot. An export that keeps tenant-level secrets must not
    /// write them.
    #[test]
    fn rev53_sec_the_serial_numbers_of_a_device_group_stay_out_of_a_snapshot_that_keeps_secrets() {
        let api = TENANT_APIS.iter().find(|a| a.name == "browser").unwrap();
        let c = api.collection("device-groups").unwrap();
        let item = json::parse(
            r#"{"name": "g", "attributes": {"serialNumber": {"serials": ["SN-0000001"]}}}"#,
        )
        .unwrap();
        let kept = c.canonicalize_keeping(vec![item], true);
        let text = kept[0].to_string();
        assert!(
            !text.contains("SN-0000001"),
            "a device serial number is in the snapshot: {text}"
        );
    }

    /// A path that is never kept is a secret path, so the object is still
    /// never written.
    #[test]
    fn every_never_kept_path_is_a_secret_path() {
        for api in TENANT_APIS {
            for c in api.collections {
                for path in c.never_kept {
                    assert!(c.secrets.contains(path), "{}/{}: {path}", api.name, c.name);
                }
            }
        }
    }
}

/// Security review of item 71 (tenant-level writes).
#[cfg(test)]
mod rev71_sec {
    use super::*;
    use crate::json::json;

    fn of(a: &str, c: &str) -> &'static TenantCollection {
        api(a).unwrap().collection(c).unwrap()
    }

    /// A pattern whose own name starts with the name of another collection
    /// of the reference comes back as the object of that collection.
    #[test]
    fn rev71_sec_a_name_with_a_collection_in_front_means_the_object_it_is() {
        let c = of("dlp", "data-profiles");
        let name_of = |to: &str, id: &str| match (to, id) {
            ("data-patterns", "11") => Some("dictionaries/HR".to_string()),
            ("dictionaries", "22") => Some("HR".to_string()),
            _ => None,
        };
        let has_name = |to: &str, name: &str| {
            matches!(
                (to, name),
                ("data-patterns", "dictionaries/HR") | ("dictionaries", "HR")
            )
        };
        let mut items =
            vec![json!({"name": "p", "detection_rules": [{"rule_item": {"id": "11"}}]})];
        c.localize_with(&mut items, &name_of, &has_name).unwrap();
        let known = |to: &str, name: &str| match (to, name) {
            ("data-patterns", "dictionaries/HR") => Some(("11".to_string(), None)),
            ("dictionaries", "HR") => Some(("22".to_string(), None)),
            _ => None,
        };
        let sent = c.fill_refs(items.remove(0), &known).unwrap().to_string();
        assert!(sent.contains("\"11\""), "another object is named: {sent}");
    }

    /// The IP and UDP rules of an application definition have no schema
    /// and can hold ids of prefix filters, which are ids of the source
    /// tenant.
    #[test]
    fn rev71_sec_ids_in_the_rules_of_an_application_keep_it_in_its_tenant() {
        let c = of("sdwan", "appdefs-custom");
        for key in ["ip_rules", "udp_rules"] {
            let mut v = json!({"display_name": "app", "app_type": "custom"});
            v.as_object_mut().unwrap().insert(
                key.to_string(),
                json!([{"dest_filters": ["15184213911980227"]}]),
            );
            assert!(c.holds_ids(&v), "{key}");
        }
    }
}
