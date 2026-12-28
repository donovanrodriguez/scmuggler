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
mod tests;

/// The fixtures of the collections of the product APIs of item 26, in the
/// order a pull lists them.
#[cfg(test)]
pub mod fixtures;

#[cfg(test)]
mod sec_review;

/// Tests of the security review of 2026-12-15 (snapshot contents). Each
/// fails as long as the finding it names stands.
#[cfg(test)]
mod sec_review_1215;

/// Tests of the security audit of 2026-12-17 (tenant-level registries).
/// Each fails as long as the finding it names stands.
#[cfg(test)]
mod audit_sec;

#[cfg(test)]
mod audit;

/// Tests of the fixes that followed the audit of 2026-12-17.
#[cfg(test)]
mod audit_fixes;

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec;

/// Bug review of the second fix pass of item 34 (fix34b-bug). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34b;

/// Security review of the second fix pass of item 34 (fix34b-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34bsec;

/// Security review of the third fix pass of item 34 (fix34c-sec). Each
/// test fails as long as the finding it names stands.
#[cfg(test)]
mod fix34csec;

/// Security review of the fourth fix pass of item 34 (fix34d-sec).
#[cfg(test)]
mod fix34dsec;

/// Security review of the fifth fix pass of item 34 (fix34e-sec).
#[cfg(test)]
mod fix34esec;

/// Security review of item 52 (stored secrets). Each test fails as long as
/// the finding it names stands.
#[cfg(test)]
mod rev52_sec;

/// Security review of item 53 (tenant-level secrets kept in a snapshot).
#[cfg(test)]
mod rev53_sec;

/// Security review of item 71 (tenant-level writes).
#[cfg(test)]
mod rev71_sec;
