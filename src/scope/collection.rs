use super::*;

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
pub(super) fn swap_values(form: RefForm, v: Option<&Value>) -> Vec<&str> {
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
pub(super) fn swap_each(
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

/// When an update of a collection is sent among the operations of a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewOrder {
    /// With the other writes of its collection's rank.
    WithWrites,
    /// An update of this collection is sent after the deletes of the plan,
    /// because it lists objects of a collection that comes before it and
    /// must not leave out one that still exists.
    AfterDeletes,
    /// The API refuses the delete of an object that a list of this view
    /// names (seen live for the rules of a NAT policy set). An update of
    /// such a view is sent with the other writes, so before every delete,
    /// and when the plan deletes an object the tenant's list names and
    /// holds no update of the view (the viewed object goes too), an update
    /// that takes those names out of the lists is sent right before the
    /// deletes.
    BeforeDeletes,
}

/// How a tenant-level collection is listed, besides its path, key, and paging.
#[derive(Debug, Clone, Copy)]
pub struct ListSpec {
    /// Fixed query pairs of a list request.
    pub query: &'static [(&'static str, &'static str)],
    /// Request headers every request of this collection carries (a
    /// preview header the spec requires).
    pub headers: &'static [(&'static str, &'static str)],
    /// When set, only the items for which it is true are config of this
    /// collection; the rest of a listing is left out. The folders listing
    /// also holds the tenant's devices (`folders::is_config_folder`).
    pub only: Option<fn(&Value) -> bool>,
    /// Items the server keeps after a delete (`status: deleted`): they are
    /// no config and are left out.
    pub archived: Option<fn(&Value) -> bool>,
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
    /// For `Paging::Offset`: the `total` of an answer may count the items of
    /// that page alone (the spec of the Device Security network segments
    /// says "returned"). When the first page is full and its total equals
    /// its item count, the listing goes on to a short page, and a later
    /// total must equal that page's count or the first total.
    pub page_total: bool,
    /// True for a collection that no tenant was seen to answer although its
    /// API was (the config below a Prisma SD-WAN site, built from the
    /// spec). A listing of it that fails for a reason other than the
    /// connection, the token, or the rate limit, or that scmuggler cannot
    /// read, is left out of the snapshot with a warning and does not fail
    /// the export of everything else, as for an API with `unseen`.
    pub unseen: bool,
    /// True for a collection that is listed only for the ids and names of
    /// its objects, so that another collection's references to them can be
    /// names in a snapshot (a catalog of thousands of application
    /// definitions). It has no snapshot file, is not in the manifest, is
    /// not compared, and is never written. A name two of its objects share
    /// stands for neither.
    pub lookup: bool,
}

/// What is read of an object besides its listing: the answer by id and a download.
#[derive(Debug, Clone, Copy)]
pub struct DetailSpec {
    /// The fields that `GET <list_path>/<id>` has and the listing leaves
    /// out (a folder's `description`). When the list is not empty each item
    /// is read by id as well, and only these keys are taken from the answer.
    pub keys: &'static [&'static str],
    /// The path the answer by id is read from for `detail` (`GET
    /// <detail_path>/<id>`), when it is not the list path (a rule of a
    /// browser policy is listed with the policy and read below `rules`).
    pub path: &'static str,
    /// When set, only an item whose key holds this value is read by id (a
    /// browser policy lists rules and sections, and only a rule has an
    /// answer with a scope).
    pub when: Option<(&'static str, &'static str)>,
    /// The key the answer by id holds the object under (`item` for the
    /// resolver).
    pub under: Option<&'static str>,
    /// A list inside the answer by id that the API gives in pages (the
    /// FQDNs of a resolver custom FQDN list); see `DetailPages`.
    pub pages: Option<DetailPages>,
    /// With `detail`: only the items that are not locked are read by id
    /// (a predefined posture check is kept as listed).
    pub unlocked: bool,
    /// The key that takes the text of `GET <list_path>/<id>/<segment>`:
    /// the segment and the key (a certificate the listing only names).
    pub download: Option<(&'static str, &'static str)>,
}

/// What identifies an object, besides its name key, its id key, and `key_also`.
#[derive(Debug, Clone, Copy)]
pub struct Identity {
    pub id_shape: IdShape,
    /// Key of the revision counter the server keeps per object.
    pub revision_key: Option<&'static str>,
    /// True when a listing holds one item per stored revision of an object,
    /// each with its own id. A snapshot keeps the highest revision.
    pub every_revision_listed: bool,
    /// Two items of one name are one object when their canonical forms are
    /// equal (a subnet listed once per network segment).
    pub same_name_twice: bool,
    /// A key that holds the id of the tenant (service group) an item
    /// belongs to. An item of another one gets `INHERITED_FROM`.
    pub tenant_key: Option<&'static str>,
    /// True for the collection whose objects are the config folders. Its
    /// names follow a `--map-folder` rename.
    pub is_folders: bool,
}

/// How a listed object becomes its snapshot form, besides `keep` and `strip`.
#[derive(Debug, Clone, Copy)]
pub struct Content {
    /// The only keys kept inside the object under a top-level key, for an
    /// object the server may fill with more than the spec lists.
    pub keep_in: &'static [(&'static str, &'static [&'static str])],
    /// The only keys kept of an item whose `key` holds one of `values`
    /// (see `KeepBy`); every other item keeps what `keep` says.
    pub keep_by: Option<KeepBy>,
    /// Lists whose order says nothing (a path like one of `refs`): the API
    /// gives them in another order each time (seen live), so a snapshot
    /// sorts them.
    pub sets: &'static [&'static str],
    /// A key whose listed value is an object and whose request value is
    /// one field of that object (a language as `{code, name}` and as its
    /// code): the key and the field. A snapshot holds the field's value.
    /// An array of such objects becomes an array of the field's values.
    pub flatten: &'static [(&'static str, &'static str)],
    /// Changes a listed item before its ids become names, for an answer
    /// whose form differs from the request's in more than keys.
    pub from_listing: Option<fn(&mut Value)>,
    /// A `parent_key` value that names no listed item names the top of the
    /// tree, which every tenant names differently; it is removed.
    pub top_parent: bool,
    /// A field that names an object of the same collection which must
    /// exist first (a folder's `parent`).
    pub parent_key: Option<&'static str>,
}

/// The secrets the objects of a tenant-level collection hold.
#[derive(Debug, Clone, Copy)]
pub struct SecretSpec {
    /// Paths of fields that hold a secret, written as in
    /// `client::Collection::secrets`. A snapshot holds the placeholder
    /// there, and an object with a value at one is never written.
    pub paths: &'static [&'static str],
    /// The paths among `paths` whose values the API lists as plain text
    /// and that can hold a short text that is no secret (the value of a
    /// browser policy), as `client::Secrets::listed`.
    pub listed: &'static [&'static str],
    /// Paths of URLs. A URL with user info (`https://user:password@host`)
    /// is a secret: a snapshot holds the placeholder in its place, and the
    /// object is never written.
    pub urls: &'static [&'static str],
    /// A listed flag that says the object has a secret the listing leaves
    /// out (`has_password`), and the path of that secret. The flag is
    /// removed, and a snapshot holds the placeholder at the path when the
    /// flag was set, so the object is never written.
    pub flags: &'static [(&'static str, &'static str)],
    /// An object of secret flags and the path of a secret: when the object
    /// still holds a flag that is set after the known `secret_flags` were
    /// read, the placeholder goes to that path, so a flag this version
    /// does not know also keeps the object from being written.
    pub flag_objects: &'static [(&'static str, &'static str)],
    /// Secrets the API never lists: the placeholder is put at each path
    /// whose object is there, so that the value is asked for in the file
    /// of missing secrets.
    pub unlisted: &'static [&'static str],
    /// Paths among `secrets` that hold no secret of the config and are
    /// there to stay out of every snapshot (the serial numbers of devices).
    /// A snapshot holds the placeholder there also when it keeps secrets.
    pub never_kept: &'static [&'static str],
    /// Paths among `secrets` whose value decides what the object does
    /// (where logs are sent) and so never comes from the file of missing
    /// secrets, where the plan could not show it.
    pub not_given: &'static [&'static str],
    /// `Some` for a secret the API never gives out and refuses a new
    /// object without (seen live for the pre-shared key of a Prisma SD-WAN
    /// IPsec profile): a create gets a fresh one, which an apply writes to
    /// the passwords file. An update leaves the key as the tenant has it.
    pub new: Option<NewSecret>,
}

/// What an object names of other collections, besides `refs`, `names`, and `within`.
#[derive(Debug, Clone, Copy)]
pub struct LinkSpec {
    /// Keys that hold, at any depth, the server id of another object (a
    /// data profile, an EDM dataset). Such an id means nothing in another
    /// tenant, so an object with a value under one is written only into the
    /// tenant it was exported from.
    pub id_keys: &'static [&'static str],
    pub id_names: &'static [IdName],
    /// Ids of other objects this collection's objects hold, which a delete
    /// of such an object must not leave dangling.
    pub id_links: &'static [IdLink],
    /// Names of objects of another API that the request must find: a path
    /// to each and `<api>:<collection>`. That API is written first, and an
    /// object that names one the tenant will not have is left out.
    pub needs: &'static [(&'static str, &'static str)],
    /// Set for a second view of the objects of another collection: the
    /// same listing path and the same ids, with other keys kept (the rule
    /// order of a policy set, which can be written only after the rules
    /// exist). An object the snapshot holds and the tenant's view lacks is
    /// updated by the id of the object of that collection, which the plan
    /// may create; it is never created or deleted through the view.
    pub view_of: Option<&'static str>,
    /// An update of an object that an object of another collection lists
    /// gets a note (see `Membership`).
    pub membership: Option<Membership>,
    /// An object is never written when everything it holds under a key is
    /// an object of another collection with a given value (see
    /// `MemberLock`).
    pub member_lock: Option<MemberLock>,
}

/// Which writes the API takes for the collection.
#[derive(Debug, Clone, Copy)]
pub struct Verbs {
    /// False when `import` never creates an object of this collection.
    pub creates: bool,
    /// False when `import` never updates an object of this collection.
    pub changes: bool,
    /// False when `import` never deletes an object of this collection. The
    /// client then refuses a delete before anything is sent.
    pub deletes: bool,
    /// Why some write is never planned; part of the note.
    pub reason: &'static str,
}

/// How a write request is formed, besides its paths.
#[derive(Debug, Clone, Copy)]
pub struct RequestSpec {
    /// The method of a create request.
    pub create_verb: Verb,
    /// The method of an update request.
    pub update_verb: Verb,
    /// How an update names its object (`PUT <update_path>...`).
    pub update_at: At,
    /// How a delete names its object (`DELETE <delete_path>...`).
    pub delete_at: At,
    pub create_reply: Reply,
    pub update_reply: Reply,
    /// A create or update sends an array of the one object.
    pub wrap: bool,
    /// The response header of `GET <list_path>/<id>` whose value an update
    /// sends back in a request header of the same name.
    pub etag: Option<&'static str>,
    /// A key of the stored object that an update must send back with the
    /// object's id (`_etag`). The object is read by id right before the
    /// update, and the body is that object without its other `_` keys,
    /// with the keys a write sends replaced by the snapshot's.
    pub body_etag: Option<&'static str>,
    /// Fixed query pairs of a create and an update.
    pub write_query: &'static [(&'static str, &'static str)],
    /// The key a request holds the id of the parent under, next to the one
    /// in its path.
    pub parent_in_body: Option<&'static str>,
    /// The key whose text goes into the create path in place of `{named}`
    /// and not into the body.
    pub path_name: Option<&'static str>,
    pub kind: Option<Kind>,
    /// The object is written as a form with a file (`Upload`).
    pub upload: Option<Upload>,
    /// The files objects of this collection name by an id.
    pub assets: &'static [Asset],
    /// Turns the body with its references filled in into what the request
    /// takes.
    pub to_request: Option<fn(&mut Value)>,
    /// A delete is a `PUT` to the delete path with the body this gives for
    /// the id (a member is taken out of a group).
    pub delete_put: Option<fn(&str) -> Value>,
    /// A create must hold every attribute the API lists for an object of
    /// the collection (Prisma SD-WAN answers HTTP 400 for a body that
    /// lacks one, seen live). Before a create the client lists the
    /// collection and adds the keys of a listed object that the body
    /// lacks: `false` for a lock flag, `null` for any other.
    pub whole_schema: bool,
}

/// What the body of a write holds, besides `sends`.
#[derive(Debug, Clone, Copy)]
pub struct BodySpec {
    /// The keys an update sends when they differ from `sends`.
    pub update_sends: Option<&'static [&'static str]>,
    /// Fields an update may change. `None` means the whole object is
    /// sent; with a list, a difference in any other field is noted and
    /// not written (a folder is never moved or renamed).
    pub updates: Option<&'static [&'static str]>,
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
    /// Keys an update sends as `null` when the tenant holds a value and the
    /// snapshot none: without the key the API leaves the value.
    pub update_nulls: &'static [&'static str],
    /// Attributes a create sends as `null` when the body lacks them: the
    /// API refuses a create without them, and a snapshot does not hold
    /// them (they name devices, or the listing never shows them).
    pub create_nulls: &'static [&'static str],
    /// Keys an update adds: the id of the object this one belongs to, or
    /// of the tenant service group.
    pub update_adds: &'static [(&'static str, Added)],
    /// Keys a write sends under another name than a listing gives them: a
    /// path to the listed key and the name the request has for it. The
    /// snapshot holds the listed name.
    pub send_as: &'static [(&'static str, &'static str)],
    /// Keys an update takes from the tenant's own listing right before it
    /// is sent: a snapshot leaves them out (they name devices), and the
    /// request would remove them.
    pub carried: &'static [&'static str],
}

/// How the import planner treats the objects of the collection.
#[derive(Debug, Clone, Copy)]
pub struct PlanSpec {
    /// True when the server makes objects of this collection itself, with
    /// the object they belong to (the default hub cluster of a site, its
    /// ciphers). A create first looks whether the server made one under
    /// the name and then updates that one.
    pub server_made: bool,
    /// The flag of the objects that are written before the others of the
    /// collection (the default cluster of a hub holds every spoke until
    /// its update gives them up).
    pub first: Option<&'static str>,
    /// A list whose members belong to one object of the collection at a
    /// time (the spokes of a hub): an object that gets a member is written
    /// after the ones that give one up.
    pub exclusive: Option<&'static str>,
    /// The flag of an object that every place has and that is changed and
    /// never deleted (the default cluster of a hub, the baseline rule of a
    /// browser policy).
    pub standing: Option<&'static str>,
    /// The number that gives the order of the objects: they are written
    /// in that order, because the request inserts one at its number.
    pub ranked: Option<&'static str>,
    /// When an update of a view (`view_of`) is sent among the
    /// operations of a plan.
    pub order: ViewOrder,
    /// What an object that only the tenant changed goes back to (the tags
    /// and the classification of an application of the vendor's).
    pub reset: Option<fn(&Value) -> Value>,
}

/// Texts of plan notes, and the version since which exports hold the objects whole.
#[derive(Debug, Clone, Copy)]
pub struct PlanNotes {
    /// What a write of this collection opens (who can reach an
    /// application): a planned create or update gets a note with it.
    pub opens: &'static str,
    /// What a plan with more than one delete of this collection is told,
    /// once (the vendor's guide asks for time between two deletes).
    pub many_deletes: &'static str,
    /// What a create of an object of this collection sets off or leaves
    /// to do elsewhere; a planned one gets a note with it.
    pub side_effect: &'static str,
    /// The same for a delete, which gets a note only with a text of its
    /// own.
    pub delete_effect: &'static str,
    /// What a plan that both creates and deletes objects of this
    /// collection is told, once: an object under a new name is a delete
    /// and a create, and what that costs.
    pub no_rename: &'static str,
    /// Values a write grants that deserve a note: a path (an array on the
    /// way adds no part) and the start of a string value there.
    pub grants: &'static [(&'static str, &'static str)],
    /// The first version whose exports hold objects of this collection
    /// whole. An older snapshot lacks a part of them (or holds ids in place
    /// of names), so it is neither compared nor imported.
    pub whole_since: (u32, u32),
    /// What to do in the product for an object of this collection that
    /// the API cannot create: the plan lists such an object under the work
    /// to do by hand. Empty for none.
    pub by_hand: &'static str,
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
    /// The list shape when it differs from the API's.
    pub paging: Option<Paging>,
    /// The key of the object's name. A `.` walks into an object
    /// (`destination.displayName`).
    pub name_key: &'static str,
    /// Empty when the listing gives no id.
    pub id_key: &'static str,
    /// Keys whose values identify an object together with its name, for a
    /// collection whose names repeat (a posture check per platform).
    pub key_also: &'static [&'static str],
    /// When set, the only top-level keys a snapshot keeps of an item. A key
    /// the server adds later, or one that describes a device, then never
    /// reaches a file.
    pub keep: Option<&'static [&'static str]>,
    /// Top-level keys the server assigns; a snapshot does not hold them and
    /// a write does not send them. A key with a `.` is a path into the
    /// item (an array on the way adds no part).
    pub strip: &'static [&'static str],
    pub refs: &'static [IdRef],
    /// Fields that hold names of objects of other collections of the API,
    /// as a string or an array of strings: the field and the collection.
    pub names: &'static [(&'static str, &'static str)],
    /// Set for a collection whose objects belong to an object of another
    /// collection, and whose paths hold that object's id (see `Within`).
    pub within: Option<Within>,
    /// An item is locked when one of these rules holds for it. A locked
    /// item is exported and compared and never written, and neither is the
    /// config inside it (a predefined snippet).
    pub locked: &'static [Lock],
    /// The keys a create or update sends. `None` means every key the
    /// canonical object has.
    pub sends: Option<&'static [&'static str]>,
    /// `POST <create_path>`.
    pub create_path: &'static str,
    /// `PUT <update_path>/<id>`.
    pub update_path: &'static str,
    /// `DELETE <delete_path>/<id>`.
    pub delete_path: &'static str,
    /// What one object is called in a note (`folder`, `snippet`).
    pub noun: &'static str,
    pub list: ListSpec,
    pub detail: DetailSpec,
    pub identity: Identity,
    pub content: Content,
    pub secret: SecretSpec,
    pub links: LinkSpec,
    pub allow: Verbs,
    pub request: RequestSpec,
    pub body: BodySpec,
    pub plan: PlanSpec,
    pub notes: PlanNotes,
}

/// The version since which the collections that item 71 made writable are
/// held whole.
pub const WHOLE_71: (u32, u32) = (0, 3);
/// The same for the collections of roadmap item 72.
pub const WHOLE_72: (u32, u32) = (0, 4);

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

impl TenantCollection {
    /// True when an update of this collection is sent after the deletes
    /// of the plan (`ViewOrder::AfterDeletes`).
    pub const fn after_deletes(&self) -> bool {
        matches!(self.plan.order, ViewOrder::AfterDeletes)
    }

    /// True when the API refuses the delete of an object that a list of
    /// this view names (`ViewOrder::BeforeDeletes`).
    pub const fn blocks_deletes(&self) -> bool {
        matches!(self.plan.order, ViewOrder::BeforeDeletes)
    }
}

/// The fields most collections leave at these values.
pub(crate) const PLAIN: TenantCollection = TenantCollection {
    name: "",
    list_path: "",
    list_key: "",
    paging: None,
    name_key: "name",
    id_key: "id",
    key_also: &[],
    keep: None,
    strip: &[],
    refs: &[],
    names: &[],
    within: None,
    locked: &[],
    sends: None,
    create_path: "",
    update_path: "",
    delete_path: "",
    noun: "object",
    list: ListSpec {
        query: &[],
        headers: &[],
        only: None,
        archived: None,
        gather: None,
        reuse: None,
        asks_for: None,
        page_total: false,
        unseen: false,
        lookup: false,
    },
    detail: DetailSpec {
        keys: &[],
        path: "",
        when: None,
        under: None,
        pages: None,
        unlocked: false,
        download: None,
    },
    identity: Identity {
        id_shape: IdShape::Uuid,
        revision_key: None,
        every_revision_listed: false,
        same_name_twice: false,
        tenant_key: None,
        is_folders: false,
    },
    content: Content {
        keep_in: &[],
        keep_by: None,
        sets: &[],
        flatten: &[],
        from_listing: None,
        top_parent: false,
        parent_key: None,
    },
    secret: SecretSpec {
        paths: &[],
        listed: &[],
        urls: &[],
        flags: &[],
        flag_objects: &[],
        unlisted: &[],
        never_kept: &[],
        not_given: &[],
        new: None,
    },
    links: LinkSpec {
        id_keys: &[],
        id_names: &[],
        id_links: &[],
        needs: &[],
        view_of: None,
        membership: None,
        member_lock: None,
    },
    allow: Verbs {
        creates: true,
        changes: true,
        deletes: true,
        reason: "",
    },
    request: RequestSpec {
        create_verb: Verb::Post,
        update_verb: Verb::Put,
        update_at: At::IdInPath,
        delete_at: At::IdInPath,
        create_reply: Reply::Object,
        update_reply: Reply::Object,
        wrap: false,
        etag: None,
        body_etag: None,
        write_query: &[],
        parent_in_body: None,
        path_name: None,
        kind: None,
        upload: None,
        assets: &[],
        to_request: None,
        delete_put: None,
        whole_schema: false,
    },
    body: BodySpec {
        update_sends: None,
        updates: None,
        update_fixed: &[],
        update_needs: &[],
        update_nulls: &[],
        create_nulls: &[],
        update_adds: &[],
        send_as: &[],
        carried: &[],
    },
    plan: PlanSpec {
        server_made: false,
        first: None,
        exclusive: None,
        standing: None,
        ranked: None,
        order: ViewOrder::WithWrites,
        reset: None,
    },
    notes: PlanNotes {
        opens: "",
        many_deletes: "",
        side_effect: "",
        delete_effect: "",
        no_rename: "",
        grants: &[],
        whole_since: (0, 0),
        by_hand: "",
    },
};

/// A collection that is exported and compared and never written.
pub(super) const READ_ONLY: TenantCollection = TenantCollection {
    allow: Verbs {
        creates: false,
        changes: false,
        deletes: false,
        ..PLAIN.allow
    },
    ..PLAIN
};

/// A product that answers 403 or 404 when the tenant does not have it.
pub(crate) const OPTIONAL: &[u16] = &[403, 404];

/// The key most collections of the APIs of item 27 list their items under.
pub(super) const UNDER_DATA: TenantCollection = TenantCollection {
    list_key: "data",
    identity: Identity {
        id_shape: IdShape::Token,
        ..PLAIN.identity
    },
    ..PLAIN
};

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
