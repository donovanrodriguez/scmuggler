use super::*;

/// A field whose value names objects of other collections. `field` is a
/// path as in `Collection::sets`; the value there is a string or an array
/// of strings. A value can also be a literal (`any`, an IP address), which
/// names no object and so never matches one.
#[derive(Debug, PartialEq, Eq)]
pub struct Reference {
    pub field: &'static str,
    /// Collections a member can name.
    pub to: &'static [&'static str],
    /// True when two objects of one collection may name each other through
    /// this field (a service connection and its backup). Such a pair has
    /// no order that satisfies both, so a loop made of these references
    /// alone does not fail an import plan.
    pub peer: bool,
    /// True when the API takes the object without the entry that holds
    /// this reference and takes the entry in a later update (seen live for
    /// a static route of a virtual router that names another router). When
    /// creates name each other in a loop through such a reference,
    /// `import` creates one object without those entries and completes it
    /// with an update once the object it names exists. The entry is the
    /// innermost array member on the path, or the field itself when the
    /// path has no array.
    pub deferrable: bool,
    /// True when the API was seen to take a write that names an object
    /// its folder does not list through this field (the zones of a rule,
    /// seen live in item 29). `import` keeps such a write in the plan,
    /// with a note, where it leaves out a write that names a missing
    /// object through any other field.
    pub unchecked: bool,
    /// When not empty: the field holds names of objects and these words
    /// and nothing else (a HIP field of a rule). A member that is no such
    /// word and that no listing of the snapshot or the tenant holds is
    /// then a name the API refuses (seen live on 2026-12-25, HTTP 400 `is
    /// not an allowed keyword`), so `import` leaves that write out.
    pub words: &'static [&'static str],
}

/// The words a HIP field of a rule takes next to the names of HIP
/// profiles. `any` is in every listed rule; `no-hip` and `quarantine` are
/// the PAN-OS words and were not checked against a tenant.
pub const HIP_WORDS: &[&str] = &["any", "no-hip", "quarantine"];

/// A HIP field of a rule (`Reference::words`).
pub(super) const fn hip(field: &'static str) -> Reference {
    Reference {
        words: HIP_WORDS,
        ..to(field, &["hip-profiles"])
    }
}

/// How a GET of a collection answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// `{data, limit, offset, total}`, asked with `limit` and `offset`.
    Paged,
    /// A JSON array, asked without paging parameters. The device settings
    /// answer HTTP 500 when `limit` and `offset` are sent (seen live).
    Bare,
    /// One JSON object, which is the collection's only item.
    Object,
}

/// What identifies an object of a collection inside one listing, next to
/// its `folder` and `snippet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// The string `name` of the object.
    Name,
    /// Another field, for objects without a `name` (`threat_id` of a
    /// custom threat signature). A string or a number counts.
    Field(&'static str),
    /// Nothing: a folder defines at most one object (a settings object).
    Single,
}

/// The name a settings object is shown and planned under, because it has
/// none of its own.
pub const SINGLE_NAME: &str = "settings";

/// How an update or a delete names its object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address {
    /// `PUT <path>/<id>` and `DELETE <path>/<id>`.
    Id,
    /// `PUT <path>` with the name in the body, and `DELETE <path>` with a
    /// `name` query parameter.
    Name,
    /// `PUT <path>` replaces the one object. It is never created or
    /// deleted.
    Whole,
    /// The settings of a folder, which the folder names: `POST <path>`
    /// creates them, `PUT <path>` with the folder in the body replaces
    /// them, and `DELETE <path>?folder=<folder>` removes them (seen live
    /// on 2026-12-24 for the decryption and the autoscale settings).
    Folder,
}

/// Where a write request carries the folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderIn {
    Body,
    Query,
    /// The request names no folder, and the body must not hold one.
    Nowhere,
}

/// The place a list or write request names: a folder or a snippet. The API
/// takes exactly one of them, as the query parameter of a list request and
/// in the body of a write (spec: one of `folder`, `snippet`, `device`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Container<'a> {
    Folder(&'a str),
    Snippet(&'a str),
}

impl<'a> Container<'a> {
    /// The parameter name and its value.
    pub fn pair(self) -> (&'static str, &'a str) {
        match self {
            Container::Folder(name) => ("folder", name),
            Container::Snippet(name) => ("snippet", name),
        }
    }
}

/// Whether the order of a listing is part of the config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// The order means nothing: the snapshot sorts the objects by name.
    Unordered,
    /// The order of the listing is part of the config (a rulebase). The
    /// snapshot keeps the server's order, and `diff` reports a change of
    /// order. The entries keep the order they were created in, and
    /// `import` plans no move.
    AsCreated,
    /// As `AsCreated`, and the API moves a rule of this rulebase with
    /// `POST <path>/<id>:move`.
    Movable,
}

/// A list of name and value entries of which a write takes only some,
/// although the API lists more.
#[derive(Debug, Clone, Copy)]
pub struct SentEntries {
    /// The path of the list.
    pub path: &'static str,
    /// The names of the entries a write takes.
    pub names: &'static [&'static str],
    /// What a note calls these entries.
    pub noun: &'static str,
}

/// How a collection is listed: the request and what the answer holds.
#[derive(Debug, Clone, Copy)]
pub struct Listing {
    /// Query pairs that select the collection besides `folder` and paging.
    pub query: &'static [(&'static str, &'static str)],
    /// Page size for this collection in place of the default.
    pub page_size: Option<usize>,
    /// The shape of a GET answer.
    pub answer: Answer,
    /// The API knows a folder by the name the folders listing gives it
    /// (`Prisma Access`) and not by its config name (`Shared`).
    pub listed_folder_name: bool,
    /// True when the listing of every folder repeats a predefined catalog
    /// that holds one name more than once. Items with `snippet:
    /// predefined-snippet` are then left out of the snapshot.
    pub drop_predefined: bool,
    /// The snippet whose listing is the predefined catalog that every
    /// folder lists in front of its own objects (`predefined-snippet` for
    /// `applications`, seen live on 2026-12-25). A folder is then read
    /// from the offset the catalog ends at, so the catalog is never paged,
    /// and the collection is part of the default set.
    pub catalog: Option<&'static str>,
    /// True when the collection is read for folders only and never for a
    /// snippet: a snippet's listing repeats the whole predefined catalog,
    /// which takes minutes per snippet (the two on-request collections).
    pub folders_only: bool,
    /// The config names of the only folders the API serves the collection
    /// for. Empty for a collection every folder has. No other folder is
    /// asked, and no other folder holds a file.
    pub bound_to: &'static [&'static str],
    /// Statuses that mean the folder has no such config, seen live for
    /// this collection alone (HTTP 500 for the mobile user locations of a
    /// tenant whose mobile users are not set up). Any other collection
    /// fails on them.
    pub unset_statuses: &'static [u16],
    /// The spec has this collection and a tenant was seen to answer its
    /// path with HTTP 404 `Not Found`, as for a path that does not exist
    /// (seen live on 2026-12-28): such an answer means the tenant does
    /// not serve the collection, for a folder as a refusal and for a
    /// snippet as an empty listing.
    pub unserved: bool,
}

/// What an object of a collection is: its identity and its place among the others.
#[derive(Debug, Clone, Copy)]
pub struct Shape {
    pub identity: Identity,
    /// Whether the order of the listing is part of the config, and
    /// whether the API can change it.
    pub order: Order,
    /// A key every rule of this rulebase carries when the API lists it
    /// with its content: one the spec marks required and the lab tenant
    /// showed on every rule or refused a create without. An item without
    /// it is a stub that `import` never writes. `None` when the rulebase
    /// has no such key (application override, PBF, and packet broker
    /// rules).
    pub content_key: Option<&'static str>,
    /// True when a create stores the entry under a name the server makes
    /// up, whatever `name` the body holds (seen live for the mobile-agent
    /// authentication settings). `import` then plans no create, because
    /// each run would add one more entry, and `create_in` refuses one.
    pub server_named: bool,
    /// Set when a tenant has one entry under a name of its own: the entry
    /// of each side is the same one, whatever its name.
    pub one_entry: bool,
    /// Top-level keys whose value only one object of the collection may
    /// hold along a folder's line: the API refuses a create whose value an
    /// object of a folder above already has (seen live for `default_value`
    /// of an ethernet interface, the port, HTTP 400 `is already in use`).
    /// `import` plans no create whose value another object in the tenant's
    /// listing of the target folder holds.
    pub unique_in_line: &'static [&'static str],
}

/// How a snapshot file of a collection is made canonical.
#[derive(Debug, Clone, Copy)]
pub struct Canonical {
    /// Top-level keys removed from each item besides `snapshot::STRIP_KEYS`.
    /// A key with a `.` is a path into the item, written like a `sets` path:
    /// `members.id` is the `id` of each object in `members`.
    pub strip: &'static [&'static str],
    /// Paths of the arrays that are sets: the snapshot sorts their members.
    /// A path is the keys from the item down, joined with `.`; an array on
    /// the way adds nothing to it. Every other array keeps the server's
    /// order.
    pub sets: &'static [&'static str],
}

/// The secrets the objects of a collection hold.
#[derive(Debug, Clone, Copy)]
pub struct Secrets {
    /// Paths of the fields that hold a secret, written like `sets`; a part
    /// `*` stands for any one key, and a path may end in an allowlist
    /// (`@!word,word`, see `snapshot::secret_at`). The snapshot holds
    /// `snapshot::SECRET_PLACEHOLDER` in place of each value, and `import`
    /// never creates or updates an object that carries the placeholder.
    pub paths: &'static [&'static str],
    /// The paths among `paths` whose values the API lists as plain text
    /// (a header or parameter value, a URL, an app setting). A short text
    /// there (`no`, `1`) is no secret, so only a text of eight or more
    /// characters is hidden in a server answer that quotes the request.
    pub listed: &'static [&'static str],
    /// Top-level keys among the secrets that the listing masks and the
    /// answer to `GET <path>/<id>` holds (the password hash of a local
    /// user, seen live on 2026-12-23). A pull that keeps secrets reads each
    /// object by id for them.
    pub by_id: &'static [&'static str],
    /// `Some` for a collection whose objects come with a private key that
    /// only an export action returns and only an import action takes
    /// (certificates).
    pub keyed: Option<Keyed>,
    /// `Some` with the key of a secret that the API never gives out and
    /// that a new object can get a fresh value for (the password of a
    /// local user). An import creates such an object with a password it
    /// makes and writes to a file.
    pub new_secret: Option<&'static str>,
}

/// How `import` writes an object of a collection, and what it never sends.
#[derive(Debug, Clone, Copy)]
pub struct WriteRules {
    /// How an update or delete request names its object.
    pub address: Address,
    /// Where a write request carries the folder.
    pub folder_in: FolderIn,
    pub writes: Writes,
    /// Why an object of the collection is never created, for the note.
    pub no_create: Option<&'static str>,
    /// `Some` with the reason when the API has no request that changes an
    /// object of the collection; `import` notes a changed object.
    pub no_update: Option<&'static str>,
    /// Why an object of the collection is never deleted, for the note.
    pub no_delete: Option<&'static str>,
    /// True when an object that is updated by name is deleted by its id
    /// (`DELETE <path>/<id>`), because the API has no delete by name.
    pub delete_by_id: bool,
    /// Set when the API has no update request and one object per folder: an
    /// update deletes the object and creates it again.
    pub recreated: bool,
    /// Set when an object is capacity that a delete frees.
    pub takes_capacity: bool,
    /// Top-level keys the server assigns that an update must carry: an
    /// update sends the tenant's value and a create leaves the key out.
    pub server_kept: &'static [&'static str],
    /// When not empty, the only top-level keys a write sends, each with
    /// the name the request wants for it. Every other key of the object
    /// is the server's own.
    pub only_sends: &'static [(&'static str, &'static str)],
    /// Top-level keys that a write leaves out when their value is an empty
    /// array: the API lists the empty array and refuses it in a write
    /// (seen live for `outbound_routes_for_services` of the BGP routing
    /// settings). A write without the key stores the empty array.
    pub unsent_when_empty: &'static [&'static str],
    /// Top-level flags that a write leaves out when they are `false`: the
    /// server adds the flag with that value to an object created without
    /// it (seen live for `ipv6` of an IPsec tunnel and an IKE gateway), and
    /// an object made before the flag existed is listed without it, so the
    /// two are the same object.
    pub unsent_when_false: &'static [&'static str],
    /// Paths (keys joined with `.`) of objects that a write leaves out
    /// when they are empty: the tenant lists such an object empty once it
    /// was ever written and not at all before, and a write without it does
    /// not take it away again (seen live for the two forward trust
    /// objects of decryption settings), so the two are the same.
    pub unsent_empty_objects: &'static [&'static str],
    /// Paths (keys joined with `.`) and the text the server stores there
    /// for an object created without that key (seen live for
    /// `protocol.version` of an IKE gateway). A write leaves the key out
    /// when it holds that text, so an object with the default written out
    /// and one without the key are the same.
    pub unsent_defaults: &'static [(&'static str, &'static str)],
    /// Top-level keys that a write leaves out when their value is a list
    /// of exactly this one word: the API lists the word and refuses it in
    /// a write (seen live on 2026-12-25 for `os: [any]` of an agent
    /// profile; a write without the key was accepted).
    pub unsent_words: &'static [(&'static str, &'static str)],
    /// A list of name and value entries (the path) of which a write takes
    /// only the entries with these names, although the API lists more
    /// (seen live on 2026-12-25 for the app settings of an agent profile:
    /// `gp-app-config only supports: connect-method and tunnel-mtu`).
    pub sent_entries: Option<SentEntries>,
}

/// One exported collection. An entry of the registry is everything the
/// tool knows about a collection: where it is listed, how its snapshot file
/// is made canonical, what it refers to, and whether `import` writes it.
/// Its index in `all_collections()` is its dependency rank.
#[derive(Debug)]
pub struct Collection {
    /// Snapshot file name; keep it filesystem-safe.
    pub name: &'static str,
    pub path: &'static str,
    /// The fields that name objects of other collections, besides `tag`,
    /// which names tags in every collection.
    pub refs: &'static [Reference],
    /// The first scmuggler version whose exports read this collection in
    /// every folder. Before it they read it for the root folder alone, so
    /// an older snapshot says nothing about any other folder.
    pub everywhere_since: Option<(u32, u32)>,
    pub list: Listing,
    pub shape: Shape,
    pub canon: Canonical,
    pub secret: Secrets,
    pub write: WriteRules,
}

impl Collection {
    pub(super) const fn folders_only(mut self) -> Self {
        self.list.folders_only = true;
        self
    }

    pub(super) const fn after_catalog(mut self, snippet: &'static str) -> Self {
        self.list.catalog = Some(snippet);
        self
    }

    pub(super) const fn named_by_server(mut self) -> Self {
        self.shape.server_named = true;
        self
    }

    pub(super) const fn unique_in_line(mut self, keys: &'static [&'static str]) -> Self {
        self.shape.unique_in_line = keys;
        self
    }

    pub(super) const fn query(mut self, pairs: &'static [(&'static str, &'static str)]) -> Self {
        self.list.query = pairs;
        self
    }

    pub(super) const fn page_size(mut self, size: usize) -> Self {
        self.list.page_size = Some(size);
        self
    }

    pub(super) const fn unsent_words(
        mut self,
        words: &'static [(&'static str, &'static str)],
    ) -> Self {
        self.write.unsent_words = words;
        self
    }

    pub(super) const fn sent_entries(mut self, entries: SentEntries) -> Self {
        self.write.sent_entries = Some(entries);
        self
    }

    pub(super) const fn unsent_when_empty(mut self, keys: &'static [&'static str]) -> Self {
        self.write.unsent_when_empty = keys;
        self
    }

    pub(super) const fn unsent_when_false(mut self, keys: &'static [&'static str]) -> Self {
        self.write.unsent_when_false = keys;
        self
    }

    pub(super) const fn unsent_empty_objects(mut self, paths: &'static [&'static str]) -> Self {
        self.write.unsent_empty_objects = paths;
        self
    }

    pub(super) const fn unsent_defaults(
        mut self,
        defaults: &'static [(&'static str, &'static str)],
    ) -> Self {
        self.write.unsent_defaults = defaults;
        self
    }

    /// Takes out of a body what a write leaves out: what the server adds on
    /// its own (`drop_server_added`), what the API lists and refuses in a
    /// request (`drop_refused`), and the entries a request does not take
    /// (`keep_sent_entries`).
    pub fn drop_unsent(&self, body: &mut Value) {
        self.drop_refused(body);
        self.drop_server_added(body);
        self.keep_sent_entries(body);
    }

    /// Takes out what the server adds on its own to an object that was
    /// written without it, so that an object with it and one without it
    /// are the same object: a `false` flag (`unsent_when_false`), an empty
    /// object (`unsent_empty_objects`), and a default written out
    /// (`unsent_defaults`).
    pub fn drop_server_added(&self, body: &mut Value) {
        for key in self.write.unsent_when_false {
            remove_at(body, key, |v| v == &Value::Bool(false));
        }
        for path in self.write.unsent_empty_objects {
            remove_at(
                body,
                path,
                |v| matches!(v, Value::Object(o) if o.is_empty()),
            );
        }
        for (path, default) in self.write.unsent_defaults {
            remove_at(body, path, |v| v.as_str() == Some(default));
        }
    }

    /// Takes out what the API lists and refuses in a write: an empty array
    /// (`unsent_when_empty`) and a list of one word (`unsent_words`).
    fn drop_refused(&self, body: &mut Value) {
        for key in self.write.unsent_when_empty {
            remove_at(
                body,
                key,
                |v| matches!(v, Value::Array(items) if items.is_empty()),
            );
        }
        for (key, word) in self.write.unsent_words {
            remove_at(
                body,
                key,
                |v| matches!(v, Value::Array(items) if items.len() == 1 && items[0].as_str() == Some(word)),
            );
        }
    }

    /// Keeps of a list of name and value entries only the entries a write
    /// takes (`sent_entries`).
    fn keep_sent_entries(&self, body: &mut Value) {
        let Some(SentEntries { path, names, .. }) = self.write.sent_entries else {
            return;
        };
        let (above, key) = path.rsplit_once('.').unwrap_or(("", path));
        let entries = fields_at(body, above).and_then(|fields| fields.get_mut(key));
        if let Some(Value::Array(entries)) = entries {
            entries.retain(|e| {
                e.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| names.contains(&n))
            });
        }
    }

    /// True when a snippet's objects of this collection are listed with
    /// `snippet=<name>` and stored in the snippet's directory. A collection
    /// that is bound to folders answers such a request with the data of its
    /// folder (seen live), so it is not asked. A snippet answers both
    /// `position` values of a rulebase path with one list, which is stored
    /// as the pre collection, so a post collection is not asked either.
    pub fn in_snippets(&self) -> bool {
        self.list.bound_to.is_empty()
            && !self.list.folders_only
            && self.rulebase() != Some(Rulebase::Post)
    }

    pub(crate) const fn secrets(mut self, secrets: &'static [&'static str]) -> Self {
        self.secret.paths = secrets;
        self
    }

    /// Secret paths whose values the API lists as plain text
    /// (`Secrets::listed`). They are secret paths like any other.
    pub(crate) const fn listed_secrets(mut self, listed: &'static [&'static str]) -> Self {
        self.secret.listed = listed;
        self
    }

    pub(super) const fn secrets_by_id(mut self, keys: &'static [&'static str]) -> Self {
        self.secret.by_id = keys;
        self
    }

    /// True when `object` has, at one of the secret paths, a value a write
    /// must not carry. A write carries the stored form (`-AQ==`) anywhere,
    /// and only in their own place the private key and passphrase of a
    /// `keyed` object and a password scmuggler made for a `new_secret`
    /// key, so that such a text typed at another secret path is never sent
    /// as a secret.
    pub fn holds_unsendable_secret(&self, object: &Value) -> bool {
        let Some(fields) = object.as_object() else {
            return crate::snapshot::has_secret_field(object, self.secret.paths);
        };
        let mut allowed = self.secret.keyed.map_or(Vec::new(), |k| k.sendable(fields));
        if let Some(key) = self.secret.new_secret {
            if fields
                .get(key)
                .is_some_and(crate::snapshot::is_new_password)
            {
                allowed.push(key);
            }
        }
        if allowed.is_empty() {
            return crate::snapshot::has_secret_field(object, self.secret.paths);
        }
        let mut rest = fields.clone();
        for key in allowed {
            rest.remove(key);
        }
        crate::snapshot::has_secret_field(&Value::Object(rest), self.secret.paths)
    }

    pub(super) const fn keyed(mut self, keyed: Keyed) -> Self {
        self.secret.keyed = Some(keyed);
        self
    }

    pub(super) const fn new_secret(mut self, key: &'static str) -> Self {
        self.secret.new_secret = Some(key);
        self
    }

    pub(super) const fn no_update(mut self, why: &'static str) -> Self {
        self.write.no_update = Some(why);
        self
    }

    pub(super) const fn one_entry(mut self) -> Self {
        self.shape.one_entry = true;
        self
    }

    pub(super) const fn takes_capacity(mut self) -> Self {
        self.write.takes_capacity = true;
        self
    }

    pub(super) const fn recreated(mut self) -> Self {
        self.write.recreated = true;
        self
    }

    pub(super) const fn everywhere_since(mut self, version: (u32, u32)) -> Self {
        self.everywhere_since = Some(version);
        self
    }

    pub(super) const fn no_delete(mut self, why: &'static str) -> Self {
        self.write.no_delete = Some(why);
        self
    }

    pub(super) const fn server_kept(mut self, keys: &'static [&'static str]) -> Self {
        self.write.server_kept = keys;
        self
    }

    pub(super) const fn deleted_by_id(mut self) -> Self {
        self.write.delete_by_id = true;
        self
    }

    pub(super) const fn only_sends(
        mut self,
        keys: &'static [(&'static str, &'static str)],
    ) -> Self {
        self.write.only_sends = keys;
        self
    }

    /// Removes from `body` every top-level key a write of this collection
    /// does not send (`only_sends`). The keys keep their listed names.
    pub fn keep_sent(&self, body: &mut Value) {
        if self.write.only_sends.is_empty() {
            return;
        }
        if let Some(fields) = body.as_object_mut() {
            fields.retain(|key, _| {
                self.write
                    .only_sends
                    .iter()
                    .any(|(listed, _)| listed == key)
            });
        }
    }

    pub(super) const fn no_create(mut self, why: &'static str) -> Self {
        self.write.no_create = Some(why);
        self
    }

    pub(super) const fn refs(mut self, refs: &'static [Reference]) -> Self {
        self.refs = refs;
        self
    }

    #[allow(dead_code)]
    const fn never_written(mut self, why: &'static str) -> Self {
        self.write.writes = Writes::Never(why);
        self
    }

    pub(super) const fn without_predefined(mut self) -> Self {
        self.list.drop_predefined = true;
        self
    }

    pub(super) const fn by_listed_folder_name(mut self) -> Self {
        self.list.listed_folder_name = true;
        self
    }

    pub(super) const fn unset_answers(mut self, statuses: &'static [u16]) -> Self {
        self.list.unset_statuses = statuses;
        self
    }

    pub(super) const fn may_be_unserved(mut self) -> Self {
        self.list.unserved = true;
        self
    }

    pub(super) const fn movable(mut self) -> Self {
        self.shape.order = Order::Movable;
        self
    }

    pub(crate) const fn sets(mut self, sets: &'static [&'static str]) -> Self {
        self.canon.sets = sets;
        self
    }

    pub(super) const fn content(mut self, key: &'static str) -> Self {
        self.shape.content_key = Some(key);
        self
    }

    pub(crate) const fn strip(mut self, keys: &'static [&'static str]) -> Self {
        self.canon.strip = keys;
        self
    }

    pub(super) const fn bare(mut self) -> Self {
        self.list.answer = Answer::Bare;
        self
    }

    pub(super) const fn object(mut self) -> Self {
        self.list.answer = Answer::Object;
        self.shape.identity = Identity::Single;
        self.write.address = Address::Whole;
        self.write.folder_in = FolderIn::Nowhere;
        self
    }

    pub(super) const fn single(mut self) -> Self {
        self.shape.identity = Identity::Single;
        self
    }

    pub(super) const fn keyed_by(mut self, field: &'static str) -> Self {
        self.shape.identity = Identity::Field(field);
        self
    }

    pub(super) const fn by_name(mut self) -> Self {
        self.write.address = Address::Name;
        self.write.folder_in = FolderIn::Query;
        self
    }

    pub(super) const fn by_folder(mut self) -> Self {
        self.write.address = Address::Folder;
        self
    }

    pub(super) const fn folder_in(mut self, place: FolderIn) -> Self {
        self.write.folder_in = place;
        self
    }

    pub(super) const fn bound_to(mut self, folders: &'static [&'static str]) -> Self {
        self.list.bound_to = folders;
        self
    }

    pub(crate) const fn in_order(mut self) -> Self {
        if !matches!(self.shape.order, Order::Movable) {
            self.shape.order = Order::AsCreated;
        }
        self
    }

    /// True when the order of the listing is part of the config (a
    /// rulebase). The snapshot then keeps the server's order instead of
    /// sorting by name, and `diff` reports a change of order.
    pub const fn is_ordered(&self) -> bool {
        !matches!(self.shape.order, Order::Unordered)
    }

    /// True when the API moves a rule of this rulebase with
    /// `POST <path>/<id>:move`. A rulebase without it keeps the order its
    /// rules were created in, and `import` plans no move there.
    pub const fn is_movable(&self) -> bool {
        matches!(self.shape.order, Order::Movable)
    }

    /// True when the entries of this collection keep the order they were
    /// created in and nothing moves them afterwards: an ordered collection
    /// without a move request. `import` sends the creates of such a
    /// collection in the snapshot's order.
    pub fn keeps_creation_order(&self) -> bool {
        self.shape.order == Order::AsCreated
    }

    /// True when the API serves this collection for the folder with the
    /// config name `folder`.
    pub fn serves(&self, folder: &str) -> bool {
        self.list.bound_to.is_empty() || self.list.bound_to.contains(&folder)
    }

    /// What identifies `item` in a listing of this collection: its `name`,
    /// the value of the identity field, or `SINGLE_NAME` for a settings
    /// object. `None` when the item lacks the field.
    pub fn key_of(&self, item: &Value) -> Option<String> {
        match self.shape.identity {
            Identity::Name => item.get("name")?.as_str().map(str::to_string),
            Identity::Field(field) => match item.get(field)? {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            },
            Identity::Single => Some(SINGLE_NAME.to_string()),
        }
    }

    /// The rulebase a rule collection holds, from its `position` query.
    pub fn rulebase(&self) -> Option<Rulebase> {
        let position = self.list.query.iter().find(|(k, _)| *k == "position")?;
        match position.1 {
            "post" => Some(Rulebase::Post),
            _ => Some(Rulebase::Pre),
        }
    }

    /// For a rule collection, the collection that holds the other rulebase
    /// of the same path.
    pub fn other_rulebase(&self) -> Option<&'static Collection> {
        self.rulebase()?;
        EXPORT_PATHS
            .iter()
            .find(|c| c.path == self.path && c.name != self.name && c.is_ordered())
    }

    /// True when `export` warns about a rule of this collection that lacks
    /// its `content_key`. The post rulebase of the security rules is left
    /// out: its rules are web security rules, which have no `action`.
    pub fn warns_without_content(&self) -> bool {
        let web = self.path == SECURITY_RULES && self.rulebase() == Some(Rulebase::Post);
        self.shape.content_key.is_some() && !web
    }

    /// For a rule collection, the collection a snippet's rules of the same
    /// path are listed and stored as: the pre rulebase. A snippet answers
    /// both `position` values with the same rules (seen live for security
    /// and decryption rules), so one request and one file cover it.
    pub fn snippet_collection(&self) -> Option<&'static Collection> {
        self.rulebase()?;
        EXPORT_PATHS
            .iter()
            .find(|c| c.path == self.path && c.is_ordered())
    }

    /// The `folder` query value for a folder with the config name `name`
    /// that the folders listing shows as `listed_as`.
    pub fn folder_query<'a>(&self, name: &'a str, listed_as: Option<&'a str>) -> &'a str {
        match (self.list.listed_folder_name, listed_as) {
            (true, Some(listed)) => listed,
            _ => name,
        }
    }
}

/// The fields through which an object uses a certificate with its private
/// key (decryption, TLS termination, cookie encryption): collection and
/// path. A certificate that only such a field names needs its key; one a
/// certificate profile names as a CA does not. **spec** field names read
/// with PAN-OS semantics.
pub const KEY_USERS: &[(&str, &str)] = &[
    ("tls-service-profiles", "certificate"),
    // An IKE gateway that authenticates with a certificate signs with
    // its key.
    (
        "ike-gateways",
        "authentication.certificate.local_certificate.local_certificate_name",
    ),
    (
        "decryption-rules",
        "type.ssl_inbound_inspection.certificates",
    ),
    (
        "decryption-rules-post",
        "type.ssl_inbound_inspection.certificates",
    ),
    (
        "ssl-decryption-settings",
        "ssl_decrypt.forward_trust_certificate.rsa",
    ),
    (
        "ssl-decryption-settings",
        "ssl_decrypt.forward_trust_certificate.ecdsa",
    ),
    (
        "ssl-decryption-settings",
        "ssl_decrypt.forward_untrust_certificate.rsa",
    ),
    (
        "ssl-decryption-settings",
        "ssl_decrypt.forward_untrust_certificate.ecdsa",
    ),
    (
        "agent-profiles",
        "authentication_override.cookie_encrypt_decrypt_cert",
    ),
    (
        "agent-profiles",
        "authentication_override.accept_cookie.cookie_encrypt_decrypt_cert",
    ),
    (
        "tunnel-profiles",
        "authentication_override.cookie_encrypt_decrypt_cert",
    ),
    (
        "tunnel-profiles",
        "authentication_override.accept_cookie.cookie_encrypt_decrypt_cert",
    ),
];

pub(super) const CERTIFICATE_KEYS: Keyed = Keyed {
    export: ":export",
    import: ":import",
    answer: "certificate",
    public: "public_key",
    key: "private_key",
    passphrase: "passphrase",
};

impl Keyed {
    /// The keys only an export adds to an object.
    pub fn carried(&self) -> [&'static str; 2] {
        [self.key, self.passphrase]
    }

    /// Why an import request cannot carry `object`: it needs the PEM text
    /// of the certificate, and a private key comes as an encrypted PEM
    /// block with a passphrase of at most 31 characters (the API refuses a
    /// longer one, seen live).
    pub fn refusal(&self, object: &Value) -> Option<&'static str> {
        let public = object.get(self.public).and_then(Value::as_str);
        if !public.is_some_and(|pem| pem.contains("-----BEGIN CERTIFICATE-----")) {
            return Some("the object holds no certificate in PEM form");
        }
        if public.is_some_and(|pem| pem.contains("PRIVATE KEY")) {
            return Some("the certificate text holds a private key");
        }
        match (object.get(self.key), object.get(self.passphrase)) {
            (None, None) => None,
            (Some(key), Some(passphrase)) => {
                let typed = crate::snapshot::supplied_text(passphrase);
                let short = typed
                    .as_deref()
                    .or(passphrase.as_str())
                    .is_some_and(|p| !p.is_empty() && p.len() <= 31);
                match (crate::snapshot::is_key_block(key), short) {
                    (false, _) => Some("the private key is no PEM private key block"),
                    (true, false) => Some("the passphrase of the private key is empty or too long"),
                    (true, true) => None,
                }
            }
            _ => Some("a private key and its passphrase come together"),
        }
    }

    /// The keys of `object` a certificate import may carry, in the forms
    /// it takes: the encrypted key block and scmuggler's passphrase. A
    /// `null` under the key is how the tenant side of an import marks an
    /// object without a key.
    fn sendable(&self, object: &json::Map) -> Vec<&'static str> {
        let mut keys = Vec::new();
        match object.get(self.key) {
            Some(v) if crate::snapshot::is_key_block(v) || matches!(v, Value::Null) => {
                keys.push(self.key)
            }
            _ => {}
        }
        // A passphrase scmuggler made, or one the user gave in this run.
        if object.get(self.passphrase).is_some_and(|p| {
            crate::snapshot::is_key_passphrase(p) || crate::snapshot::supplied_text(p).is_some()
        }) {
            keys.push(self.passphrase);
        }
        keys
    }

    /// `object` without the keys only an export adds, as a listing holds
    /// it.
    pub fn as_listed(&self, object: &Value) -> Value {
        let mut listed = object.clone();
        if let Some(fields) = listed.as_object_mut() {
            for key in self.carried() {
                fields.remove(key);
            }
        }
        listed
    }
}

impl Rulebase {
    pub fn as_str(self) -> &'static str {
        match self {
            Rulebase::Pre => "pre",
            Rulebase::Post => "post",
        }
    }
}

/// The fields of the object at a path of keys joined with `.` below
/// `body`; the empty path is `body` itself.
fn fields_at<'a>(body: &'a mut Value, path: &str) -> Option<&'a mut crate::json::Map> {
    let mut at = body;
    for part in path.split('.').filter(|p| !p.is_empty()) {
        at = at.as_object_mut()?.get_mut(part)?;
    }
    at.as_object_mut()
}

/// Removes the value at a path of keys joined with `.` when `goes` says
/// so. Every `.` of the path is a step down, also in a path of one part
/// that a registry list of top-level keys gives: no such key holds a `.`.
fn remove_at(body: &mut Value, path: &str, goes: impl Fn(&Value) -> bool) {
    let (above, key) = path.rsplit_once('.').unwrap_or(("", path));
    if let Some(fields) = fields_at(body, above) {
        if fields.get(key).is_some_and(goes) {
            fields.remove(key);
        }
    }
}
