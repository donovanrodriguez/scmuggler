//! Minimal Strata Cloud Manager REST client.
//!
//! Base URL: https://api.strata.paloaltonetworks.com
//! Config endpoints are versioned per domain, e.g.
//!   GET /config/objects/v1/addresses?folder=Shared&limit=200&offset=0
//!   GET /config/security/v1/security-rules?folder=Shared&position=pre
//!
//! The paths in EXPORT_PATHS and the list response shape were verified against
//! a live tenant (see "SCM API facts" in CLAUDE.md). Verify new collections the
//! same way, or against the pan.dev OpenAPI specs, before adding them.
//!
//! The write operations (`create`, `update`, `delete`, `move_security_rule`)
//! follow the OpenAPI specs and ran against a lab tenant on 2026-12-06
//! through `import --apply` (see "Write requests" in CLAUDE.md):
//!   POST   /config/objects/v1/addresses            body: the object with `folder`
//!   PUT    /config/objects/v1/addresses/{id}       body: the object with `folder`
//!   DELETE /config/objects/v1/addresses/{id}
//!   POST   /config/security/v1/security-rules?position=pre
//!   POST   /config/security/v1/security-rules/{id}:move
//! None of them is marked `retry_safe`, so the retry layer sends each once.
//!
//! Tenant-level APIs (`scope::TenantApi`) have another host and their own
//! list shape. `list_tenant`, `tenant_create`, `tenant_update`, and
//! `tenant_delete` send to them with the same token and the same rules.

use crate::auth::{AuthError, Authenticator, Secret, SystemClock, TokenInfo};
use crate::config::Tenant;
use crate::error;
use crate::http::{self, HttpError, Method, Request, Response, Transport};
use crate::json::{self, Value};
use crate::reqwest_transport::ReqwestTransport;
use crate::retry::RetryTransport;
use crate::scope::{self, At, IdShape, Paging, Part, Reply, TenantApi, TenantCollection};
use crate::trace::Traced;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub(crate) const BASE_URL: &str = "https://api.strata.paloaltonetworks.com";
/// The host of the subscription API, whose instance listing says which
/// products a tenant has (`ScmClient::licensed_apps`).
pub const SUBSCRIPTION_BASE: &str = "https://api.sase.paloaltonetworks.com";
/// The instance listing of the subscription API.
pub const SUBSCRIPTION_INSTANCES: &str = "/subscription/v1/instances";

pub const FOLDERS_PATH: &str = "/config/setup/v1/folders";

/// Documented default page size for SCM list calls.
const PAGE_SIZE: usize = 200;

/// Upper bound on pages per listing, so a server that ignores `offset` or
/// reports an inflated `total` cannot keep `list_all` requesting forever.
const MAX_PAGES: usize = 10_000;

/// Whether `import` may create, update, or delete objects of a collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writes {
    Allowed,
    /// Never written; the text says why and ends a `?` note of the plan.
    // No collection is never written at present; the variant stays for a
    // collection whose write the API does not describe.
    #[allow(dead_code)]
    Never(&'static str),
}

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
const fn hip(field: &'static str) -> Reference {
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

/// One exported collection. An entry of the registry is everything the
/// tool knows about a collection: where it is listed, how its snapshot file
/// is made canonical, what it refers to, and whether `import` writes it.
/// Its index in `all_collections()` is its dependency rank.
#[derive(Debug)]
pub struct Collection {
    /// Snapshot file name; keep it filesystem-safe.
    pub name: &'static str,
    pub path: &'static str,
    /// Query pairs that select the collection besides `folder` and paging.
    pub query: &'static [(&'static str, &'static str)],
    /// True when the order of the listing is part of the config (a
    /// rulebase). The snapshot then keeps the server's order instead of
    /// sorting by name, and `diff` reports a change of order.
    pub ordered: bool,
    /// Top-level keys removed from each item besides `snapshot::STRIP_KEYS`.
    /// A key with a `.` is a path into the item, written like a `sets` path:
    /// `members.id` is the `id` of each object in `members`.
    pub strip: &'static [&'static str],
    /// Paths of the arrays that are sets: the snapshot sorts their members.
    /// A path is the keys from the item down, joined with `.`; an array on
    /// the way adds nothing to it. Every other array keeps the server's
    /// order.
    pub sets: &'static [&'static str],
    /// Paths of the fields that hold a secret, written like `sets`; a part
    /// `*` stands for any one key, and a path may end in an allowlist
    /// (`@!word,word`, see `snapshot::secret_at`). The snapshot holds
    /// `snapshot::SECRET_PLACEHOLDER` in place of each value, and `import`
    /// never creates or updates an object that carries the placeholder.
    pub secrets: &'static [&'static str],
    /// Top-level keys among the secrets that the listing masks and the
    /// answer to `GET <path>/<id>` holds (the password hash of a local
    /// user, seen live on 2026-12-23). A pull that keeps secrets reads each
    /// object by id for them.
    pub secrets_by_id: &'static [&'static str],
    /// `Some` for a collection whose objects come with a private key that
    /// only an export action returns and only an import action takes
    /// (certificates).
    pub keyed: Option<Keyed>,
    /// `Some` with the key of a secret that the API never gives out and
    /// that a new object can get a fresh value for (the password of a
    /// local user). An import creates such an object with a password it
    /// makes and writes to a file.
    pub new_secret: Option<&'static str>,
    /// `Some` with the reason when the API has no request that changes an
    /// object of the collection; `import` notes a changed object.
    pub no_update: Option<&'static str>,
    /// Set when the API has no update request and one object per folder: an
    /// update deletes the object and creates it again.
    pub recreated: bool,
    /// Set when an object is capacity that a delete frees.
    pub takes_capacity: bool,
    /// Set when a tenant has one entry under a name of its own: the entry
    /// of each side is the same one, whatever its name.
    pub one_entry: bool,
    /// The first scmuggler version whose exports read this collection in
    /// every folder. Before it they read it for the root folder alone, so
    /// an older snapshot says nothing about any other folder.
    pub everywhere_since: Option<(u32, u32)>,
    /// Why an object of the collection is never deleted, for the note.
    pub no_delete: Option<&'static str>,
    /// Why an object of the collection is never created, for the note.
    pub no_create: Option<&'static str>,
    /// Top-level keys the server assigns that an update must carry: an
    /// update sends the tenant's value and a create leaves the key out.
    pub server_kept: &'static [&'static str],
    /// True when an object that is updated by name is deleted by its id
    /// (`DELETE <path>/<id>`), because the API has no delete by name.
    pub delete_by_id: bool,
    /// When not empty, the only top-level keys a write sends, each with
    /// the name the request wants for it. Every other key of the object
    /// is the server's own.
    pub only_sends: &'static [(&'static str, &'static str)],
    /// The fields that name objects of other collections, besides `tag`,
    /// which names tags in every collection.
    pub refs: &'static [Reference],
    pub writes: Writes,
    /// True when the listing of every folder repeats a predefined catalog
    /// that holds one name more than once. Items with `snippet:
    /// predefined-snippet` are then left out of the snapshot.
    pub drop_predefined: bool,
    /// The API knows a folder by the name the folders listing gives it
    /// (`Prisma Access`) and not by its config name (`Shared`).
    pub listed_folder_name: bool,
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
    /// Page size for this collection in place of the default.
    pub page_size: Option<usize>,
    /// True when the API moves a rule of this rulebase with
    /// `POST <path>/<id>:move`. A rulebase without it keeps the order its
    /// rules were created in, and `import` plans no move there.
    pub movable: bool,
    /// A key every rule of this rulebase carries when the API lists it
    /// with its content: one the spec marks required and the lab tenant
    /// showed on every rule or refused a create without. An item without
    /// it is a stub that `import` never writes. `None` when the rulebase
    /// has no such key (application override, PBF, and packet broker
    /// rules).
    pub content_key: Option<&'static str>,
    /// The shape of a GET answer.
    pub answer: Answer,
    pub identity: Identity,
    /// How an update or delete request names its object.
    pub address: Address,
    /// Where a write request carries the folder.
    pub folder_in: FolderIn,
    /// The config names of the only folders the API serves the collection
    /// for. Empty for a collection every folder has. No other folder is
    /// asked, and no other folder holds a file.
    pub bound_to: &'static [&'static str],
    /// True when the collection is read for folders only and never for a
    /// snippet: a snippet's listing repeats the whole predefined catalog,
    /// which takes minutes per snippet (the two on-request collections).
    pub folders_only: bool,
    /// The snippet whose listing is the predefined catalog that every
    /// folder lists in front of its own objects (`predefined-snippet` for
    /// `applications`, seen live on 2026-12-25). A folder is then read
    /// from the offset the catalog ends at, so the catalog is never paged,
    /// and the collection is part of the default set.
    pub catalog: Option<&'static str>,
    /// True when a create stores the entry under a name the server makes
    /// up, whatever `name` the body holds (seen live for the mobile-agent
    /// authentication settings). `import` then plans no create, because
    /// each run would add one more entry, and `create_in` refuses one.
    pub server_named: bool,
    /// Top-level keys that a write leaves out when their value is an empty
    /// array: the API lists the empty array and refuses it in a write
    /// (seen live for `outbound_routes_for_services` of the BGP routing
    /// settings). A write without the key stores the empty array.
    pub unsent_when_empty: &'static [&'static str],
    /// Top-level keys that a write leaves out when their value is a list
    /// of exactly this one word: the API lists the word and refuses it in
    /// a write (seen live on 2026-12-25 for `os: [any]` of an agent
    /// profile; a write without the key was accepted).
    pub unsent_words: &'static [(&'static str, &'static str)],
    /// A list of name and value entries (the path) of which a write takes
    /// only the entries with these names, although the API lists more
    /// (seen live on 2026-12-25 for the app settings of an agent profile:
    /// `gp-app-config only supports: connect-method and tunnel-mtu`).
    /// The third part is what a note calls these entries.
    pub sent_entries: Option<(&'static str, &'static [&'static str], &'static str)>,
    /// Top-level keys whose value only one object of the collection may
    /// hold along a folder's line: the API refuses a create whose value an
    /// object of a folder above already has (seen live for `default_value`
    /// of an ethernet interface, the port, HTTP 400 `is already in use`).
    /// `import` plans no create whose value another object in the tenant's
    /// listing of the target folder holds.
    pub unique_in_line: &'static [&'static str],
}

impl Collection {
    const fn folders_only(mut self) -> Self {
        self.folders_only = true;
        self
    }

    const fn after_catalog(mut self, snippet: &'static str) -> Self {
        self.catalog = Some(snippet);
        self
    }

    const fn named_by_server(mut self) -> Self {
        self.server_named = true;
        self
    }

    const fn unique_in_line(mut self, keys: &'static [&'static str]) -> Self {
        self.unique_in_line = keys;
        self
    }

    const fn unsent_when_empty(mut self, keys: &'static [&'static str]) -> Self {
        self.unsent_when_empty = keys;
        self
    }

    /// Removes from a write body the keys the API refuses with an empty
    /// array (`unsent_when_empty`).
    pub fn drop_refused_empties(&self, body: &mut Value) {
        if let Some(fields) = body.as_object_mut() {
            for key in self.unsent_when_empty {
                if matches!(fields.get(*key), Some(Value::Array(items)) if items.is_empty()) {
                    fields.remove(*key);
                }
            }
            for (key, word) in self.unsent_words {
                let only_the_word = matches!(
                    fields.get(*key),
                    Some(Value::Array(items)) if items.len() == 1 && items[0].as_str() == Some(word)
                );
                if only_the_word {
                    fields.remove(*key);
                }
            }
        }
        if let Some((path, names, _)) = self.sent_entries {
            let mut at = Some(&mut *body);
            for part in path.split('.') {
                at = at
                    .and_then(|v| v.as_object_mut())
                    .and_then(|o| o.get_mut(part));
            }
            if let Some(Value::Array(entries)) = at {
                entries.retain(|e| {
                    e.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|n| names.contains(&n))
                });
            }
        }
    }

    /// True when a snippet's objects of this collection are listed with
    /// `snippet=<name>` and stored in the snippet's directory. A collection
    /// that is bound to folders answers such a request with the data of its
    /// folder (seen live), so it is not asked. A snippet answers both
    /// `position` values of a rulebase path with one list, which is stored
    /// as the pre collection, so a post collection is not asked either.
    pub fn in_snippets(&self) -> bool {
        self.bound_to.is_empty() && !self.folders_only && self.rulebase() != Some(Rulebase::Post)
    }

    const fn secrets(mut self, secrets: &'static [&'static str]) -> Self {
        self.secrets = secrets;
        self
    }

    const fn secrets_by_id(mut self, keys: &'static [&'static str]) -> Self {
        self.secrets_by_id = keys;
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
            return crate::snapshot::has_secret_field(object, self.secrets);
        };
        let mut allowed = self.keyed.map_or(Vec::new(), |k| k.sendable(fields));
        if let Some(key) = self.new_secret {
            if fields
                .get(key)
                .is_some_and(crate::snapshot::is_new_password)
            {
                allowed.push(key);
            }
        }
        if allowed.is_empty() {
            return crate::snapshot::has_secret_field(object, self.secrets);
        }
        let mut rest = fields.clone();
        for key in allowed {
            rest.remove(key);
        }
        crate::snapshot::has_secret_field(&Value::Object(rest), self.secrets)
    }

    const fn keyed(mut self, keyed: Keyed) -> Self {
        self.keyed = Some(keyed);
        self
    }

    const fn new_secret(mut self, key: &'static str) -> Self {
        self.new_secret = Some(key);
        self
    }

    const fn no_update(mut self, why: &'static str) -> Self {
        self.no_update = Some(why);
        self
    }

    const fn one_entry(mut self) -> Self {
        self.one_entry = true;
        self
    }

    const fn takes_capacity(mut self) -> Self {
        self.takes_capacity = true;
        self
    }

    const fn recreated(mut self) -> Self {
        self.recreated = true;
        self
    }

    const fn everywhere_since(mut self, version: (u32, u32)) -> Self {
        self.everywhere_since = Some(version);
        self
    }

    const fn no_delete(mut self, why: &'static str) -> Self {
        self.no_delete = Some(why);
        self
    }

    const fn server_kept(mut self, keys: &'static [&'static str]) -> Self {
        self.server_kept = keys;
        self
    }

    const fn deleted_by_id(mut self) -> Self {
        self.delete_by_id = true;
        self
    }

    const fn only_sends(mut self, keys: &'static [(&'static str, &'static str)]) -> Self {
        self.only_sends = keys;
        self
    }

    /// Removes from `body` every top-level key a write of this collection
    /// does not send (`only_sends`). The keys keep their listed names.
    pub fn keep_sent(&self, body: &mut Value) {
        if self.only_sends.is_empty() {
            return;
        }
        if let Some(fields) = body.as_object_mut() {
            fields.retain(|key, _| self.only_sends.iter().any(|(listed, _)| listed == key));
        }
    }

    const fn no_create(mut self, why: &'static str) -> Self {
        self.no_create = Some(why);
        self
    }

    const fn refs(mut self, refs: &'static [Reference]) -> Self {
        self.refs = refs;
        self
    }

    #[allow(dead_code)]
    const fn never_written(mut self, why: &'static str) -> Self {
        self.writes = Writes::Never(why);
        self
    }

    const fn without_predefined(mut self) -> Self {
        self.drop_predefined = true;
        self
    }

    const fn by_listed_folder_name(mut self) -> Self {
        self.listed_folder_name = true;
        self
    }

    const fn unset_answers(mut self, statuses: &'static [u16]) -> Self {
        self.unset_statuses = statuses;
        self
    }

    const fn may_be_unserved(mut self) -> Self {
        self.unserved = true;
        self
    }

    const fn movable(mut self) -> Self {
        self.movable = true;
        self
    }

    const fn sets(mut self, sets: &'static [&'static str]) -> Self {
        self.sets = sets;
        self
    }

    const fn content(mut self, key: &'static str) -> Self {
        self.content_key = Some(key);
        self
    }

    const fn strip(mut self, keys: &'static [&'static str]) -> Self {
        self.strip = keys;
        self
    }

    const fn bare(mut self) -> Self {
        self.answer = Answer::Bare;
        self
    }

    const fn object(mut self) -> Self {
        self.answer = Answer::Object;
        self.identity = Identity::Single;
        self.address = Address::Whole;
        self.folder_in = FolderIn::Nowhere;
        self
    }

    const fn single(mut self) -> Self {
        self.identity = Identity::Single;
        self
    }

    const fn keyed_by(mut self, field: &'static str) -> Self {
        self.identity = Identity::Field(field);
        self
    }

    const fn by_name(mut self) -> Self {
        self.address = Address::Name;
        self.folder_in = FolderIn::Query;
        self
    }

    const fn by_folder(mut self) -> Self {
        self.address = Address::Folder;
        self
    }

    const fn folder_in(mut self, place: FolderIn) -> Self {
        self.folder_in = place;
        self
    }

    const fn bound_to(mut self, folders: &'static [&'static str]) -> Self {
        self.bound_to = folders;
        self
    }

    const fn in_order(mut self) -> Self {
        self.ordered = true;
        self
    }

    /// True when the entries of this collection keep the order they were
    /// created in and nothing moves them afterwards: an ordered collection
    /// without a move request. `import` sends the creates of such a
    /// collection in the snapshot's order.
    pub fn keeps_creation_order(&self) -> bool {
        self.ordered && !self.movable
    }

    /// True when the API serves this collection for the folder with the
    /// config name `folder`.
    pub fn serves(&self, folder: &str) -> bool {
        self.bound_to.is_empty() || self.bound_to.contains(&folder)
    }

    /// What identifies `item` in a listing of this collection: its `name`,
    /// the value of the identity field, or `SINGLE_NAME` for a settings
    /// object. `None` when the item lacks the field.
    pub fn key_of(&self, item: &Value) -> Option<String> {
        match self.identity {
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
        let position = self.query.iter().find(|(k, _)| *k == "position")?;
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
            .find(|c| c.path == self.path && c.name != self.name && c.ordered)
    }

    /// True when `export` warns about a rule of this collection that lacks
    /// its `content_key`. The post rulebase of the security rules is left
    /// out: its rules are web security rules, which have no `action`.
    pub fn warns_without_content(&self) -> bool {
        let web = self.path == SECURITY_RULES && self.rulebase() == Some(Rulebase::Post);
        self.content_key.is_some() && !web
    }

    /// For a rule collection, the collection a snippet's rules of the same
    /// path are listed and stored as: the pre rulebase. A snippet answers
    /// both `position` values with the same rules (seen live for security
    /// and decryption rules), so one request and one file cover it.
    pub fn snippet_collection(&self) -> Option<&'static Collection> {
        self.rulebase()?;
        EXPORT_PATHS
            .iter()
            .find(|c| c.path == self.path && c.ordered)
    }

    /// The `folder` query value for a folder with the config name `name`
    /// that the folders listing shows as `listed_as`.
    pub fn folder_query<'a>(&self, name: &'a str, listed_as: Option<&'a str>) -> &'a str {
        match (self.listed_folder_name, listed_as) {
            (true, Some(listed)) => listed,
            _ => name,
        }
    }
}

const SECURITY_RULES: &str = "/config/security/v1/security-rules";

/// The security rule arrays the OpenAPI spec marks `uniqueItems: true`
/// (`base-rule-properties` and `security-rule-type`). Arrays the spec does
/// not mark that way (`source_hip`, `profile_setting.group`, `devices`,
/// `allow_url_category`, and the rest) are not listed and keep their order.
const RULE_SETS: &[&str] = &[
    "application",
    "category",
    "destination",
    "destination_hip",
    "from",
    "service",
    "source",
    "source_user",
    "tag",
    "to",
];

/// A listed rule can carry `position`, which repeats the rulebase its file
/// is named after and is absent from the same rule in other listings.
const RULE_STRIP: &[&str] = &["position"];

/// What `source` and `destination` of a rule can name.
const ADDRESS_KINDS: &[&str] = &[
    "addresses",
    "address-groups",
    "regions",
    "external-dynamic-lists",
];
const SERVICE_KINDS: &[&str] = &["services", "service-groups"];
const APPLICATION_KINDS: &[&str] = &["applications", "application-groups", "application-filters"];
const CATEGORY_KINDS: &[&str] = &["url-categories", "external-dynamic-lists"];

const fn to(field: &'static str, to: &'static [&'static str]) -> Reference {
    Reference {
        field,
        to,
        peer: false,
        deferrable: false,
        unchecked: false,
        words: &[],
    }
}

const fn peer(field: &'static str, to: &'static [&'static str]) -> Reference {
    Reference {
        field,
        to,
        peer: true,
        deferrable: false,
        unchecked: false,
        words: &[],
    }
}

/// A reference the API does not check on a write (`Reference::unchecked`).
const fn unchecked(field: &'static str, to: &'static [&'static str]) -> Reference {
    Reference {
        field,
        to,
        peer: false,
        deferrable: false,
        unchecked: true,
        words: &[],
    }
}

/// A reference whose entry a create can leave out and a later update adds
/// (`Reference::deferrable`).
const fn later(field: &'static str, to: &'static [&'static str]) -> Reference {
    Reference {
        field,
        to,
        peer: false,
        deferrable: true,
        unchecked: false,
        words: &[],
    }
}

/// The key that holds the port (or the unit) an interface with a variable
/// name stands for. The spec gives it to the ethernet, aggregate, VLAN,
/// loopback, and tunnel interfaces ("Default interface assignment").
const PORT: &[&str] = &["default_value"];

/// Collections whose objects share one set of names in a folder: the API
/// refuses a create in one under a name the other holds. Seen live on
/// 2026-12-14 for an address group under the name of an address (HTTP 400,
/// `is already in use`); no other pair was tried.
pub const SHARED_NAMES: &[&[&str]] = &[&["addresses", "address-groups"]];

/// What a security rule can name (PAN-OS object semantics; see "Reference
/// fields" in CLAUDE.md for what was seen live).
const RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("application", APPLICATION_KINDS),
    to("category", CATEGORY_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    hip("source_hip"),
    hip("destination_hip"),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("schedule", &["schedules"]),
    to("log_setting", &["log-forwarding-profiles"]),
    to("profile_setting.group", &["profile-groups"]),
    // The fields of a web security rule (**spec**, `security-rule-type`
    // of `security-services.yaml`; no such rule could be written to the
    // lab tenant).
    to("block_url_category", CATEGORY_KINDS),
    to("allow_url_category.name", CATEGORY_KINDS),
    to("block_web_application", APPLICATION_KINDS),
    to("allow_web_application.name", APPLICATION_KINDS),
];

/// Interfaces a rule can name. Interface objects are named by the variable
/// or port they stand for (`$example-uplink`, for instance).
const INTERFACE_KINDS: &[&str] = &[
    "ethernet-interfaces",
    "aggregate-interfaces",
    "layer3-subinterfaces",
    "vlan-interfaces",
    "loopback-interfaces",
    "tunnel-interfaces",
];

/// Every collection that holds interfaces. A zone, a router, a tunnel, or
/// a settings object names an interface of any of them.
const ANY_INTERFACE: &[&str] = &[
    "ethernet-interfaces",
    "aggregate-interfaces",
    "layer2-subinterfaces",
    "layer3-subinterfaces",
    "vlan-interfaces",
    "loopback-interfaces",
    "tunnel-interfaces",
];
/// The interfaces a subinterface can sit below.
const PARENT_INTERFACES: &[&str] = &["ethernet-interfaces", "aggregate-interfaces"];

/// The reference fields of the rulebases other than security rules. The
/// field names are the spec's, except where "Item 18 API facts" in
/// CLAUDE.md records another live shape (`from.zone` and `to.zone` of a
/// DoS protection rule, the translation fields of a NAT rule).
const DECRYPTION_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("category", CATEGORY_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    hip("source_hip"),
    hip("destination_hip"),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("log_setting", &["log-forwarding-profiles"]),
    to("profile", &["decryption-profiles"]),
    to(
        "type.ssl_inbound_inspection.certificates",
        &["certificates"],
    ),
];

/// **spec** field names (`ha-templates` and `link-group` of
/// `device-settings.yaml`); none was seen on a tenant.
const HA_TEMPLATE_REFS: &[Reference] = &[
    to("ha_interface_profile", &["ha-interface-profiles"]),
    to("ha_group_profile", &["ha-group-profiles"]),
    to("ha_monitoring_profile", &["ha-monitoring-profiles"]),
];

/// `location` repeats the folder and `type` says that it is one (seen live
/// for the device context segments and, on 2026-12-28, for the HA group
/// and monitoring profiles; taken to hold for the other three).
const FOLDER_ECHO_KEYS: &[&str] = &["location", "type"];

const HA_MONITORING_REFS: &[Reference] =
    &[to("link_monitoring.link_group.interface", ANY_INTERFACE)];

const AUTHENTICATION_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("category", CATEGORY_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    hip("source_hip"),
    hip("destination_hip"),
    hip("hip_profiles"),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("log_setting", &["log-forwarding-profiles"]),
    to("group_tag", &["tags"]),
    // The lab tenant says the value "must be a valid authentication-object,
    // authentication-profile, or authentication-sequence" (seen live on
    // 2026-12-14). Authentication objects are in no exported collection.
    to(
        "authentication_enforcement",
        &["authentication-profiles", "authentication-sequences"],
    ),
];

const APP_OVERRIDE_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("application", APPLICATION_KINDS),
    to("group_tag", &["tags"]),
];

const QOS_RULE_REFS: &[Reference] = &[to("schedule", &["schedules"])];

const NAT_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("to_interface", INTERFACE_KINDS),
    to(
        "destination_translation.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.dynamic_ip_and_port.interface_address.interface",
        INTERFACE_KINDS,
    ),
    to(
        "source_translation.dynamic_ip_and_port.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.dynamic_ip.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.static_ip.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.dynamic_ip.fallback.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.dynamic_ip.fallback.interface_address.interface",
        INTERFACE_KINDS,
    ),
    to(
        "dynamic_destination_translation.translated_address",
        &["addresses", "address-groups"],
    ),
];

const PBF_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("application", APPLICATION_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    unchecked("from.zone", &["zones"]),
    to("from.interface", INTERFACE_KINDS),
    to("schedule", &["schedules"]),
    to("action.forward.egress_interface", INTERFACE_KINDS),
];

const DOS_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    unchecked("from.zone", &["zones"]),
    to("from.interface", INTERFACE_KINDS),
    unchecked("to.zone", &["zones"]),
    to("to.interface", INTERFACE_KINDS),
    to("schedule", &["schedules"]),
    to("log_setting", &["log-forwarding-profiles"]),
    to("protection.aggregate.profile", &["dos-protection-profiles"]),
    to(
        "protection.classified.profile",
        &["dos-protection-profiles"],
    ),
    // The spec gives `from` and `to` as arrays of zone names; the lab
    // tenant stores the object form above.
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
];

const SDWAN_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("application", APPLICATION_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("path_quality_profile", &["sdwan-path-quality-profiles"]),
    to("saas_quality_profile", &["sdwan-saas-quality-profiles"]),
    to(
        "error_correction_profile",
        &["sdwan-error-correction-profiles"],
    ),
    to(
        "action.traffic_distribution_profile",
        &["sdwan-traffic-distribution-profiles"],
    ),
];

const PACKET_BROKER_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("application", APPLICATION_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    hip("source_hip"),
    hip("destination_hip"),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to(
        "action.packet_broker_profile",
        &["network_packet_broker_profiles"],
    ),
    to("group_tag", &["tags"]),
];

const DECRYPTION_RULES: &str = "/config/security/v1/decryption-rules";
const AUTHENTICATION_RULES: &str = "/config/identity/v1/authentication-rules";
const APP_OVERRIDE_RULES: &str = "/config/security/v1/app-override-rules";
const QOS_RULES: &str = "/config/network/v1/qos-policy-rules";
const NAT_RULES: &str = "/config/network/v1/nat-rules";
const PBF_RULES: &str = "/config/network/v1/pbf-rules";
const DOS_RULES: &str = "/config/security/v1/dos-protection-rules";
const SDWAN_RULES: &str = "/config/network/v1/sdwan-rules";
const PACKET_BROKER_RULES: &str = "/config/network/v1/network_packet_broker_rules";

const PROFILE_GROUP_REFS: &[Reference] = &[
    to("spyware", &["anti-spyware-profiles"]),
    to("vulnerability", &["vulnerability-protection-profiles"]),
    to(
        "virus_and_wildfire_analysis",
        &["wildfire-anti-virus-profiles"],
    ),
    to("url_filtering", &["url-access-profiles"]),
    to("file_blocking", &["file-blocking-profiles"]),
    to("dns_security", &["dns-security-profiles"]),
    to("data_filtering", &["data-filtering-profiles"]),
];

const URL_ACCESS_REFS: &[Reference] = &[
    to("alert", CATEGORY_KINDS),
    to("allow", CATEGORY_KINDS),
    to("block", CATEGORY_KINDS),
    to("continue", CATEGORY_KINDS),
    to("redirect", CATEGORY_KINDS),
    to("credential_enforcement.alert", CATEGORY_KINDS),
    to("credential_enforcement.allow", CATEGORY_KINDS),
    to("credential_enforcement.block", CATEGORY_KINDS),
    to("credential_enforcement.continue", CATEGORY_KINDS),
];

const AUTH_PROFILE_REFS: &[Reference] = &[
    to(
        "method.kerberos.server_profile",
        &["kerberos-server-profiles"],
    ),
    to("method.ldap.server_profile", &["ldap-server-profiles"]),
    to("method.radius.server_profile", &["radius-server-profiles"]),
    to("method.saml_idp.server_profile", &["saml-server-profiles"]),
    to(
        "method.saml_idp.certificate_profile",
        &["certificate-profiles"],
    ),
    to("method.tacplus.server_profile", &["tacacs-server-profiles"]),
    to("multi_factor_auth.factors", &["mfa-servers"]),
];

const LOG_MATCH_REFS: &[Reference] = &[
    to("send_syslog", &["syslog-server-profiles"]),
    to("send_http", &["http-server-profiles"]),
];

const EDL_SECRETS: &[&str] = &[
    "type.domain.auth.password",
    "type.imei.auth.password",
    "type.imsi.auth.password",
    "type.ip.auth.password",
    "type.url.auth.password",
    "type.*.url@url",
];

const OSPFV3_KEYS: &[&str] = &[
    "vrf.ospf.auth_profile.password",
    "vrf.ospf.auth_profile.md5.key",
    "vrf.ospfv3.auth_profile.esp.authentication.*.key",
    "vrf.ospfv3.auth_profile.esp.encryption.key",
    "vrf.ospfv3.auth_profile.ah.*.key",
];

const VIRTUAL_ROUTER_SECRETS: &[&str] = &[
    "protocol.bgp.auth_profile.secret",
    "protocol.ospf.auth_profile.password",
    "protocol.ospf.auth_profile.md5.key",
    "protocol.ospfv3.auth_profile.ah.*.key",
    "protocol.ospfv3.auth_profile.esp.authentication.*.key",
    "protocol.ospfv3.auth_profile.esp.encryption.key",
    "protocol.rip.auth_profile.password",
    "protocol.rip.auth_profile.md5.key",
];

/// How an object with a private key is exported and imported: `POST
/// <path>/<id><export>` with `format: pem` and a passphrase answers the
/// PEM text under `answer`, with an encrypted key block when the object
/// has a key, and `POST <path><import>` creates the object from the
/// base64 of the PEM text a listing holds under `public`, and of the key
/// with its passphrase when the snapshot holds them (both seen live for
/// certificates on 2026-12-24). A snapshot holds the key under `key` and
/// the passphrase under `passphrase`; no listing has those two keys, so a
/// comparison leaves them out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keyed {
    pub export: &'static str,
    pub import: &'static str,
    pub answer: &'static str,
    pub public: &'static str,
    pub key: &'static str,
    pub passphrase: &'static str,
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

const CERTIFICATE_KEYS: Keyed = Keyed {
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

pub(crate) const fn collection(name: &'static str, path: &'static str) -> Collection {
    Collection {
        name,
        path,
        query: &[],
        ordered: false,
        strip: &[],
        sets: &[],
        secrets: &[],
        secrets_by_id: &[],
        keyed: None,
        new_secret: None,
        no_update: None,
        recreated: false,
        takes_capacity: false,
        one_entry: false,
        everywhere_since: None,
        no_delete: None,
        no_create: None,
        server_kept: &[],
        delete_by_id: false,
        only_sends: &[],
        refs: &[],
        writes: Writes::Allowed,
        drop_predefined: false,
        listed_folder_name: false,
        unset_statuses: &[],
        unserved: false,
        page_size: None,
        movable: false,
        content_key: None,
        answer: Answer::Paged,
        identity: Identity::Name,
        address: Address::Id,
        folder_in: FolderIn::Body,
        bound_to: &[],
        folders_only: false,
        catalog: None,
        server_named: false,
        unsent_when_empty: &[],
        unsent_words: &[],
        sent_entries: None,
        unique_in_line: &[],
    }
}

const PRE: &[(&str, &str)] = &[("position", "pre")];
const POST: &[(&str, &str)] = &[("position", "post")];

/// One rulebase of `path`: an ordered collection listed and created with
/// `position`. The name of the post rulebase ends in `-post`.
const fn rulebase(
    name: &'static str,
    path: &'static str,
    position: &'static [(&'static str, &'static str)],
) -> Collection {
    Collection {
        query: position,
        ordered: true,
        strip: RULE_STRIP,
        ..collection(name, path)
    }
}

const fn rules(
    name: &'static str,
    position: &'static [(&'static str, &'static str)],
) -> Collection {
    rulebase(name, SECURITY_RULES, position)
        .sets(RULE_SETS)
        .refs(RULE_REFS)
        .movable()
        .content("action")
}

// Item 19: reasons a collection is exported and compared but never written.
/// Seen live on 2026-12-24 for the shared infrastructure settings: `PUT
/// <path>` takes `infrastructure_subnet`, `infra_bgp_as`, and the two
/// connector block lists under hyphenated names (the listed underscore
/// names are refused) and answers the whole object. A changed
/// `infra_bgp_as` was stored and restored. The other listed keys are the
/// server's (addresses it assigns, the API key, the notification URL,
/// which is refused unless it is a non-empty text).
const INFRASTRUCTURE_SENDS: &[(&str, &str)] = &[
    ("infrastructure_subnet", "infrastructure_subnet"),
    ("infra_bgp_as", "infra_bgp_as"),
    ("connector_connector_blocks", "connector-connector-blocks"),
    (
        "connector_application_blocks",
        "connector-application-blocks",
    ),
    (
        "connector_connector_blocks_v6",
        "connector-connector-blocks-v6",
    ),
    (
        "connector_application_blocks_v6",
        "connector-application-blocks-v6",
    ),
];
/// Seen live on 2026-12-24: `PUT <path>` with the listed object and
/// another `allocated_bandwidth` answers 200 with the object and the
/// listing shows the change; a `POST` under the name of an allocation that
/// exists is refused. The delete (a query with the name and the SPN names,
/// spec only) was never sent.
/// The mobile user infrastructure settings: one entry that the tenant has
/// once Mobile Users is set up. Seen live on 2026-12-24: `PUT
/// <path>?folder=Mobile Users` with the listed entry without `id` and
/// `folder` answers 200 with the stored object.
const ONE_PER_TENANT: &str =
    "a tenant has one such entry, which exists once Mobile Users is set up, so it is only updated";
const REMOTE_NETWORKS: &[&str] = &["Remote Networks"];
const SERVICE_CONNECTIONS: &[&str] = &["Service Connections"];
const MOBILE_USERS: &[&str] = &["Mobile Users"];
const PRISMA_ACCESS: &[&str] = &["Shared"];
const ROOT: &[&str] = &["All"];

const COOKIE_CERT_REFS: &[Reference] = &[
    to(
        "authentication_override.cookie_encrypt_decrypt_cert",
        &["certificates"],
    ),
    to(
        "authentication_override.accept_cookie.cookie_encrypt_decrypt_cert",
        &["certificates"],
    ),
];
const FORWARDING_PROFILE_REFS: &[Reference] = &[
    to(
        "type.pac_file.forwarding_rules.user_locations",
        &["forwarding-profile-user-locations"],
    ),
    to(
        "type.pac_file.forwarding_rules.destinations",
        &["forwarding-profile-destinations"],
    ),
    to(
        "type.pac_file.forwarding_rules.connectivity",
        &["forwarding-profile-regional-and-custom-proxies"],
    ),
    to(
        "type.global_protect_proxy.forwarding_rules.user_locations",
        &["forwarding-profile-user-locations"],
    ),
    to(
        "type.global_protect_proxy.forwarding_rules.destinations",
        &["forwarding-profile-destinations"],
    ),
    to(
        "type.global_protect_proxy.forwarding_rules.connectivity",
        &["forwarding-profile-regional-and-custom-proxies"],
    ),
    to(
        "type.ztna_agent.forwarding_rules.user_locations",
        &["forwarding-profile-user-locations"],
    ),
    to(
        "type.ztna_agent.forwarding_rules.source_applications",
        &["forwarding-profile-source-applications"],
    ),
    to(
        "type.ztna_agent.forwarding_rules.destinations",
        &["forwarding-profile-destinations"],
    ),
    to(
        "type.ztna_agent.forwarding_rules.connectivity",
        &["forwarding-profile-regional-and-custom-proxies"],
    ),
];
const NTP_KEYS: &[&str] = &[
    "services.ntp_servers.primary_ntp_server.authentication_type.symmetric_key.algorithm.md5.authentication_key",
    "services.ntp_servers.primary_ntp_server.authentication_type.symmetric_key.algorithm.sha1.authentication_key",
    "services.ntp_servers.secondary_ntp_server.authentication_type.symmetric_key.algorithm.md5.authentication_key",
    "services.ntp_servers.secondary_ntp_server.authentication_type.symmetric_key.algorithm.sha1.authentication_key",
    "services.secure_proxy_password",
];

/// The app settings of an agent profile are name and value pairs. The value
/// of every entry is hidden, except for the two names the spec defines,
/// which are plain modes (`connect-method` and `tunnel-mtu`). Whether the
/// API returns a passcode under another name was not seen, so every other
/// entry counts as a secret.
const APP_SETTINGS: &str = "gp_app_config.config.value@!connect-method,tunnel-mtu";

/// A device setting: every folder defines at most one object, which has an
/// `id` and no `name`, and the listing is a bare array (HTTP 500 when
/// `limit` and `offset` are sent, seen live).
const fn device_setting(name: &'static str, path: &'static str) -> Collection {
    collection(name, path)
        .bare()
        .single()
        .by_listed_folder_name()
}

/// A collection of the mobile-agent API, which exists in the folder
/// `Mobile Users` only and takes the folder as a query parameter.
const fn mobile_agent(name: &'static str, path: &'static str) -> Collection {
    collection(name, path)
        .bound_to(MOBILE_USERS)
        .folder_in(FolderIn::Query)
}

/// Config collections exported per snapshot, in dependency order (objects
/// before the profiles, groups, and policies that reference them). Every
/// entry is listed with `folder`, `limit`, and `offset`, answers
/// `{data, limit, offset, total}`, and identifies its objects by `name`.
/// Security rules are split by `position` because the API lists the pre and
/// post rulebases separately, and both are `ordered`: a rulebase is
/// evaluated top to bottom. "Config paths" in CLAUDE.md accounts for every
/// path of the spec, also the ones that are not here.
pub const EXPORT_PATHS: &[Collection] = &[
    collection("addresses", "/config/objects/v1/addresses"),
    collection("address-groups", "/config/objects/v1/address-groups")
        .refs(&[to("static", &["addresses", "address-groups"])]),
    collection("services", "/config/objects/v1/services"),
    collection("service-groups", "/config/objects/v1/service-groups")
        .refs(&[to("members", SERVICE_KINDS)]),
    collection("tags", "/config/objects/v1/tags"),
    // Every folder lists the 568 predefined regions, 250 of them twice.
    collection("regions", "/config/objects/v1/regions").without_predefined(),
    collection("schedules", "/config/objects/v1/schedules"),
    collection("certificates", "/config/identity/v1/certificates")
        .secrets(&["private_key", "passphrase"])
        .keyed(CERTIFICATE_KEYS),
    collection(
        "certificate-profiles",
        "/config/identity/v1/certificate-profiles",
    )
    .refs(&[to("ca_certificates.name", &["certificates"])]),
    collection(
        "application-filters",
        "/config/objects/v1/application-filters",
    ),
    collection(
        "application-groups",
        "/config/objects/v1/application-groups",
    )
    .refs(&[to("members", APPLICATION_KINDS)]),
    collection(
        "external-dynamic-lists",
        "/config/objects/v1/external-dynamic-lists",
    )
    .secrets(EDL_SECRETS)
    .refs(&[
        to("type.domain.certificate_profile", &["certificate-profiles"]),
        to("type.imei.certificate_profile", &["certificate-profiles"]),
        to("type.imsi.certificate_profile", &["certificate-profiles"]),
        to("type.ip.certificate_profile", &["certificate-profiles"]),
        to("type.url.certificate_profile", &["certificate-profiles"]),
    ]),
    collection("url-categories", "/config/security/v1/url-categories"),
    collection("hip-objects", "/config/objects/v1/hip-objects"),
    collection("hip-profiles", "/config/objects/v1/hip-profiles"),
    collection(
        "dynamic-user-groups",
        "/config/objects/v1/dynamic-user-groups",
    ),
    collection(
        "syslog-server-profiles",
        "/config/objects/v1/syslog-server-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "http-server-profiles",
        "/config/objects/v1/http-server-profiles",
    )
    .secrets(&[
        "format.*.headers.value",
        "format.*.params.value",
        "format.*.url_format",
    ])
    .refs(&[to("server.certificate_profile", &["certificate-profiles"])])
    .by_listed_folder_name(),
    collection(
        "log-forwarding-profiles",
        "/config/objects/v1/log-forwarding-profiles",
    )
    .refs(&[
        to("match_list.send_syslog", &["syslog-server-profiles"]),
        to("match_list.send_http", &["http-server-profiles"]),
    ])
    .by_listed_folder_name(),
    collection("config-match-list", "/config/network/v1/config-match-list")
        .refs(LOG_MATCH_REFS)
        .by_listed_folder_name(),
    collection(
        "globalprotect-match-list",
        "/config/network/v1/globalprotect-match-list",
    )
    .refs(LOG_MATCH_REFS)
    .by_listed_folder_name(),
    collection(
        "hipmatch-match-list",
        "/config/network/v1/hipmatch-match-list",
    )
    .refs(LOG_MATCH_REFS)
    .by_listed_folder_name(),
    collection("iptag-match-list", "/config/network/v1/iptag-match-list")
        .refs(LOG_MATCH_REFS)
        .by_listed_folder_name(),
    collection("system-match-list", "/config/network/v1/system-match-list")
        .refs(LOG_MATCH_REFS)
        .by_listed_folder_name(),
    collection("userid-match-list", "/config/network/v1/userid-match-list")
        .refs(LOG_MATCH_REFS)
        .by_listed_folder_name(),
    collection("ocsp-responders", "/config/identity/v1/ocsp-responders"),
    collection("scep-profiles", "/config/identity/v1/scep-profiles")
        .secrets(&["scep_challenge.fixed", "scep_challenge.dynamic.password"]),
    collection(
        "tls-service-profiles",
        "/config/identity/v1/tls-service-profiles",
    )
    .refs(&[to("certificate", &["certificates"])]),
    collection(
        "kerberos-server-profiles",
        "/config/identity/v1/kerberos-server-profiles",
    ),
    collection(
        "ldap-server-profiles",
        "/config/identity/v1/ldap-server-profiles",
    )
    .secrets(&["bind_password"]),
    collection(
        "radius-server-profiles",
        "/config/identity/v1/radius-server-profiles",
    )
    .secrets(&["server.secret"]),
    collection(
        "saml-server-profiles",
        "/config/identity/v1/saml-server-profiles",
    )
    .refs(&[to("certificate", &["certificates"])]),
    collection(
        "tacacs-server-profiles",
        "/config/identity/v1/tacacs-server-profiles",
    )
    .secrets(&["server.secret"]),
    collection("mfa-servers", "/config/identity/v1/mfa-servers")
        .secrets(&[
            "mfa_vendor_type.duo_security_v2.duo_integration_key",
            "mfa_vendor_type.duo_security_v2.duo_secret_key",
            "mfa_vendor_type.okta_adaptive_v1.okta_token",
            "mfa_vendor_type.ping_identity_v1.ping_token",
            "mfa_vendor_type.ping_identity_v1.ping_use_base64_key",
            "mfa_vendor_type.rsa_securid_access_v1.rsa_accesskey",
        ])
        .refs(&[to("mfa_cert_profile", &["certificate-profiles"])]),
    collection("local-users", "/config/identity/v1/local-users")
        .secrets(&["password"])
        .secrets_by_id(&["password"])
        .new_secret("password"),
    collection("local-user-groups", "/config/identity/v1/local-user-groups")
        .refs(&[to("user", &["local-users"])]),
    collection(
        "authentication-profiles",
        "/config/identity/v1/authentication-profiles",
    )
    .secrets(&["single_sign_on.kerberos_keytab"])
    .refs(AUTH_PROFILE_REFS),
    collection(
        "authentication-sequences",
        "/config/identity/v1/authentication-sequences",
    )
    .refs(&[to("authentication_profiles", &["authentication-profiles"])]),
    collection(
        "interface-management-profiles",
        "/config/network/v1/interface-management-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "zone-protection-profiles",
        "/config/network/v1/zone-protection-profiles",
    ),
    collection("lldp-profiles", "/config/network/v1/lldp-profiles").by_listed_folder_name(),
    collection("link-tags", "/config/network/v1/link-tags").by_listed_folder_name(),
    collection(
        "ethernet-interfaces",
        "/config/network/v1/ethernet-interfaces",
    )
    .secrets(&[
        "layer3.pppoe.password",
        "layer3.ddns_config.ddns_vendor_config",
    ])
    .refs(&[
        to(
            "layer3.interface_management_profile",
            &["interface-management-profiles"],
        ),
        // Seen live on 2026-12-16: the create of a member port is refused
        // while the aggregate interface it names does not exist. The
        // aggregate interfaces rank after this collection, and the import
        // planner orders the two writes by the reference.
        to("aggregate_group", &["aggregate-interfaces"]),
    ])
    .unique_in_line(PORT)
    .by_listed_folder_name(),
    collection(
        "aggregate-interfaces",
        "/config/network/v1/aggregate-interfaces",
    )
    .secrets(&["layer3.ddns_config.ddns_vendor_config"])
    .unique_in_line(PORT)
    .by_listed_folder_name(),
    collection(
        "layer2-subinterfaces",
        "/config/network/v1/layer2-subinterfaces",
    )
    .refs(&[to("parent_interface", PARENT_INTERFACES)])
    .by_listed_folder_name(),
    collection(
        "layer3-subinterfaces",
        "/config/network/v1/layer3-subinterfaces",
    )
    .secrets(&["ddns_config.ddns_vendor_config"])
    .refs(&[to("parent_interface", PARENT_INTERFACES)])
    .by_listed_folder_name(),
    collection("vlan-interfaces", "/config/network/v1/vlan-interfaces")
        .secrets(&["ddns_config.ddns_vendor_config"])
        .unique_in_line(PORT)
        .by_listed_folder_name(),
    collection(
        "loopback-interfaces",
        "/config/network/v1/loopback-interfaces",
    )
    .unique_in_line(PORT)
    .by_listed_folder_name(),
    collection("tunnel-interfaces", "/config/network/v1/tunnel-interfaces")
        .unique_in_line(PORT)
        .by_listed_folder_name(),
    collection("dhcp-interfaces", "/config/network/v1/dhcp-interfaces")
        .refs(&[to("name", ANY_INTERFACE)])
        .by_listed_folder_name(),
    collection("zones", "/config/network/v1/zones")
        .refs(&[
            to(
                "network.zone_protection_profile",
                &["zone-protection-profiles"],
            ),
            to("network.log_setting", &["log-forwarding-profiles"]),
            to("network.layer3", ANY_INTERFACE),
            to("network.layer2", ANY_INTERFACE),
            to("network.virtual_wire", ANY_INTERFACE),
            to("network.tap", ANY_INTERFACE),
        ])
        .by_listed_folder_name(),
    collection(
        "ike-crypto-profiles",
        "/config/network/v1/ike-crypto-profiles",
    ),
    collection(
        "ipsec-crypto-profiles",
        "/config/network/v1/ipsec-crypto-profiles",
    ),
    collection("ike-gateways", "/config/network/v1/ike-gateways")
        .secrets(&[
            "authentication.pre_shared_key.key",
            "protocol.ikev2.pq_ppk.keys.key",
        ])
        .refs(&[
            to(
                "protocol.ikev1.ike_crypto_profile",
                &["ike-crypto-profiles"],
            ),
            to(
                "protocol.ikev2.ike_crypto_profile",
                &["ike-crypto-profiles"],
            ),
            to(
                "authentication.certificate.certificate_profile",
                &["certificate-profiles"],
            ),
            to("local_address.interface", ANY_INTERFACE),
        ]),
    collection("ipsec-tunnels", "/config/network/v1/ipsec-tunnels").refs(&[
        to("auto_key.ike_gateway.name", &["ike-gateways"]),
        to("auto_key.ipsec_crypto_profile", &["ipsec-crypto-profiles"]),
        to("tunnel_interface", &["tunnel-interfaces"]),
    ]),
    collection("gre-tunnels", "/config/network/v1/gre-tunnels")
        .refs(&[
            to("tunnel_interface", &["tunnel-interfaces"]),
            to("local_address.interface", ANY_INTERFACE),
        ])
        .by_listed_folder_name(),
    collection("dns-proxies", "/config/network/v1/dns-proxies")
        .refs(&[to("interface", ANY_INTERFACE)])
        .by_listed_folder_name(),
    collection("qos-profiles", "/config/network/v1/qos-profiles"),
    collection(
        "network_packet_broker_profiles",
        "/config/network/v1/network_packet_broker_profiles",
    )
    .by_listed_folder_name(),
    collection("bgp-auth-profiles", "/config/network/v1/bgp-auth-profiles")
        .secrets(&["secret"])
        .by_listed_folder_name(),
    collection(
        "bgp-address-family-profiles",
        "/config/network/v1/bgp-address-family-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "route-community-lists",
        "/config/network/v1/route-community-lists",
    )
    .by_listed_folder_name(),
    collection(
        "route-path-access-lists",
        "/config/network/v1/route-path-access-lists",
    )
    .by_listed_folder_name(),
    collection("bgp-route-maps", "/config/network/v1/bgp-route-maps").by_listed_folder_name(),
    collection(
        "bgp-route-map-redistributions",
        "/config/network/v1/bgp-route-map-redistributions",
    )
    .by_listed_folder_name(),
    collection(
        "bgp-filtering-profiles",
        "/config/network/v1/bgp-filtering-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "bgp-redistribution-profiles",
        "/config/network/v1/bgp-redistribution-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "ospf-auth-profiles",
        "/config/network/v1/ospf-auth-profiles",
    )
    .secrets(&["password", "md5.key"])
    .by_listed_folder_name(),
    collection("logical-routers", "/config/network/v1/logical-routers")
        .secrets(OSPFV3_KEYS)
        .refs(&[
            later(
                "vrf.routing_table.ip.static_route.nexthop.next_lr",
                &["logical-routers"],
            ),
            later(
                "vrf.routing_table.ipv6.static_route.nexthop.next_lr",
                &["logical-routers"],
            ),
            later(
                "vrf.routing_table.ip.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            later(
                "vrf.routing_table.ipv6.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            to("vrf.interface", ANY_INTERFACE),
            to("vrf.routing_table.ip.static_route.interface", ANY_INTERFACE),
            to(
                "vrf.routing_table.ipv6.static_route.interface",
                ANY_INTERFACE,
            ),
            to("vrf.ospf.area.interface.name", ANY_INTERFACE),
            to("vrf.rip.interface.name", ANY_INTERFACE),
            to(
                "vrf.bgp.peer_group.peer.local_address.interface",
                ANY_INTERFACE,
            ),
            to(
                "vrf.ecmp.algorithm.weighted_round_robin.interface.name",
                ANY_INTERFACE,
            ),
            to("vrf.multicast.static_route.interface", ANY_INTERFACE),
        ])
        .by_listed_folder_name(),
    collection("virtual-routers", "/config/network/v1/virtual-routers")
        .secrets(VIRTUAL_ROUTER_SECRETS)
        .refs(&[
            later(
                "routing_table.ip.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            later(
                "routing_table.ipv6.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            to("interface", ANY_INTERFACE),
            to("routing_table.ip.static_route.interface", ANY_INTERFACE),
            to("routing_table.ipv6.static_route.interface", ANY_INTERFACE),
            to("protocol.ospf.area.interface.name", ANY_INTERFACE),
            to("protocol.ospfv3.area.interface.name", ANY_INTERFACE),
            to("protocol.rip.interface.name", ANY_INTERFACE),
            to(
                "protocol.bgp.peer_group.peer.local_address.interface",
                ANY_INTERFACE,
            ),
            to(
                "ecmp.algorithm.weighted_round_robin.interface.name",
                ANY_INTERFACE,
            ),
            to("multicast.interface_group.interface", ANY_INTERFACE),
        ])
        .by_listed_folder_name(),
    collection(
        "sdwan-path-quality-profiles",
        "/config/network/v1/sdwan-path-quality-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "sdwan-saas-quality-profiles",
        "/config/network/v1/sdwan-saas-quality-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "sdwan-error-correction-profiles",
        "/config/network/v1/sdwan-error-correction-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "sdwan-traffic-distribution-profiles",
        "/config/network/v1/sdwan-traffic-distribution-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "anti-spyware-profiles",
        "/config/security/v1/anti-spyware-profiles",
    ),
    collection(
        "vulnerability-protection-profiles",
        "/config/security/v1/vulnerability-protection-profiles",
    ),
    collection(
        "wildfire-anti-virus-profiles",
        "/config/security/v1/wildfire-anti-virus-profiles",
    ),
    collection(
        "dns-security-profiles",
        "/config/security/v1/dns-security-profiles",
    ),
    collection(
        "file-blocking-profiles",
        "/config/security/v1/file-blocking-profiles",
    ),
    collection(
        "url-access-profiles",
        "/config/security/v1/url-access-profiles",
    )
    .refs(URL_ACCESS_REFS),
    collection("data-objects", "/config/security/v1/data-objects").by_listed_folder_name(),
    collection(
        "data-filtering-profiles",
        "/config/security/v1/data-filtering-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "decryption-profiles",
        "/config/security/v1/decryption-profiles",
    ),
    collection(
        "dos-protection-profiles",
        "/config/security/v1/dos-protection-profiles",
    ),
    collection(
        "http-header-profiles",
        "/config/security/v1/http-header-profiles",
    ),
    collection(
        "decryption-exclusions",
        "/config/security/v1/decryption-exclusions",
    ),
    collection("profile-groups", "/config/security/v1/profile-groups").refs(PROFILE_GROUP_REFS),
    // Item 19: three more collections of the standard shape.
    collection(
        "advanced-device-objects",
        "/config/objects/v1/advanced-device-objects",
    )
    .by_listed_folder_name(),
    collection("application-tags", "/config/objects/v1/application-tags")
        .by_listed_folder_name()
        .refs(&[to("tags", &["tags"])]),
    collection(
        "saas-tenant-restrictions",
        "/config/security/v1/saas-tenant-restrictions",
    )
    .by_listed_folder_name()
    .refs(&[to("saas_edl", &["external-dynamic-lists"])])
    // Seen live on 2026-12-24: `POST` with the folder in the body creates
    // one (201 with its id), `PUT <path>` with the folder and the name in
    // the body replaces the one of that name (a key left out is gone; 404
    // without the folder or for a name the folder lacks), `PUT <path>/<id>`
    // answers 404, `DELETE <path>/<id>` deletes it, and a delete by name
    // answers 404.
    .by_name()
    .folder_in(FolderIn::Body)
    .deleted_by_id(),
    // Item 20. A variable is named like `$name`, and any string value of
    // another object can be that name (`import.rs` follows it). `used_in`
    // is computed by the server (and stays empty for a variable an address
    // uses, seen live); the spec marks `overridden` read-only.
    collection("variables", "/config/setup/v1/variables").strip(&["used_in", "overridden"]),
    rules("security-rules", PRE),
    rules("security-rules-post", POST),
    // The other rulebases (item 18). The first four have a working
    // `:move`; the rest keep the order their rules were created in.
    rulebase("decryption-rules", DECRYPTION_RULES, PRE)
        .content("action")
        .refs(DECRYPTION_RULE_REFS)
        .movable(),
    rulebase("decryption-rules-post", DECRYPTION_RULES, POST)
        .content("action")
        .refs(DECRYPTION_RULE_REFS)
        .movable(),
    rulebase("authentication-rules", AUTHENTICATION_RULES, PRE)
        .content("source")
        .refs(AUTHENTICATION_RULE_REFS)
        .movable(),
    rulebase("authentication-rules-post", AUTHENTICATION_RULES, POST)
        .content("source")
        .refs(AUTHENTICATION_RULE_REFS)
        .movable(),
    rulebase("app-override-rules", APP_OVERRIDE_RULES, PRE)
        .refs(APP_OVERRIDE_RULE_REFS)
        .movable(),
    rulebase("app-override-rules-post", APP_OVERRIDE_RULES, POST)
        .refs(APP_OVERRIDE_RULE_REFS)
        .movable(),
    rulebase("qos-policy-rules", QOS_RULES, PRE)
        .content("action")
        .refs(QOS_RULE_REFS)
        .movable(),
    rulebase("qos-policy-rules-post", QOS_RULES, POST)
        .content("action")
        .refs(QOS_RULE_REFS)
        .movable(),
    rulebase("nat-rules", NAT_RULES, PRE)
        .content("service")
        .refs(NAT_RULE_REFS)
        .by_listed_folder_name(),
    rulebase("nat-rules-post", NAT_RULES, POST)
        .content("service")
        .refs(NAT_RULE_REFS)
        .by_listed_folder_name(),
    rulebase("pbf-rules", PBF_RULES, PRE).refs(PBF_RULE_REFS),
    rulebase("pbf-rules-post", PBF_RULES, POST).refs(PBF_RULE_REFS),
    rulebase("dos-protection-rules", DOS_RULES, PRE)
        .content("protection")
        .refs(DOS_RULE_REFS),
    rulebase("dos-protection-rules-post", DOS_RULES, POST)
        .content("protection")
        .refs(DOS_RULE_REFS),
    rulebase("sdwan-rules", SDWAN_RULES, PRE)
        .content("action")
        .refs(SDWAN_RULE_REFS)
        .by_listed_folder_name(),
    rulebase("sdwan-rules-post", SDWAN_RULES, POST)
        .content("action")
        .refs(SDWAN_RULE_REFS)
        .by_listed_folder_name(),
    rulebase("network_packet_broker_rules", PACKET_BROKER_RULES, PRE)
        .refs(PACKET_BROKER_RULE_REFS)
        .by_listed_folder_name(),
    rulebase(
        "network_packet_broker_rules-post",
        PACKET_BROKER_RULES,
        POST,
    )
    .refs(PACKET_BROKER_RULE_REFS)
    .by_listed_folder_name(),
];

/// The collections whose shape differs from the one `EXPORT_PATHS` holds
/// (roadmap item 19), read by default like those. Each differs in what its
/// entry says: the answer is a bare array or one object (`answer`), the
/// objects have no `name` (`identity`), a write names its object in
/// another way (`address`, `folder_in`), or only some folders have the
/// collection (`bound_to`). They rank after `EXPORT_PATHS`, and among
/// themselves in dependency order.
pub const SHAPED_PATHS: &[Collection] = &[
    collection(
        "route-access-lists",
        "/config/network/v1/route-access-lists",
    )
    .bare()
    .by_listed_folder_name(),
    collection(
        "route-prefix-lists",
        "/config/network/v1/route-prefix-lists",
    )
    .bare()
    .by_listed_folder_name(),
    collection(
        "authentication-portals",
        "/config/identity/v1/authentication-portals",
    )
    .single()
    .refs(&[
        to(
            "authentication_profile",
            &["authentication-profiles", "authentication-sequences"],
        ),
        to("certificate_profile", &["certificate-profiles"]),
        to("tls_service_profile", &["tls-service-profiles"]),
    ]),
    collection(
        "anti-spyware-signatures",
        "/config/security/v1/anti-spyware-signatures",
    )
    .keyed_by("threat_id"),
    collection(
        "ssl-decryption-settings",
        "/config/security/v1/ssl-decryption-settings",
    )
    .single()
    .by_listed_folder_name()
    // The listing repeats here the decryption exclusions the folder lists
    // (seen live on 2026-12-28: the same names in five folders), which
    // are a collection of their own. A request does not store the list
    // (item 72), and a create that carried it made the tenant list
    // exclusions in that folder that no later plan settles (item 70).
    .strip(&["ssl_decrypt.ssl_exclude_cert"])
    .refs(&[
        to(
            "ssl_decrypt.forward_trust_certificate.rsa",
            &["certificates"],
        ),
        to(
            "ssl_decrypt.forward_trust_certificate.ecdsa",
            &["certificates"],
        ),
        to(
            "ssl_decrypt.forward_untrust_certificate.rsa",
            &["certificates"],
        ),
        to(
            "ssl_decrypt.forward_untrust_certificate.ecdsa",
            &["certificates"],
        ),
    ])
    .by_folder(),
    collection(
        "url-admin-override",
        "/config/security/v1/url-admin-override",
    )
    .single()
    .by_listed_folder_name()
    .secrets(&["password"])
    .refs(&[to("ssl_tls_service_profile", &["tls-service-profiles"])])
    // Seen live on 2026-12-24: `POST` with the folder, a password, and a
    // mode creates the settings (201; the password comes back in the
    // stored form, with an id), a second `POST` answers "Object already
    // exists", `PUT <path>` and `PUT <path>/<id>` answer 403, and `DELETE
    // <path>/<id>` deletes them.
    .recreated(),
    device_setting(
        "authentication-settings",
        "/config/device/v1/authentication-settings",
    )
    .refs(&[
        to(
            "authentication.authentication_profile",
            &["authentication-profiles", "authentication-sequences"],
        ),
        to(
            "authentication.certificate_profile",
            &["certificate-profiles"],
        ),
    ]),
    device_setting("autoscale", "/config/device/v1/autoscale")
        .secrets(&["azure_advanced_metrics.instrumentation_key"])
        .by_folder(),
    device_setting(
        "content-id-settings",
        "/config/device/v1/content-id-settings",
    ),
    device_setting(
        "device-redistribution-collector",
        "/config/device/v1/device-redistribution-collector",
    ),
    device_setting("general-settings", "/config/device/v1/general-settings").refs(&[to(
        "general.ssl_tls_service_profile",
        &["tls-service-profiles"],
    )]),
    device_setting(
        "management-interface",
        "/config/device/v1/management-interface",
    ),
    device_setting(
        "motd-banner-settings",
        "/config/device/v1/motd-banner-settings",
    ),
    device_setting("service-route", "/config/device/v1/service-route").refs(&[
        to("route.service.source.interface", ANY_INTERFACE),
        to("route.service.source_v6.interface", ANY_INTERFACE),
        to("route.destination.source.interface", ANY_INTERFACE),
    ]),
    device_setting("service-settings", "/config/device/v1/service-settings").secrets(NTP_KEYS),
    device_setting("session-settings", "/config/device/v1/session-settings"),
    device_setting("session-timeouts", "/config/device/v1/session-timeouts"),
    device_setting("tcp-settings", "/config/device/v1/tcp-settings"),
    device_setting("update-schedule", "/config/device/v1/update-schedule"),
    device_setting("vpn-settings", "/config/device/v1/vpn-settings"),
    collection(
        "device-context-segments",
        "/config/objects/v1/device-context-segments",
    )
    .by_listed_folder_name()
    // Listed by folder with inheritance (seen live); `location` is the
    // folder again and `type` says that it is one.
    .strip(FOLDER_ECHO_KEYS)
    .everywhere_since((0, 4)),
    collection(
        "device-context-segment-association",
        "/config/device/v1/device-context-segment-association",
    )
    .by_listed_folder_name()
    // Listed by folder with inheritance (seen live); `location` is the
    // folder again and `type` says that it is one.
    .strip(FOLDER_ECHO_KEYS)
    .everywhere_since((0, 4)),
    collection("auto-vpn-clusters", "/config/network/v1/auto-vpn-clusters")
        .bound_to(ROOT)
        .folder_in(FolderIn::Nowhere)
        .refs(&[
            to("branches.logical_router", &["logical-routers"]),
            to("gateways.logical_router", &["logical-routers"]),
            to(
                "branches.bgp_redistribution_profile",
                &["bgp-redistribution-profiles"],
            ),
            to(
                "gateways.bgp_redistribution_profile",
                &["bgp-redistribution-profiles"],
            ),
        ]),
    collection("auto-vpn-settings", "/config/network/v1/auto-vpn-settings")
        .object()
        .bound_to(ROOT),
    collection(
        "shared-infrastructure-settings",
        "/config/deployment/v1/shared-infrastructure-settings",
    )
    .object()
    .bound_to(PRISMA_ACCESS)
    .secrets(&["api_key", "egress_ip_notification_url"])
    .only_sends(INFRASTRUCTURE_SENDS),
    collection(
        "internal-dns-servers",
        "/config/deployment/v1/internal-dns-servers",
    )
    .bound_to(PRISMA_ACCESS)
    .folder_in(FolderIn::Nowhere),
    collection(
        "bandwidth-allocations",
        "/config/deployment/v1/bandwidth-allocations",
    )
    .bound_to(REMOTE_NETWORKS)
    .refs(&[to("qos.profile", &["qos-profiles"])])
    .by_name()
    .folder_in(FolderIn::Nowhere)
    // Seen live on 2026-12-24: an update without `spn_name_list` answers
    // HTTP 400 (`spn_name_list is required when update by region`). The
    // names are the server's, so an update sends the tenant's list.
    // A delete names them too (seen live on 2026-12-25).
    .server_kept(&["spn_name_list"])
    .takes_capacity(),
    collection("remote-networks", "/config/deployment/v1/remote-networks")
        .bound_to(REMOTE_NETWORKS)
        .strip(&["details"])
        .secrets(&[
            "protocol.bgp.secret",
            "protocol.bgp_peer.secret",
            "ecmp_tunnels.protocol.bgp.secret",
        ])
        .refs(&[
            to("ipsec_tunnel", &["ipsec-tunnels"]),
            to("secondary_ipsec_tunnel", &["ipsec-tunnels"]),
            to("ecmp_tunnels.ipsec_tunnel", &["ipsec-tunnels"]),
        ]),
    collection("sites", "/config/deployment/v1/sites")
        .bound_to(REMOTE_NETWORKS)
        .strip(&["members.id"])
        .folder_in(FolderIn::Nowhere)
        .refs(&[
            to("members.remote_network", &["remote-networks"]),
            to("qos.profile", &["qos-profiles"]),
        ]),
    collection(
        "service-connections",
        "/config/deployment/v1/service-connections",
    )
    .bound_to(SERVICE_CONNECTIONS)
    .folder_in(FolderIn::Nowhere)
    .secrets(&["bgp_peer.secret", "protocol.bgp.secret"])
    .refs(&[
        to("ipsec_tunnel", &["ipsec-tunnels"]),
        to("secondary_ipsec_tunnel", &["ipsec-tunnels"]),
        to("qos.qos_profile", &["qos-profiles"]),
        peer("backup_SC", &["service-connections"]),
    ]),
    collection(
        "service-connection-groups",
        "/config/deployment/v1/service-connection-groups",
    )
    .bound_to(SERVICE_CONNECTIONS)
    .folder_in(FolderIn::Nowhere)
    .refs(&[to("target", &["service-connections"])]),
    collection(
        "traffic-steering-rules",
        "/config/deployment/v1/traffic-steering-rules",
    )
    .bound_to(SERVICE_CONNECTIONS)
    .folder_in(FolderIn::Query)
    .in_order()
    .refs(&[
        to("source", ADDRESS_KINDS),
        to("destination", ADDRESS_KINDS),
        to("service", SERVICE_KINDS),
        to("category", CATEGORY_KINDS),
        to("action.forward.target", &["service-connection-groups"]),
    ]),
    collection("bgp-routing", "/config/deployment/v1/bgp-routing")
        .object()
        .bound_to(SERVICE_CONNECTIONS)
        .unsent_when_empty(&["outbound_routes_for_services"]),
    Collection {
        answer: Answer::Bare,
        ..mobile_agent(
            "mobile-agent-infrastructure-settings",
            "/config/mobile-agent/v1/infrastructure-settings",
        )
    }
    .refs(&[to(
        "portal_hostname.custom_domain.ssl_tls_service_profile",
        &["tls-service-profiles"],
    )])
    .by_name()
    // The name is the tenant's portal host name, so the entries of two
    // tenants are one, and an update leaves the tenant's portal as it is.
    .one_entry()
    .server_kept(&["portal_hostname"])
    .no_create(ONE_PER_TENANT)
    .no_delete(ONE_PER_TENANT),
    mobile_agent(
        "mobile-agent-locations",
        "/config/mobile-agent/v1/locations",
    )
    .object()
    // Seen live on 2026-12-25: a tenant whose mobile users are not set up
    // answers HTTP 500 `An internal server error occurred` here, while its
    // other mobile-agent listings answer.
    .unset_answers(&[500])
    .folder_in(FolderIn::Query),
    mobile_agent(
        "mobile-agent-global-settings",
        "/config/mobile-agent/v1/global-settings",
    )
    .object(),
    mobile_agent(
        "mobile-agent-authentication-settings",
        "/config/mobile-agent/v1/authentication-settings",
    )
    .by_name()
    .in_order()
    .named_by_server()
    .refs(&[to(
        "authentication_profile",
        &["authentication-profiles", "authentication-sequences"],
    )]),
    Collection {
        unsent_words: &[("os", "any")],
        sent_entries: Some((
            "gp_app_config.config",
            &["connect-method", "tunnel-mtu"],
            "app settings",
        )),
        ..mobile_agent("agent-profiles", "/config/mobile-agent/v1/agent-profiles")
    }
    .no_update(AGENT_PROFILE_NO_UPDATE)
    .by_name()
    .in_order()
    .secrets(&[
        "agent_ui.passcode",
        "agent_ui.uninstall_password",
        APP_SETTINGS,
    ])
    .refs(COOKIE_CERT_REFS),
    mobile_agent("tunnel-profiles", "/config/mobile-agent/v1/tunnel-profiles")
        .by_name()
        .in_order()
        .refs(COOKIE_CERT_REFS),
    mobile_agent(
        "forwarding-profile-destinations",
        "/config/mobile-agent/v1/forwarding-profile-destinations",
    ),
    mobile_agent(
        "forwarding-profile-source-applications",
        "/config/mobile-agent/v1/forwarding-profile-source-applications",
    ),
    mobile_agent(
        "forwarding-profile-user-locations",
        "/config/mobile-agent/v1/forwarding-profile-user-locations",
    ),
    mobile_agent(
        "forwarding-profile-regional-and-custom-proxies",
        "/config/mobile-agent/v1/forwarding-profile-regional-and-custom-proxies",
    ),
    mobile_agent(
        "forwarding-profiles",
        "/config/mobile-agent/v1/forwarding-profiles",
    )
    .refs(FORWARDING_PROFILE_REFS),
    // High availability of firewalls and the steering rules of a
    // VM-Series firewall (`device-settings.yaml` as of 2026-12-22; the
    // lab tenant listed the group and monitoring profiles and the
    // templates as empty paged lists on 2026-12-28 and answered the other
    // two paths with HTTP 404). They have the standard shape and sit here
    // so that no older rank changes. `ha-pairs` is not read: a pair names
    // its two firewalls.
    collection(
        "ha-interface-profiles",
        "/config/device/v1/ha-interface-profiles",
    )
    .by_listed_folder_name()
    .strip(FOLDER_ECHO_KEYS)
    .may_be_unserved(),
    collection("ha-group-profiles", "/config/device/v1/ha-group-profiles")
        .by_listed_folder_name()
        .strip(FOLDER_ECHO_KEYS),
    collection(
        "ha-monitoring-profiles",
        "/config/device/v1/ha-monitoring-profiles",
    )
    .by_listed_folder_name()
    .strip(FOLDER_ECHO_KEYS)
    .refs(HA_MONITORING_REFS),
    collection("ha-templates", "/config/device/v1/ha-templates")
        .by_listed_folder_name()
        .strip(FOLDER_ECHO_KEYS)
        .refs(HA_TEMPLATE_REFS),
    collection("steering-rules", "/config/device/v1/steering-rules")
        .by_listed_folder_name()
        .strip(FOLDER_ECHO_KEYS)
        .may_be_unserved(),
];

/// Collections that are read only when `--collection` names them, because
/// listing one takes minutes. They rank after `SHAPED_PATHS`; the import
/// planner still writes an object before the objects that refer to it.
///
/// `applications`: every folder lists the predefined catalog (11,218
/// entries on the lab tenant, each name twice, about 15 s per page), so the
/// predefined entries are left out and only custom applications are kept.
///
/// `vulnerability-protection-signatures`: every folder lists 25,491
/// predefined entries (26 pages, about two minutes per folder on the lab
/// tenant), which are left out. A custom one is identified by `threat_id`.
/// Why an agent profile is never updated. Seen live on 2026-12-25: the
/// `PUT` refuses the `os: [any]` and the app settings the listing holds,
/// takes a body without them, and then stores the server's defaults for
/// every app setting but the two it was given.
const AGENT_PROFILE_NO_UPDATE: &str = "the API takes back only two of the app settings it lists \
     (connect-method and tunnel-mtu) and resets the others to its defaults, so an update would \
     change settings the snapshot cannot carry; change the profile in the tenant by hand";

pub const ON_REQUEST_PATHS: &[Collection] = &[
    Collection {
        drop_predefined: true,
        page_size: Some(1000),
        ..collection("applications", "/config/objects/v1/applications")
    }
    .folders_only()
    .after_catalog("predefined-snippet"),
    Collection {
        drop_predefined: true,
        page_size: Some(1000),
        ..collection(
            "vulnerability-protection-signatures",
            "/config/security/v1/vulnerability-protection-signatures",
        )
    }
    .keyed_by("threat_id")
    .folders_only(),
];

/// The collections a run without `--collection` reads, in rank order.
pub fn default_collections() -> impl Iterator<Item = &'static Collection> {
    EXPORT_PATHS
        .iter()
        .chain(SHAPED_PATHS)
        .chain(ON_REQUEST_PATHS.iter().filter(|c| c.catalog.is_some()))
}

/// Every collection the tool knows, in rank order.
pub fn all_collections() -> impl Iterator<Item = &'static Collection> {
    EXPORT_PATHS
        .iter()
        .chain(SHAPED_PATHS)
        .chain(ON_REQUEST_PATHS)
}

/// The collection named `name` and its dependency rank.
pub fn collection_named(name: &str) -> Option<(usize, &'static Collection)> {
    all_collections().enumerate().find(|(_, c)| c.name == name)
}

/// True when `collections` holds every collection of `EXPORT_PATHS`. Such
/// a selection counts as a whole one: tenant-level config is read with it.
/// A snapshot from before item 19 holds exactly these, so the shaped
/// collections are not asked for here.
pub fn covers_default(collections: &[&Collection]) -> bool {
    EXPORT_PATHS
        .iter()
        .all(|e| collections.iter().any(|c| c.name == e.name))
}

/// The collections of the default set whose objects can name an object of
/// one of `targets`: the ones with a reference to it, and every collection
/// when `tags` or `variables` is a target, because any object can carry a
/// tag and any value can be the name of a variable. The import
/// reads them so that a delete is checked against every possible referrer.
pub fn referrers_of(targets: &[&Collection]) -> Vec<&'static Collection> {
    let named = |name: &str| targets.iter().any(|t| t.name == name);
    default_collections()
        .filter(|c| {
            named("tags")
                || named("variables")
                || c.refs
                    .iter()
                    .any(|r| r.to.iter().any(|target| named(target)))
        })
        .collect()
}

/// The word that stands for every collection of the default set
/// (`EXPORT_PATHS` and `SHAPED_PATHS`) in a `--collection` list.
pub const DEFAULT_SET: &str = "default";

/// Looks up the collections `names` gives, in rank order. `default` stands
/// for every collection of the default set, so `default` plus the names of
/// `ON_REQUEST_PATHS` selects everything. An empty list selects the default
/// set. An unknown name is an error that shows the name escaped.
pub fn select_collections(names: &[String]) -> Result<Vec<&'static Collection>, String> {
    if names.is_empty() {
        return Ok(default_collections().collect());
    }
    let mut wanted = vec![false; all_collections().count()];
    for name in names {
        if name == DEFAULT_SET {
            for c in default_collections() {
                if let Some((i, _)) = collection_named(c.name) {
                    wanted[i] = true;
                }
            }
            continue;
        }
        match collection_named(name) {
            Some((i, _)) => wanted[i] = true,
            None => {
                return Err(format!(
                    "`{}` is not a collection. `{DEFAULT_SET}` stands for these: {}. Read \
                     only when named: {}",
                    crate::text::printable(name),
                    default_collections()
                        .map(|c| c.name)
                        .collect::<Vec<_>>()
                        .join(", "),
                    ON_REQUEST_PATHS
                        .iter()
                        .filter(|c| c.catalog.is_none())
                        .map(|c| c.name)
                        .collect::<Vec<_>>()
                        .join(", "),
                ));
            }
        }
    }
    Ok(all_collections()
        .zip(wanted)
        .filter_map(|(c, w)| w.then_some(c))
        .collect())
}

/// The collections a snippet is listed and stored as when a pull reads
/// `collections`: every selected collection that exists in a snippet
/// (`Collection::in_snippets`), and the pre rulebase of every rulebase path
/// among them, in rank order. Each is listed with `snippet=<name>`, and a
/// rulebase file keeps the server's order.
pub fn snippet_collections(collections: &[&Collection]) -> Vec<&'static Collection> {
    all_collections()
        .filter(|c| c.in_snippets())
        .filter(|c| match c.rulebase() {
            Some(_) => collections.iter().any(|w| w.ordered && w.path == c.path),
            None => collections.iter().any(|w| w.name == c.name),
        })
        .collect()
}

/// The collection a snippet's objects are stored as under `name`, if any.
pub fn snippet_collection_named(name: &str) -> Option<&'static Collection> {
    let (_, c) = collection_named(name)?;
    c.in_snippets().then_some(c)
}

/// The snippet rules a snapshot from before item 18 holds.
pub const SNIPPET_SECURITY_RULES: &str = "security-rules";

/// Rulebase of a security rule, as the `position` query value and the
/// `rulebase` field of a move request spell it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rulebase {
    Pre,
    Post,
}

impl Rulebase {
    pub fn as_str(self) -> &'static str {
        match self {
            Rulebase::Pre => "pre",
            Rulebase::Post => "post",
        }
    }
}

/// Where a moved security rule goes. `Before` and `After` hold the id of an
/// existing rule in the same container. The import sends only `Top` and
/// `After`.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveTo {
    Top,
    Bottom,
    Before(String),
    After(String),
}

#[derive(Debug)]
pub enum ClientError {
    Auth(AuthError),
    Network {
        method: Method,
        path: String,
        source: HttpError,
    },
    /// The API answered 401 even with a freshly fetched token.
    Unauthorized {
        method: Method,
        path: String,
        body: String,
    },
    Status {
        method: Method,
        path: String,
        status: u16,
        body: String,
    },
    InvalidJson {
        method: Method,
        path: String,
        msg: String,
    },
    /// A list request named a folder the API does not serve this collection
    /// for (see `is_folder_refusal`). Another folder may work.
    FolderUnavailable {
        path: String,
        /// 400 for a refusal, 200 for a listing that holds only a count
        /// (see `is_count_only`).
        status: u16,
        body: String,
    },
    /// A list request named a snippet the API does not know (see
    /// `is_snippet_refusal`).
    SnippetUnavailable {
        path: String,
        /// 400 for a refusal, 200 for a count in place of the rules.
        status: u16,
        body: String,
    },
    /// A list request of a tenant-level API was answered with HTTP 403 or
    /// 404. That is what a tenant without the product, or a service account
    /// without a role for it, is taken to get (not seen live), so the
    /// export records the collection as not available instead of failing.
    TenantApiUnavailable {
        path: String,
        status: u16,
        body: String,
    },
    /// An API that needs the tenant's region in a header was not asked,
    /// because the config file gives the tenant none.
    TenantApiUnconfigured {
        title: &'static str,
        header: &'static str,
    },
    /// The caller passed something that cannot be sent. Nothing reached the
    /// network.
    BadArgument(String),
    /// An import of an object with a private key that the API refused.
    /// It can leave the object behind without its key (seen live for a
    /// certificate), so the outcome is not known.
    KeyRefused(Box<ClientError>),
    /// The settings were deleted to be created again, and the create failed.
    NotReplaced(Box<ClientError>),
    /// A read request that was not sent, because the run was asked to
    /// stop (`interrupt::Interrupt`).
    Interrupted {
        method: Method,
        path: String,
    },
    /// Pagination did not add up, so the listing would be incomplete or wrong.
    Pagination {
        path: String,
        msg: String,
    },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Auth(e) => write!(f, "{e}")?,
            ClientError::Network {
                method,
                path,
                source,
            } => write!(f, "{method} {path}: {source}")?,
            ClientError::Unauthorized { method, path, body } => write!(
                f,
                "{method} {path}: HTTP 401 with a fresh token; the service account may lack \
                 permission for this API. Server said: {body}"
            )?,
            ClientError::Status {
                method,
                path,
                status,
                body,
            } => write!(f, "{method} {path}: HTTP {status}: {body}")?,
            ClientError::InvalidJson { method, path, msg } => {
                write!(f, "{method} {path}: invalid JSON: {msg}")?
            }
            ClientError::FolderUnavailable { path, status, body } => write!(
                f,
                "GET {path}: HTTP {status}: the API does not list this collection for the \
                 folder. Server said: {body}"
            )?,
            ClientError::SnippetUnavailable { path, status, body } => write!(
                f,
                "GET {path}: HTTP {status}: the API does not list this collection for the \
                 snippet. Server said: {body}"
            )?,
            ClientError::TenantApiUnavailable { path, status, body } => write!(
                f,
                "GET {path}: HTTP {status}: the API does not serve this collection for the \
                 tenant (the product may not be licensed, or the service account may lack a \
                 role for it). Server said: {body}"
            )?,
            ClientError::TenantApiUnconfigured { title, header } => write!(
                f,
                "request not sent: the {title} API needs the tenant's region in the `{header}` \
                 header, and the config file has no `region` for this tenant"
            )?,
            ClientError::BadArgument(msg) => write!(f, "request not sent: {msg}")?,
            ClientError::NotReplaced(inner) => write!(
                f,
                "{inner}; the old settings were deleted first, so the tenant has none now (run \
                 the import again to create them)"
            )?,
            ClientError::KeyRefused(inner) => write!(
                f,
                "{inner}. The API can leave the object behind without its private key when it \
                 refuses the key; delete such an object in the tenant before the next run"
            )?,
            ClientError::Interrupted { method, path } => write!(
                f,
                "{method} {path}: request not sent: the run was interrupted (Ctrl-C)"
            )?,
            ClientError::Pagination { path, msg } => write!(f, "GET {path}: pagination: {msg}")?,
        }
        match self.write_outcome() {
            WriteOutcome::Unknown => f.write_str(
                ". The change may or may not have been applied and was not sent again; check \
                 the tenant before repeating it",
            ),
            WriteOutcome::Applied => f.write_str(
                ". The server accepted the change, so do not send it again; only its answer \
                 could not be read",
            ),
            WriteOutcome::NotApplied => Ok(()),
        }
    }
}

/// What a failed request left behind in the tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// Nothing changed: the request was a read, was never sent, or was
    /// refused with a 4xx.
    NotApplied,
    /// The server answered 2xx, so the change is in place.
    Applied,
    /// The request was sent and no clear answer came back.
    Unknown,
}

impl ClientError {
    /// Says whether the write behind this error took effect. A network
    /// failure after the request left, or a 5xx, leaves that open.
    pub fn write_outcome(&self) -> WriteOutcome {
        match self {
            ClientError::Network { method, source, .. } if *method != Method::Get => match source {
                HttpError::InvalidRequest(_) | HttpError::Proxy(_) => WriteOutcome::NotApplied,
                _ => WriteOutcome::Unknown,
            },
            ClientError::Status { method, status, .. }
                if *method != Method::Get && *status >= 500 =>
            {
                WriteOutcome::Unknown
            }
            ClientError::InvalidJson { method, .. } if *method != Method::Get => {
                WriteOutcome::Applied
            }
            ClientError::KeyRefused(_) | ClientError::NotReplaced(_) => WriteOutcome::Unknown,
            _ => WriteOutcome::NotApplied,
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // Auth displays the AuthError's own text, so skip it in the chain.
            ClientError::Auth(e) => e.source(),
            ClientError::Network { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<AuthError> for ClientError {
    fn from(e: AuthError) -> Self {
        ClientError::Auth(e)
    }
}

/// The transport the CLI uses: the reqwest client wrapped in the retry layer.
fn production_transport() -> Result<RetryTransport<Traced<ReqwestTransport>>, HttpError> {
    Ok(RetryTransport::new(Traced::new(
        ReqwestTransport::new()?,
        crate::trace::current(),
    )))
}

/// The transport of one worker thread of `ScmClient::prefetch`: a GET-only
/// reqwest client that keeps its connection open, inside its own retry
/// layer.
fn worker_transport() -> Result<RetryTransport<Traced<ReqwestTransport>>, HttpError> {
    Ok(RetryTransport::new(Traced::new(
        ReqwestTransport::for_reads()?,
        crate::trace::current(),
    )))
}

/// Makes one more transport of the kind the client sends through, for a
/// worker thread of `ScmClient::prefetch`.
pub type TransportFactory = Box<dyn Fn() -> Result<Box<dyn Transport>, HttpError> + Sync>;

/// List requests `ScmClient::prefetch` sends at the same time unless
/// `--jobs` says otherwise.
/// How many parents in a row may refuse the listing of a collection below
/// them, from the first one on, before the collection counts as not served
/// (see `ScmClient::list_within`).
pub const REFUSALS_IN_A_ROW: usize = 3;

pub const DEFAULT_JOBS: usize = 4;

/// Upper bound of `--jobs`. The API's rate limit is not documented.
pub const MAX_JOBS: usize = 8;

pub struct ScmClient {
    transport: Box<dyn Transport>,
    auth: Authenticator,
    /// `None` for a client that sends everything in order, as every test
    /// client does.
    workers: Option<TransportFactory>,
    jobs: usize,
    /// Answers to the first page of list requests, by URL, fetched ahead
    /// by `prefetch`. `send_to` takes an answer from here once.
    prefetched: std::collections::HashMap<String, Result<Response, HttpError>>,
    /// The size of the predefined catalog of each collection that has one
    /// (`Collection::catalog`), asked once per run.
    catalogs: std::collections::HashMap<&'static str, usize>,
    /// Whether this tenant serves a collection that it may not serve
    /// (`Collection::unserved`), as `serves` found out once in this run.
    served: BTreeMap<&'static str, bool>,
    /// Set while a write goes out as a form with a file.
    uploading: Option<scope::Upload>,
    /// The form the next request carries in place of a JSON body.
    form: Option<(String, Vec<u8>)>,
    /// The ids the files uploaded in this run got, by upload path, file,
    /// and digest, so that a file two objects name is sent once.
    uploaded: BTreeMap<(&'static str, String, String), String>,
    page_size: usize,
    max_pages: usize,
    /// Page size for tenant-level APIs in place of `TenantApi::page_size`.
    tenant_page_size: Option<usize>,
    /// The tenant's region from the config file, for the APIs that need
    /// it in a header (`TenantApi::region_header`).
    region: Option<String>,
    /// Whether the run was asked to stop (Ctrl-C). A read request is then
    /// not sent; a write is, because whoever sends writes stops between
    /// operations (`import::execute_as`).
    interrupt: crate::interrupt::Interrupt,
    /// True while a request under POST is sent that reads and changes
    /// nothing (the export of a key): it is safe to repeat, and it is not
    /// sent once a stop was asked for.
    reading: bool,
    /// The tenant-level APIs `--tenant-api` names: a pull reads only these
    /// and the setup API, each whatever the subscription says. Empty:
    /// every API is considered.
    tenant_apis: Vec<String>,
    /// The tenant-level APIs the other side of a pull holds, when the
    /// pull is to read no other (`with_compared_apis`).
    compared_apis: Option<Vec<String>>,
    /// Whether this run works with secrets in the form the API stores them
    /// (`with_stored_secrets`): a pull keeps them, and a write may carry
    /// them. Off unless an export was asked for them or the snapshot of a
    /// diff or import holds them.
    stored_secrets: bool,
    /// The access token with which the session call of an API was made
    /// (`TenantApi::session_path`), by API name.
    sessions: std::collections::HashMap<&'static str, String>,
    /// The list path of the listing in progress, for a collection whose
    /// paths hold the id of a parent object (`TenantCollection::within`).
    list_parent: Option<String>,
    /// The keys of a listed object of a `within` collection, by API and
    /// collection, which `fill_schema` found once (`None` when no object of
    /// the collection exists in the tenant).
    schemas: std::collections::HashMap<(&'static str, &'static str), Option<Vec<String>>>,
    /// Texts of the request under way that a quoted server answer must
    /// not show: a secret scmuggler made, and the form it is sent in.
    also_hidden: Vec<String>,
}

impl ScmClient {
    /// Builds a client for a configured tenant without contacting the network.
    pub fn for_tenant(tenant: &Tenant) -> error::Result<Self> {
        let auth = Authenticator::new(
            &tenant.client_id,
            Secret::new(tenant.client_secret()?),
            &tenant.tsg_id,
            Box::new(SystemClock),
        );
        let transport = production_transport()?;
        let mut client = Self::new(Box::new(transport), auth).with_region(tenant.region.clone());
        client.workers = Some(Box::new(|| {
            worker_transport().map(|t| Box::new(t) as Box<dyn Transport>)
        }));
        client.interrupt = crate::interrupt::Interrupt::of_the_process();
        Ok(client)
    }

    /// A client whose `prefetch` gets its worker transports from `factory`,
    /// for tests outside this module.
    #[cfg(test)]
    pub fn with_workers(mut self, factory: TransportFactory, jobs: usize) -> Self {
        self.workers = Some(factory);
        self.jobs = jobs;
        self
    }

    /// Sets how many list requests `prefetch` sends at the same time, from
    /// 1 (none ahead) to `MAX_JOBS`.
    pub fn with_jobs(mut self, jobs: usize) -> Self {
        self.jobs = jobs.clamp(1, MAX_JOBS);
        self
    }

    /// Builds a client and fetches a token, so bad credentials fail early.
    pub fn connect(tenant: &Tenant) -> error::Result<Self> {
        let mut client = Self::for_tenant(tenant)?;
        client.authenticate()?;
        Ok(client)
    }

    /// The key a plan file of this tenant is signed with
    /// (`src/planfile.rs`), derived from its client secret.
    pub fn plan_key(&self) -> [u8; 32] {
        self.auth.derived_key("scmuggler plan file v1")
    }

    /// True once the run was asked to stop.
    pub fn interrupted(&self) -> bool {
        self.interrupt.requested()
    }

    /// A client that stops for `interrupt` (tests).
    #[cfg(test)]
    pub fn with_interrupt(mut self, interrupt: crate::interrupt::Interrupt) -> Self {
        self.interrupt = interrupt;
        self
    }

    pub fn new(transport: Box<dyn Transport>, auth: Authenticator) -> Self {
        Self {
            transport,
            auth,
            workers: None,
            interrupt: crate::interrupt::Interrupt::new(),
            reading: false,
            jobs: DEFAULT_JOBS,
            prefetched: std::collections::HashMap::new(),
            catalogs: std::collections::HashMap::new(),
            served: BTreeMap::new(),
            uploading: None,
            form: None,
            uploaded: BTreeMap::new(),
            page_size: PAGE_SIZE,
            max_pages: MAX_PAGES,
            tenant_page_size: None,
            region: None,
            tenant_apis: Vec::new(),
            compared_apis: None,
            stored_secrets: false,
            sessions: std::collections::HashMap::new(),
            list_parent: None,
            schemas: std::collections::HashMap::new(),
            also_hidden: Vec::new(),
        }
    }

    /// Limits the tenant-level APIs a pull reads (`--tenant-api`).
    pub fn with_tenant_apis(mut self, names: &[String]) -> Self {
        let unique: std::collections::BTreeSet<&String> = names.iter().collect();
        self.tenant_apis = unique.into_iter().cloned().collect();
        self
    }

    /// Limits the tenant-level APIs a pull reads to the ones the snapshot
    /// it is compared with holds: another API has nothing to compare, and
    /// its listing can be long. Unlike `--tenant-api` this names nothing
    /// to read: the subscription still decides whether a product is asked.
    pub fn with_compared_apis(mut self, names: Vec<String>) -> Self {
        self.compared_apis = Some(names);
        self
    }

    /// With `keep`, a pull keeps the secrets the API lists in their stored
    /// form (`snapshot::is_stored_secret`) and a write may send that form
    /// back. Without it, which is the default, a pull puts the placeholder
    /// there and every write that carries such a value is refused before
    /// anything is sent.
    pub fn with_stored_secrets(mut self, keep: bool) -> Self {
        self.stored_secrets = keep;
        self
    }

    /// Whether `with_stored_secrets` was set.
    pub fn stored_secrets(&self) -> bool {
        self.stored_secrets
    }

    /// Refuses an object that carries a stored secret unless this run
    /// works with them.
    fn may_send(&self, collection: &Collection, object: &Value) -> Result<(), ClientError> {
        let _ = collection;
        if !self.stored_secrets && crate::snapshot::holds_stored_secret(object) {
            return Err(ClientError::BadArgument(
                "the object has a stored secret, which is sent only for a snapshot that holds \
                 secrets"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// The APIs `with_compared_apis` limits a pull to.
    pub fn compared_apis(&self) -> Option<&[String]> {
        self.compared_apis.as_deref()
    }

    /// The tenant-level APIs `--tenant-api` named, sorted.
    pub fn tenant_apis(&self) -> &[String] {
        &self.tenant_apis
    }

    /// Sets the region the config file gives for the tenant.
    pub fn with_region(mut self, region: Option<String>) -> Self {
        self.region = region;
        self
    }

    /// The headers of a request for `c`: the API's and the collection's.
    fn headers_of(
        &self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<(&'static str, String)>, ClientError> {
        let mut headers = self.api_headers(api)?;
        headers.extend(
            c.headers
                .iter()
                .map(|(name, value)| (*name, value.to_string())),
        );
        Ok(headers)
    }

    /// The headers every request of `api` carries. An API that needs the
    /// tenant's region is not asked without one.
    fn api_headers(&self, api: &TenantApi) -> Result<Vec<(&'static str, String)>, ClientError> {
        match (api.region_header, &self.region) {
            (None, _) => Ok(Vec::new()),
            (Some(header), Some(region)) => Ok(vec![(header, region.clone())]),
            (Some(header), None) => Err(ClientError::TenantApiUnconfigured {
                title: api.title,
                header,
            }),
        }
    }

    /// Fetches a new token unconditionally.
    pub fn authenticate(&mut self) -> Result<TokenInfo, ClientError> {
        Ok(self.auth.fetch(self.transport.as_ref())?)
    }

    /// GET a config collection, following offset pagination, returning all items.
    ///
    /// List responses carry `total` (verified live), so paging continues until
    /// `total` items have arrived even if the server returns short pages.
    /// Without `total`, a short page ends the listing. A listing that cannot be
    /// complete is an error rather than a short result, because a missing object
    /// would show up as a delete in diff and import: an empty page before
    /// `total` is reached, an echoed `offset` that differs from the request, a
    /// page identical to the previous one, or more than `max_pages` pages.
    /// Offset paging shifts if objects are created or deleted mid-listing, so a
    /// `total` that changes between pages or an `id` seen twice is also an
    /// error; the caller can retry the whole listing.
    /// An item in `data` that is not a JSON object is an error too, because a
    /// snapshot holding one could not be read back.
    ///
    /// `extra` query pairs go between `folder` and the paging parameters.
    #[cfg(test)]
    pub fn list_all(
        &mut self,
        path: &str,
        folder: &str,
        extra: &[(&str, &str)],
    ) -> Result<Vec<Value>, ClientError> {
        let mut query = vec![("folder", folder)];
        query.extend_from_slice(extra);
        self.list_paged(path, &query)
    }

    /// Sends the first page request of each listing in `listings` (a
    /// collection and the `folder` query value) on `jobs` threads and keeps
    /// the answers, so the `list_collection` calls that follow take them
    /// without waiting. It changes nothing else: each answer goes through
    /// the same checks as one that was just received, a listing with more
    /// than one page asks for the rest in order, and a 401 among the
    /// answers makes that request go out again with a new token. Only GET
    /// requests are sent. Each thread has its own transport from the worker
    /// factory (in production a GET-only one that keeps its connection open
    /// between requests, inside its own retry layer), so one job still
    /// saves the connection setup of every request. A client without a
    /// worker factory does nothing here and sends every request when it is
    /// asked for.
    pub fn prefetch(&mut self, listings: &[(&Collection, &str)]) -> Result<(), ClientError> {
        let listings: Vec<(&Collection, Container)> = listings
            .iter()
            .map(|(c, folder)| (*c, Container::Folder(folder)))
            .collect();
        self.prefetch_in(&listings)
    }

    /// As `prefetch`, for listings of folders and of snippets.
    pub fn prefetch_in(
        &mut self,
        listings: &[(&Collection, Container)],
    ) -> Result<(), ClientError> {
        let Some(factory) = &self.workers else {
            return Ok(());
        };
        if self.interrupt.requested() {
            return Ok(());
        }
        if listings.len() < 2 {
            return Ok(());
        }
        let token = self.auth.token(self.transport.as_ref())?;
        let urls: Vec<String> = listings
            .iter()
            // A collection the tenant does not serve is never listed.
            .filter(|(c, _)| self.served.get(c.name) != Some(&false))
            // A folder listing behind a predefined catalog starts where
            // the catalog ends, which is not known before the first one.
            .filter(|(c, container)| {
                c.catalog.is_none()
                    || matches!(container, Container::Snippet(_))
                    || self.catalogs.contains_key(c.name)
            })
            .map(|(c, container)| {
                let size = c.page_size.unwrap_or(self.page_size).to_string();
                let mut query = vec![container.pair()];
                query.extend_from_slice(c.query);
                let from = match (c.catalog, container) {
                    (Some(_), Container::Folder(_)) => self
                        .catalogs
                        .get(c.name)
                        .copied()
                        .unwrap_or(0)
                        .saturating_sub(1),
                    _ => 0,
                }
                .to_string();
                if c.answer == Answer::Paged {
                    query.extend([("limit", size.as_str()), ("offset", from.as_str())]);
                }
                format!("{BASE_URL}{}?{}", c.path, http::encode_pairs(&query))
            })
            .collect();
        let answers = fetch_ahead(factory, self.jobs, &token, &urls, &self.interrupt);
        self.prefetched.clear();
        self.prefetched.extend(answers);
        Ok(())
    }

    /// Sends a GET for each of `urls` on the worker threads and keeps the
    /// answers, as `prefetch` does for list requests.
    fn prefetch_urls(&mut self, urls: Vec<String>) -> Result<(), ClientError> {
        let Some(factory) = &self.workers else {
            return Ok(());
        };
        // Nothing is fetched ahead for a run that was asked to stop.
        if self.interrupt.requested() {
            return Ok(());
        }
        if urls.len() < 2 {
            return Ok(());
        }
        let token = self.auth.token(self.transport.as_ref())?;
        let answers = fetch_ahead(factory, self.jobs, &token, &urls, &self.interrupt);
        self.prefetched.clear();
        self.prefetched.extend(answers);
        Ok(())
    }

    /// Lists `collection` for a folder, with the collection's fixed query
    /// and its own page size when it has one. `folder` is the query value
    /// (see `Collection::folder_query`).
    pub fn list_collection(
        &mut self,
        collection: &Collection,
        folder: &str,
    ) -> Result<Vec<Value>, ClientError> {
        self.list_in(collection, Container::Folder(folder))
    }

    /// Lists `collection` for a folder or a snippet. A snippet's listing
    /// also holds the predefined objects every snippet sees (seen live),
    /// so the caller keeps the items it wants. A count in place of the
    /// items (see `is_count_only`) means the place does not have the
    /// collection.
    pub fn list_in(
        &mut self,
        collection: &Collection,
        container: Container,
    ) -> Result<Vec<Value>, ClientError> {
        let unavailable = |what: &str| {
            let (path, status, body) = (collection.path.to_string(), 200, what.to_string());
            match container {
                Container::Folder(_) => ClientError::FolderUnavailable { path, status, body },
                Container::Snippet(_) => ClientError::SnippetUnavailable { path, status, body },
            }
        };
        if collection.answer != Answer::Paged {
            return self.list_unpaged(collection, container, &unavailable);
        }
        if !self.serves(collection)? {
            return not_served(collection, container);
        }
        let usual = self.page_size;
        if let Some(size) = collection.page_size {
            self.page_size = size;
        }
        let mut query = vec![container.pair()];
        query.extend_from_slice(collection.query);
        let listed = match (collection.catalog, container) {
            (Some(snippet), Container::Folder(_)) => {
                self.list_after_catalog(collection, snippet, &query)
            }
            _ => self.list_paged(collection.path, &query),
        };
        self.page_size = usual;
        match listed {
            Ok(items) if is_count_only(&items) => Err(unavailable("a count and no rules")),
            other => other,
        }
    }

    /// False when the tenant does not serve `collection` at all. Only a
    /// collection marked `unserved` is asked, once per run, for one item
    /// and no folder or snippet (seen live on 2026-12-28: a served path
    /// answers HTTP 200, 400, or 500 to that, and an unserved one HTTP
    /// 404). The answer counts as "not served" only when it is HTTP 404
    /// with the body of a path that does not exist, twice in a row, so
    /// that one passing failure hides nothing. After that every
    /// listing of a served collection fails on a 404 like any other.
    pub fn serves(&mut self, collection: &Collection) -> Result<bool, ClientError> {
        if !collection.unserved {
            return Ok(true);
        }
        if let Some(known) = self.served.get(collection.name) {
            return Ok(*known);
        }
        let query = [("limit", "1"), ("offset", "0")];
        let mut served = false;
        for _ in 0..2 {
            served = match self.send(Method::Get, collection.path, &query, None) {
                Err(ClientError::Status {
                    status: 404, body, ..
                }) => !(body.contains("Not Found") && !body.contains("_errors")),
                // A transport failure, a refused token, and an interrupt
                // say nothing about the path.
                Err(
                    e @ (ClientError::Network { .. }
                    | ClientError::Auth(_)
                    | ClientError::Unauthorized { .. }
                    | ClientError::Interrupted { .. }),
                ) => return Err(e),
                _ => true,
            };
            if served {
                break;
            }
        }
        self.served.insert(collection.name, served);
        Ok(served)
    }

    /// The collections `serves` found the tenant not to serve in this run.
    pub fn unserved(&self) -> BTreeSet<&'static str> {
        self.served
            .iter()
            .filter(|(_, served)| !**served)
            .map(|(name, _)| *name)
            .collect()
    }

    /// How many entries the predefined catalog of `collection` has: the
    /// `total` of the listing of the snippet that holds it, asked once per
    /// run with a page of one.
    fn catalog_size(
        &mut self,
        collection: &Collection,
        snippet: &str,
    ) -> Result<usize, ClientError> {
        if let Some((_, size)) = self.catalogs.iter().find(|(n, _)| **n == collection.name) {
            return Ok(*size);
        }
        let query = [("snippet", snippet), ("limit", "1"), ("offset", "0")];
        // A tenant that does not answer this as the lab did (a refusal, or
        // no total) gets its folders listed whole, as before item 68.
        let size = match self.get_json(collection.path, &query) {
            Ok(body) => body
                .get("total")
                .and_then(Value::as_u64)
                .and_then(|total| usize::try_from(total).ok())
                .unwrap_or(0),
            Err(
                ClientError::Status { .. }
                | ClientError::SnippetUnavailable { .. }
                | ClientError::FolderUnavailable { .. }
                | ClientError::InvalidJson { .. },
            ) => 0,
            Err(e) => return Err(e),
        };
        if let Some((_, c)) = collection_named(collection.name) {
            self.catalogs.insert(c.name, size);
        }
        Ok(size)
    }

    /// Lists a folder's objects of a collection whose listing starts with
    /// a predefined catalog (seen live for `applications`: the 5,630
    /// catalog entries come first and the folder's own objects after
    /// them). The listing is read from the offset the catalog ends at.
    /// When what comes from there is not exactly the rest of the listing,
    /// or holds a catalog entry, the layout is another one and the whole
    /// listing is read as before.
    fn list_after_catalog(
        &mut self,
        collection: &Collection,
        snippet: &str,
        query: &[(&str, &str)],
    ) -> Result<Vec<Value>, ClientError> {
        let size = self.catalog_size(collection, snippet)?;
        if size == 0 {
            return self.list_paged(collection.path, query);
        }
        // The read starts at the last entry of the catalog, which proves
        // where the catalog ends in this folder: the first item must be a
        // catalog entry and no later one may be.
        let shipped = |i: &Value| i.get("snippet").and_then(Value::as_str) == Some(snippet);
        match self.list_paged_from(collection.path, query, &|_| false, size - 1) {
            Ok(mut rest) if rest.first().is_some_and(shipped) && !rest[1..].iter().any(shipped) => {
                rest.remove(0);
                Ok(rest)
            }
            Ok(_) | Err(ClientError::Pagination { .. }) => self.list_paged(collection.path, query),
            Err(e) => Err(e),
        }
    }

    /// Lists a collection whose answer is not paged: one GET with the
    /// container and the collection's fixed query, and no `limit` or
    /// `offset`. A `Bare` answer must be an array of objects. An `Object`
    /// answer must be one object, which is the only item; an empty object
    /// means the folder has none. An object that holds only a count is what
    /// the API sends for a folder it does not serve (see `is_count_only`),
    /// and the envelope of a paged list is an error, so neither is stored
    /// as the settings object.
    fn list_unpaged(
        &mut self,
        collection: &Collection,
        container: Container,
        unavailable: &dyn Fn(&str) -> ClientError,
    ) -> Result<Vec<Value>, ClientError> {
        let path = collection.path;
        let invalid = |msg: String| ClientError::InvalidJson {
            method: Method::Get,
            path: path.to_string(),
            msg,
        };
        let mut query = vec![container.pair()];
        query.extend_from_slice(collection.query);
        let resp = match self.send(Method::Get, path, &query, None) {
            Err(ClientError::Status { status, .. })
                if collection.unset_statuses.contains(&status) =>
            {
                return Ok(Vec::new());
            }
            other => other?,
        };
        // A tenant without the settings object answers HTTP 204 with no body
        // (seen live on 2026-12-18 for `auto-vpn-settings` in `All`), where
        // another answers an empty object: the folder has none.
        if collection.answer == Answer::Object && resp.status == 204 && resp.body.is_empty() {
            return Ok(Vec::new());
        }
        let body = parse_body(Method::Get, path, &resp)?;
        match (collection.answer, body) {
            (Answer::Object, Value::Object(fields)) if fields.is_empty() => Ok(Vec::new()),
            (Answer::Object, body @ Value::Object(_))
                if is_count_only(std::slice::from_ref(&body)) =>
            {
                Err(unavailable("a count and no settings object"))
            }
            (Answer::Object, Value::Object(fields)) if is_paged_envelope(&fields) => Err(invalid(
                "the response is a paged list and not one object".to_string(),
            )),
            (Answer::Object, body @ Value::Object(_)) => Ok(vec![body]),
            (Answer::Object, _) => Err(invalid("the response is not an object".to_string())),
            (_, Value::Array(items)) => match items.iter().position(|v| v.as_object().is_none()) {
                Some(i) => Err(invalid(format!("item {i} of the list is not an object"))),
                None => Ok(items),
            },
            // A tenant without the settings answers an empty object where
            // another answers a list of one (seen live on 2026-12-25 for the
            // mobile user infrastructure settings).
            (Answer::Bare, Value::Object(fields)) if fields.is_empty() => Ok(Vec::new()),
            _ => Err(invalid("the response is not an array".to_string())),
        }
    }

    /// Lists the items of `path` that the snippet `snippet` holds, with the
    /// same paging checks as `list_all`. `extra` query pairs go between
    /// `snippet` and the paging parameters.
    #[cfg(test)]
    pub fn list_snippet(
        &mut self,
        path: &str,
        snippet: &str,
        extra: &[(&str, &str)],
    ) -> Result<Vec<Value>, ClientError> {
        let mut query = vec![("snippet", snippet)];
        query.extend_from_slice(extra);
        match self.list_paged(path, &query) {
            Ok(items) if is_count_only(&items) => Err(ClientError::SnippetUnavailable {
                path: path.to_string(),
                status: 200,
                body: "a count and no rules".to_string(),
            }),
            other => other,
        }
    }

    /// Lists every folder the setup API returns, devices included (they are
    /// `on-prem` entries), with the same paging checks as `list_all`. The
    /// request takes no `folder` parameter.
    pub fn list_folders(&mut self) -> Result<Vec<Value>, ClientError> {
        self.list_paged(FOLDERS_PATH, &[])
    }

    /// Pages through `path` with `limit` and `offset` appended to `base`.
    fn list_paged(&mut self, path: &str, base: &[(&str, &str)]) -> Result<Vec<Value>, ClientError> {
        self.list_paged_in(path, base, &|_| false)
    }

    /// `list_paged`, where a status of `absent` on the first page becomes
    /// `ClientError::TenantApiUnavailable` (a tenant-level product the
    /// tenant does not have).
    fn list_paged_in(
        &mut self,
        path: &str,
        base: &[(&str, &str)],
        absent: &dyn Fn(u16) -> bool,
    ) -> Result<Vec<Value>, ClientError> {
        self.list_paged_from(path, base, absent, 0)
    }

    /// `list_paged_in` from the offset `start` on: the items the listing
    /// holds from there to its end. A listing whose total is below `start`,
    /// or that gives no total, is a pagination error when `start` is not 0.
    fn list_paged_from(
        &mut self,
        path: &str,
        base: &[(&str, &str)],
        absent: &dyn Fn(u16) -> bool,
        start: usize,
    ) -> Result<Vec<Value>, ClientError> {
        let fail = |msg: String| ClientError::Pagination {
            path: path.to_string(),
            msg,
        };
        let mut items = Vec::new();
        let mut prev: Vec<Value> = Vec::new();
        let mut first_total: Option<u64> = None;
        let mut seen_ids = std::collections::HashSet::new();
        for _ in 0..self.max_pages {
            let offset = start.saturating_add(items.len());
            let limit = self.page_size.to_string();
            let off = offset.to_string();
            let mut query = base.to_vec();
            query.extend([("limit", limit.as_str()), ("offset", off.as_str())]);
            let mut body = match self.get_json(path, &query) {
                Err(ClientError::Status { status, body, .. }) if offset == 0 && absent(status) => {
                    return Err(ClientError::TenantApiUnavailable {
                        path: path.to_string(),
                        status,
                        body,
                    })
                }
                // `absent(401)` is asked only for a refused fresh token,
                // which comes as `Unauthorized` and never as a status.
                Err(ClientError::Unauthorized { body, .. }) if offset == 0 && absent(401) => {
                    return Err(ClientError::TenantApiUnavailable {
                        path: path.to_string(),
                        status: 401,
                        body,
                    })
                }
                other => other?,
            };
            let total = body.get("total").and_then(Value::as_u64);
            match (first_total, total) {
                (None, Some(t)) => first_total = Some(t),
                (Some(first), Some(t)) if first != t => {
                    return Err(fail(format!(
                        "total changed from {first} to {t} during the listing; the collection \
                         changed while it was being read, so retry"
                    )))
                }
                (Some(first), None) => {
                    return Err(fail(format!(
                        "the page at offset {offset} has no total, where the first page said \
                         {first}; the listing cannot be known to be whole"
                    )))
                }
                _ => {}
            }
            if start > 0 && total.is_none_or(|t| t < start as u64) {
                return Err(fail(format!(
                    "asked from offset {start} on, and the listing does not say that it holds \
                     that many items"
                )));
            }
            if let Some(echoed) = body.get("offset").and_then(Value::as_u64) {
                if echoed != offset as u64 {
                    return Err(fail(format!(
                        "requested offset {offset} but the response says offset {echoed}"
                    )));
                }
            }
            let page = match body.get_mut("data").map(Value::take) {
                Some(Value::Array(page)) => page,
                _ => {
                    return Err(ClientError::InvalidJson {
                        method: Method::Get,
                        path: path.to_string(),
                        msg: "response has no \"data\" array".to_string(),
                    })
                }
            };
            if page.is_empty() {
                return match total {
                    Some(t) if (offset as u64) < t => Err(fail(format!(
                        "server returned an empty page after {offset} of {t} items"
                    ))),
                    _ => Ok(items),
                };
            }
            if page == prev {
                return Err(fail(format!(
                    "page at offset {offset} repeats the previous page; the server may be \
                     ignoring offset"
                )));
            }
            for id in page
                .iter()
                .filter_map(|i| i.get("id").and_then(Value::as_str))
            {
                if !seen_ids.insert(id.to_string()) {
                    return Err(fail(format!(
                        "an item id appeared more than once by offset {offset}; the collection \
                         changed while it was being read, so retry"
                    )));
                }
            }
            if let Some(i) = page.iter().position(|v| v.as_object().is_none()) {
                return Err(ClientError::InvalidJson {
                    method: Method::Get,
                    path: path.to_string(),
                    msg: format!("item {} in \"data\" is not an object", offset + i),
                });
            }
            let got = page.len();
            items.extend_from_slice(&page);
            if let Some(t) = total {
                if (start.saturating_add(items.len())) as u64 > t {
                    return Err(fail(format!(
                        "{} items arrived by offset {offset}, more than the total of {t}; the \
                         count is stale and more pages may exist, so retry",
                        start.saturating_add(items.len())
                    )));
                }
            }
            let done = match total {
                Some(total) => (start.saturating_add(items.len())) as u64 >= total,
                None => got < self.page_size,
            };
            if done {
                return Ok(items);
            }
            prev = page;
        }
        Err(fail(format!(
            "stopped after {} pages and {} items without reaching the end",
            self.max_pages,
            items.len()
        )))
    }

    /// The `app_id` of every product instance the tenant's subscription
    /// lists (`GET /subscription/v1/instances` on `SUBSCRIPTION_BASE`). Only
    /// that key is read: an instance also holds API keys, auth codes, serial
    /// numbers, and email addresses, and none of it leaves this function.
    pub fn licensed_apps(&mut self) -> Result<std::collections::BTreeSet<String>, ClientError> {
        let path = SUBSCRIPTION_INSTANCES;
        // An error answer can echo an instance, so its text is dropped and
        // only the status stays.
        let withheld = || "(the answer of the subscription API is not shown)".to_string();
        let resp = self
            .send_to(SUBSCRIPTION_BASE, Method::Get, path, &[], None)
            .map_err(|e| match e {
                ClientError::Status {
                    method,
                    path,
                    status,
                    ..
                } => ClientError::Status {
                    method,
                    path,
                    status,
                    body: withheld(),
                },
                ClientError::Unauthorized { method, path, .. } => ClientError::Unauthorized {
                    method,
                    path,
                    body: withheld(),
                },
                other => other,
            })?;
        let Value::Array(items) = parse_body(Method::Get, path, &resp)? else {
            return Err(ClientError::InvalidJson {
                method: Method::Get,
                path: path.to_string(),
                msg: "the answer is no list of instances".to_string(),
            });
        };
        Ok(items
            .iter()
            .filter_map(|item| item.get("app_id").and_then(Value::as_str))
            .map(str::to_string)
            .collect())
    }

    /// GET one URL and parse the body as JSON, without pagination.
    pub fn get_json(&mut self, path: &str, query: &[(&str, &str)]) -> Result<Value, ClientError> {
        let resp = self.send(Method::Get, path, query, None)?;
        parse_body(Method::Get, path, &resp)
    }

    /// The private key of one object of a `keyed` collection, as the
    /// export action answers it under `passphrase`: the PEM block of the
    /// encrypted key, or `None` for an object without a key. The request
    /// changes nothing in the tenant and is sent once.
    pub fn export_key(
        &mut self,
        collection: &Collection,
        id: &str,
        passphrase: &str,
    ) -> Result<Option<String>, ClientError> {
        let Some(keyed) = collection.keyed else {
            return Err(no_request(collection, "export a key"));
        };
        if !is_uuid(id) {
            return Err(ClientError::BadArgument(format!(
                "POST {}/<id>{}: the id is not a UUID",
                collection.path, keyed.export
            )));
        }
        let path = format!("{}/{id}{}", collection.path, keyed.export);
        let mut body = json::Map::new();
        body.insert("format".to_string(), Value::from("pem"));
        body.insert("passphrase".to_string(), Value::from(passphrase));
        self.reading = true;
        let sent = self.send(Method::Post, &path, &[], Some(&Value::Object(body)));
        self.reading = false;
        let resp = sent?;
        let answer = parse_body(Method::Post, &path, &resp)?;
        let text = answer.get(keyed.answer).and_then(Value::as_str);
        Ok(text
            .and_then(crate::snapshot::key_block_in)
            .map(str::to_string))
    }

    /// Creates an object of a `keyed` collection with the import action,
    /// from the write body of the object.
    fn import_keyed(
        &mut self,
        collection: &Collection,
        keyed: Keyed,
        body: &Value,
    ) -> Result<Value, ClientError> {
        let bad = |msg: &str| ClientError::BadArgument(format!("{}: {msg}", collection.name));
        let text = |key: &str| body.get(key).and_then(Value::as_str);
        let public = text(keyed.public).ok_or_else(|| bad("the object holds no certificate"))?;
        let mut sent = json::Map::new();
        for key in ["name", "folder", "snippet"] {
            if let Some(v) = body.get(key) {
                sent.insert(key.to_string(), v.clone());
            }
        }
        let encoded = |pem: &str| {
            let mut pem = pem.trim().to_string();
            pem.push('\n');
            Value::from(crate::http::base64_encode(pem.as_bytes()))
        };
        sent.insert("format".to_string(), Value::from("pem"));
        sent.insert("certificate_file".to_string(), encoded(public));
        match (text(keyed.key), text(keyed.passphrase)) {
            (Some(key), Some(passphrase)) => {
                // A passphrase the user typed travels in its runtime form.
                let typed = crate::snapshot::supplied_text(&Value::from(passphrase));
                sent.insert("key_file".to_string(), encoded(key));
                sent.insert(
                    "passphrase".to_string(),
                    Value::from(typed.as_deref().unwrap_or(passphrase)),
                );
            }
            (None, None) => {}
            _ => return Err(bad("a private key and its passphrase come together")),
        }
        let path = format!("{}{}", collection.path, keyed.import);
        let with_key = sent.contains_key("key_file");
        let resp = match self.send(Method::Post, &path, &[], Some(&Value::Object(sent))) {
            Err(e @ ClientError::Status { status, .. })
                if with_key && (400..500).contains(&status) =>
            {
                return Err(ClientError::KeyRefused(Box::new(e)))
            }
            other => other?,
        };
        // The answer of an import was seen with HTTP 200; its body is not
        // needed, because nothing addresses a new certificate by its id.
        Ok(json::parse_bytes(&resp.body)
            .ok()
            .filter(|v| v.as_object().is_some())
            .unwrap_or_else(|| Value::Object(json::Map::new())))
    }

    /// The values of the `secrets_by_id` keys of one object, from
    /// `GET <path>/<id>`: each key the answer holds with a value that is
    /// no `null`. An id that is no UUID is refused before anything is sent.
    pub fn secrets_by_id(
        &mut self,
        collection: &Collection,
        id: &str,
    ) -> Result<Vec<(&'static str, Value)>, ClientError> {
        let path = format!("{}/{id}", collection.path);
        if !is_uuid(id) {
            return Err(ClientError::BadArgument(format!(
                "GET {}/<id>: the id is not a UUID",
                collection.path
            )));
        }
        let answer = self.get_json(&path, &[])?;
        Ok(collection
            .secrets_by_id
            .iter()
            .filter_map(|key| match answer.get(key) {
                None | Some(Value::Null) => None,
                Some(v) => Some((*key, v.clone())),
            })
            .collect())
    }

    /// As `get_json`, with `None` for HTTP 204 without a body, which is how
    /// a tenant answers for a settings object it does not have.
    pub fn get_json_or_nothing(
        &mut self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<Option<Value>, ClientError> {
        let resp = self.send(Method::Get, path, query, None)?;
        if resp.status == 204 && resp.body.is_empty() {
            return Ok(None);
        }
        parse_body(Method::Get, path, &resp).map(Some)
    }

    /// Creates `object` in `folder` and returns the object the server stored,
    /// which carries the new `id`.
    ///
    /// `POST <collection path>` with the collection's fixed query, which is
    /// `position=pre` or `position=post` for security rules and empty
    /// otherwise. The container is not a query parameter here: the spec puts
    /// `folder` in the body, so it is written there. See `write_body` for
    /// what is refused. The request is sent once; a name that already exists
    /// is a 409 per the spec.
    #[cfg(test)]
    pub fn create(
        &mut self,
        collection: &Collection,
        folder: &str,
        object: &Value,
    ) -> Result<Value, ClientError> {
        self.create_in(collection, Container::Folder(folder), object)
    }

    /// As `create`, in a folder or in a snippet. A snippet takes the place
    /// of the folder in the body (`"snippet": "<name>"`, seen live for
    /// tags, addresses, variables, and security rules of a custom snippet).
    pub fn create_in(
        &mut self,
        collection: &Collection,
        container: Container,
        object: &Value,
    ) -> Result<Value, ClientError> {
        if collection.address == Address::Whole
            || collection.server_named
            || collection.no_create.is_some()
        {
            return Err(no_request(collection, "create"));
        }
        // Settings that their folder names have no request for a snippet.
        if collection.address == Address::Folder && matches!(container, Container::Snippet(_)) {
            return Err(no_request(collection, "create for a snippet"));
        }
        self.may_send(collection, object)?;
        let body = write_body_in(collection, container, object)?;
        if let Some(keyed) = collection.keyed {
            return self.import_keyed(collection, keyed, &body);
        }
        if collection.address == Address::Name {
            named(body.get("name").and_then(Value::as_str))?;
        }
        let mut query = collection.query.to_vec();
        if collection.folder_in == FolderIn::Query {
            query.push(container.pair());
        }
        let resp = self.send(Method::Post, collection.path, &query, Some(&body))?;
        parse_stored(
            collection,
            Method::Post,
            &resp,
            body.get("name").and_then(Value::as_str),
        )
    }

    /// Replaces the object `id` with `object` and returns the stored object.
    ///
    /// `PUT <collection path>/<id>` with no query (the spec lists none, also
    /// for security rules). The body is built as for `create`.
    #[cfg(test)]
    pub fn update(
        &mut self,
        collection: &Collection,
        id: &str,
        folder: &str,
        object: &Value,
    ) -> Result<Value, ClientError> {
        self.update_in(collection, id, Container::Folder(folder), object)
    }

    /// As `update`, for an object of a folder or of a snippet.
    pub fn update_in(
        &mut self,
        collection: &Collection,
        id: &str,
        container: Container,
        object: &Value,
    ) -> Result<Value, ClientError> {
        if collection.no_update.is_some() {
            return Err(no_request(collection, "update"));
        }
        if collection.address != Address::Id {
            return Err(no_request(collection, "update by id"));
        }
        // An import under a name the folder has replaces the certificate
        // in place: it keeps its id and what names it, a key in the request
        // is added, and without one the old key stays (seen live).
        if let Some(keyed) = collection.keyed {
            self.may_send(collection, object)?;
            let body = write_body_in(collection, container, object)?;
            return self.import_keyed(collection, keyed, &body);
        }
        if collection.recreated {
            self.may_send(collection, object)?;
            write_body_in(collection, container, object)?;
            self.delete(collection, id)?;
            return self.create_in(collection, container, object).map_err(|e| {
                match e.write_outcome() {
                    WriteOutcome::Applied => e,
                    _ => ClientError::NotReplaced(Box::new(e)),
                }
            });
        }
        // A made secret belongs to a new object alone.
        if let Some(key) = collection.new_secret {
            if object
                .get(key)
                .is_some_and(crate::snapshot::is_new_password)
            {
                return Err(ClientError::BadArgument(
                    "an update never carries a new password".to_string(),
                ));
            }
        }
        let path = item_path(collection.path, id)?;
        self.may_send(collection, object)?;
        let body = write_body_in(collection, container, object)?;
        let resp = self.send(Method::Put, &path, &[], Some(&body))?;
        parse_object(Method::Put, &path, &resp)
    }

    /// Replaces an object of a collection that is addressed by name
    /// (`Address::Name`): `PUT <collection path>?folder=<folder>` with the
    /// object, whose `name` says which one is meant. Seen live on
    /// 2026-12-14 for a tunnel profile and an authentication setting.
    pub fn update_named(
        &mut self,
        collection: &Collection,
        folder: &str,
        object: &Value,
    ) -> Result<Value, ClientError> {
        if collection.no_update.is_some() {
            return Err(no_request(collection, "update"));
        }
        if collection.address != Address::Name {
            return Err(no_request(collection, "update by name"));
        }
        outside_binding(collection, folder)?;
        self.may_send(collection, object)?;
        let body = write_body(collection, folder, object)?;
        named(body.get("name").and_then(Value::as_str))?;
        // A collection that takes no folder names its object by name alone.
        let query: &[(&str, &str)] = match collection.folder_in {
            FolderIn::Query => &[("folder", folder)],
            _ => &[],
        };
        let resp = self.send(Method::Put, collection.path, query, Some(&body))?;
        parse_stored(
            collection,
            Method::Put,
            &resp,
            body.get("name").and_then(Value::as_str),
        )
    }

    /// Deletes the object `name` of a collection that is addressed by name:
    /// `DELETE <collection path>?name=<name>&folder=<folder>`. Seen live on
    /// 2026-12-14 for the three mobile-agent collections that use it.
    pub fn delete_named(
        &mut self,
        collection: &Collection,
        folder: &str,
        name: &str,
    ) -> Result<(), ClientError> {
        never_written(collection)?;
        if collection.address != Address::Name || collection.delete_by_id {
            return Err(no_request(collection, "delete by name"));
        }
        if collection.no_delete.is_some() {
            return Err(no_request(collection, "delete"));
        }
        if folder.is_empty() {
            return Err(ClientError::BadArgument(
                "the folder name is empty".to_string(),
            ));
        }
        named(Some(name))?;
        let mut query = vec![("name", name.to_string())];
        if collection.folder_in == FolderIn::Query || collection.server_kept.is_empty() {
            query.push(("folder", folder.to_string()));
        }
        // What the server keeps with the object goes into the request, as
        // the tenant lists it now.
        if !collection.server_kept.is_empty() {
            let listed = self.list_collection(collection, folder)?;
            let own = listed
                .iter()
                .find(|v| v.get("name").and_then(Value::as_str) == Some(name));
            for key in collection.server_kept {
                let held = own.and_then(|v| v.get(key)?.as_array());
                let texts = held.into_iter().flatten().filter_map(Value::as_str);
                query.push((key, texts.collect::<Vec<_>>().join(",")));
            }
        }
        let query: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        self.send(Method::Delete, collection.path, &query, None)?;
        Ok(())
    }

    /// Replaces the one object of a collection that has no create or delete
    /// (`Address::Whole`): `PUT <collection path>` with the object, and
    /// the folder in the query where the collection takes it there. Seen live on 2026-12-14 for the three collections that use
    /// it.
    pub fn replace(
        &mut self,
        collection: &Collection,
        folder: &str,
        object: &Value,
    ) -> Result<Value, ClientError> {
        if collection.address != Address::Whole {
            return Err(no_request(collection, "replace"));
        }
        outside_binding(collection, folder)?;
        // The object must be the one of this folder, also where the
        // request itself carries no folder.
        if matches!(object.get("folder"), Some(own) if own.as_str() != Some(folder)) {
            return Err(ClientError::BadArgument(
                "the object's folder field does not name the target folder".to_string(),
            ));
        }
        // What the request does not take (the server's own keys, the
        // secrets among them) is no part of the write.
        let mut object = object.clone();
        collection.keep_sent(&mut object);
        let object = &object;
        self.may_send(collection, object)?;
        let body = write_body(collection, folder, object)?;
        // The mobile user locations take the folder in the query (seen
        // live on 2026-12-24).
        let query: &[(&str, &str)] = match collection.folder_in {
            FolderIn::Query => &[("folder", folder)],
            _ => &[],
        };
        let resp = self.send(Method::Put, collection.path, query, Some(&body))?;
        parse_object(Method::Put, collection.path, &resp)
    }

    /// Replaces the settings of `folder` (`Address::Folder`): `PUT
    /// <collection path>` with the folder in the body and no query. The
    /// answer is the stored object for one collection and a status object
    /// for another (seen live), so it is not read.
    pub fn put_in_folder(
        &mut self,
        collection: &Collection,
        folder: &str,
        object: &Value,
    ) -> Result<(), ClientError> {
        if collection.address != Address::Folder {
            return Err(no_request(collection, "update by folder"));
        }
        self.may_send(collection, object)?;
        let body = write_body(collection, folder, object)?;
        match self.send(Method::Put, collection.path, &[], Some(&body)) {
            // A folder can list settings under its own name that nobody
            // made (seen live on 2026-12-25 for the decryption settings of
            // `Prisma Access` in a new tenant): the `PUT` then finds no
            // object to edit and changes nothing, and a `POST` of the same
            // body creates them.
            Err(ClientError::Status { status: 404, .. }) => {
                self.send(Method::Post, collection.path, collection.query, Some(&body))?;
            }
            other => {
                other?;
            }
        }
        Ok(())
    }

    /// Removes the settings of `folder` (`Address::Folder`): `DELETE
    /// <collection path>?folder=<folder>`. The folder then lists the
    /// settings it inherits again (seen live).
    pub fn delete_in_folder(
        &mut self,
        collection: &Collection,
        folder: &str,
    ) -> Result<(), ClientError> {
        never_written(collection)?;
        if collection.address != Address::Folder {
            return Err(no_request(collection, "delete by folder"));
        }
        if collection.no_delete.is_some() {
            return Err(no_request(collection, "delete"));
        }
        if folder.trim().is_empty() {
            return Err(ClientError::BadArgument(
                "the folder name is empty".to_string(),
            ));
        }
        self.send(Method::Delete, collection.path, &[("folder", folder)], None)?;
        Ok(())
    }

    /// Deletes the object `id`: `DELETE <collection path>/<id>` with no query
    /// and no body. The spec describes the 200 answer without content, so
    /// the body is ignored. An object that is still referenced is a 409.
    pub fn delete(&mut self, collection: &Collection, id: &str) -> Result<(), ClientError> {
        never_written(collection)?;
        if collection.no_delete.is_some() {
            return Err(no_request(collection, "delete"));
        }
        if collection.address != Address::Id && !collection.delete_by_id {
            return Err(no_request(collection, "delete by id"));
        }
        let path = item_path(collection.path, id)?;
        self.send(Method::Delete, &path, &[], None)?;
        Ok(())
    }

    /// Moves the rule `id` inside the rulebase `collection` holds:
    /// `POST <collection path>/<id>:move` with a body of `destination`,
    /// `rulebase`, and for before/after `destination_rule`. A collection
    /// that is not `movable` is refused before anything is sent.
    pub fn move_rule(
        &mut self,
        collection: &Collection,
        id: &str,
        to: &MoveTo,
    ) -> Result<(), ClientError> {
        let rulebase = match (collection.movable, collection.rulebase()) {
            (true, Some(rulebase)) => rulebase,
            _ => {
                return Err(ClientError::BadArgument(format!(
                    "{} has no move request",
                    collection.name
                )))
            }
        };
        let path = format!("{}:move", item_path(collection.path, id)?);
        let (destination, anchor) = match to {
            MoveTo::Top => ("top", None),
            MoveTo::Bottom => ("bottom", None),
            MoveTo::Before(rule) => ("before", Some(rule)),
            MoveTo::After(rule) => ("after", Some(rule)),
        };
        let mut body = json::Map::new();
        body.insert("destination".to_string(), Value::from(destination));
        body.insert("rulebase".to_string(), Value::from(rulebase.as_str()));
        if let Some(rule) = anchor {
            if !is_uuid(rule) {
                return Err(ClientError::BadArgument(
                    "the rule to move next to must be given as a UUID".to_string(),
                ));
            }
            if rule.eq_ignore_ascii_case(id) {
                return Err(ClientError::BadArgument(
                    "a rule cannot be moved next to itself".to_string(),
                ));
            }
            body.insert("destination_rule".to_string(), Value::from(rule.as_str()));
        }
        self.send(Method::Post, &path, &[], Some(&Value::from(body)))?;
        Ok(())
    }

    /// Lists every item of a tenant-level collection.
    ///
    /// The checks match `list_all`: the listing is complete or it is an
    /// error. The answer must hold `pagination.total_items`; paging goes on
    /// until that many items have arrived. An echoed `pagination.skip` that
    /// differs from the requested offset, a total that changes between
    /// pages, an empty page before the total is reached, a page identical
    /// to the previous one, an id seen twice, more items than the total, a
    /// `next_offset` that does not point right behind the items read, and a
    /// `next_offset` other than 0 after the last item are all errors. An
    /// item that is not a JSON object is an error too.
    ///
    /// A status of `TenantApi::absent_when` on the first page becomes
    /// `ClientError::TenantApiUnavailable`; on a later page it is an
    /// ordinary error, because the API answered before. Every other status
    /// fails the listing.
    ///
    /// The other list shapes of `Paging` are read by `list_single`,
    /// `list_spring`, and `list_offset`, with the same rule: the listing is
    /// complete or it is an error.
    pub fn list_tenant(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<Value>, ClientError> {
        self.list_tenant_in(api, c, None)
    }

    /// `list_tenant` for a collection whose objects belong to an object of
    /// another collection (`TenantCollection::within`): the items of the
    /// parent with the id `parent`, as the API lists them. A collection
    /// that has a parent is not listed without one, and the reverse; both
    /// are refused before anything is sent.
    pub fn list_tenant_in(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parent: Option<&str>,
    ) -> Result<Vec<Value>, ClientError> {
        let path = placed(api, c, c.list_path, parent)?;
        self.list_parent = Some(path);
        let listed = self.list_tenant_at(api, c);
        self.list_parent = None;
        listed
    }

    /// Lists the items of every parent in `parents` (the id and the name
    /// of each) and gives each item the name of its parent under the key
    /// `TenantCollection::within` names, which the API does not list.
    ///
    /// A collection no tenant was seen to answer may not exist below every
    /// object (a hub cluster below a branch site): a parent that answers
    /// 400 or 404 is taken to hold none, and its name is in the second
    /// part of the result, so the caller can say which parents gave
    /// nothing. When the first `REFUSALS_IN_A_ROW` parents all answer so,
    /// or every parent does, the listing itself is not served and the
    /// first refusal is the error; the other parents are then not asked.
    ///
    /// The first page of each parent's listing goes through the prefetch
    /// workers, the first parents on their own so that a family the tenant
    /// does not serve costs no more than those requests.
    pub fn list_within(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parents: &[(String, String)],
    ) -> Result<(Vec<Value>, Vec<String>), ClientError> {
        let Some(within) = c.within else {
            return Err(ClientError::BadArgument(format!(
                "a {} of tenant {} belongs to no other object",
                c.noun, api.name
            )));
        };
        let mut all = Vec::new();
        let mut first_refusal: Option<ClientError> = None;
        let mut refused: Vec<String> = Vec::new();
        let mut answered = false;
        let probe = parents.len().min(REFUSALS_IN_A_ROW);
        self.prefetch_within(api, c, &parents[..probe])?;
        for (at, (id, name)) in parents.iter().enumerate() {
            if at == probe {
                self.prefetch_within(api, c, &parents[probe..])?;
            }
            let listed = self.list_tenant_in(api, c, Some(id));
            let mut items = match listed {
                Err(
                    e @ (ClientError::Status {
                        status: 400 | 404, ..
                    }
                    | ClientError::TenantApiUnavailable {
                        status: 400 | 404, ..
                    }),
                ) if c.unseen => {
                    first_refusal.get_or_insert(e);
                    refused.push(name.clone());
                    if !answered && refused.len() >= REFUSALS_IN_A_ROW {
                        break;
                    }
                    continue;
                }
                other => other?,
            };
            answered = true;
            for item in &mut items {
                if let Some(fields) = item.as_object_mut() {
                    fields.insert(within.key.to_string(), Value::from(name.as_str()));
                }
            }
            all.append(&mut items);
        }
        match (answered, first_refusal) {
            (false, Some(e)) => Err(e),
            _ => Ok((all, refused)),
        }
    }

    /// Sends the first page request of the listing of `c` below each of
    /// `parents` on the worker threads. Nothing is sent ahead for a list
    /// shape whose first request this does not know, for a request that
    /// needs a header of its own, or before the session call of the API
    /// was made with the present token; the listing is then read in order.
    fn prefetch_within(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parents: &[(String, String)],
    ) -> Result<(), ClientError> {
        if self.workers.is_none() || parents.len() < 2 {
            return Ok(());
        }
        if api.region_header.is_some() || !c.headers.is_empty() {
            return Ok(());
        }
        let size = self.tenant_page_size.unwrap_or(api.page_size).to_string();
        let mut query = c.query.to_vec();
        match c.paging.unwrap_or(api.paging) {
            Paging::Whole | Paging::Object | Paging::Single { size: None, .. } => {}
            Paging::Single {
                size: Some(param), ..
            } => query.push((param, size.as_str())),
            Paging::Skip => query.extend([("skip", "0"), ("limit", size.as_str())]),
            Paging::Offset { limit } => query.extend([("offset", "0"), (limit, size.as_str())]),
            _ => return Ok(()),
        }
        let mut urls = Vec::new();
        for (id, _) in parents {
            let path = placed(api, c, c.list_path, Some(id))?;
            if let Some((name, _)) = session_of(api.base_url, &path) {
                let token = self.auth.token(self.transport.as_ref())?;
                if self.sessions.get(name) != Some(&token) {
                    return Ok(());
                }
            }
            urls.push(match query.is_empty() {
                true => format!("{}{path}", api.base_url),
                false => format!("{}{path}?{}", api.base_url, http::encode_pairs(&query)),
            });
        }
        self.prefetch_urls(urls)
    }

    /// The path a list request of `c` goes to.
    fn list_path_of(&self, c: &TenantCollection) -> String {
        self.list_parent
            .clone()
            .unwrap_or_else(|| c.list_path.to_string())
    }

    fn list_tenant_at(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<Value>, ClientError> {
        let size = self.tenant_page_size.unwrap_or(api.page_size);
        match c.paging.unwrap_or(api.paging) {
            Paging::OffsetWithTotal => {
                let usual = std::mem::replace(&mut self.page_size, size);
                let path = self.list_path_of(c);
                let absent =
                    |status| api.absent(status) || (status == 401 && api.refused_token_is_absent());
                let listed = self.list_paged_in(&path, c.query, &absent);
                self.page_size = usual;
                listed
            }
            Paging::OffsetWithTotalItems => self.list_total_items(api, c),
            Paging::Single { size: param, count } => self.list_single(api, c, param, count, false),
            Paging::Whole => self.list_single(api, c, None, Some("count"), true),
            Paging::SpringPage => self.list_spring(api, c),
            Paging::Offset { limit } => self.list_offset(api, c, "offset", limit),
            Paging::Skip => self.list_offset(api, c, "skip", "limit"),
            Paging::Cursor => self.list_cursor(api, c),
            Paging::Object => self.list_object(api, c),
        }
    }

    /// One GET of a tenant-level listing. A status of `absent_when` on the
    /// first page means the tenant does not have the product.
    fn tenant_page(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        query: &[(&str, &str)],
        first: bool,
    ) -> Result<Value, ClientError> {
        let path = &self.list_path_of(c);
        let headers = self.headers_of(api, c)?;
        let asked = self.send_with(api.base_url, Method::Get, path, query, None, &headers);
        let resp = match asked {
            Err(ClientError::Status {
                status,
                body,
                path: failed,
                ..
            }) if first && api.absent(status) => {
                return Err(ClientError::TenantApiUnavailable {
                    path: failed,
                    status,
                    body,
                })
            }
            // A fresh token refused on the first request of a product API:
            // the config API takes that token, so the service account has
            // no role for this product, or the tenant does not have it. A
            // later page or a read by id still fails with the 401.
            Err(ClientError::Unauthorized {
                path: failed, body, ..
            }) if first && api.refused_token_is_absent() => {
                return Err(ClientError::TenantApiUnavailable {
                    path: failed,
                    status: 401,
                    body,
                })
            }
            other => other?,
        };
        parse_body(Method::Get, path, &resp)
    }

    /// A listing that answers only for the names it is asked about
    /// (`TenantCollection::asks_for`), as the one item `{data: {name:
    /// [value]}}`. It sends one request for each name and none without a
    /// name. The API splits the parameter at commas, so a name that holds
    /// one is asked for in the path.
    ///
    /// The second part of the result holds the names the API cannot be
    /// asked about: an empty one, and one whose path it answers with 404.
    /// Any other refusal is an error, because the API gave the names, and
    /// so is an answer without the name, whose values would be missing.
    pub fn list_named(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        param: &str,
        names: &BTreeSet<String>,
    ) -> Result<(Vec<Value>, Vec<String>), ClientError> {
        let mut all = BTreeMap::new();
        let mut unasked = Vec::new();
        for name in names {
            let values = if name.is_empty() {
                unasked.push(name.clone());
                continue;
            } else if name.contains(',') {
                let path = format!("{}/{}", c.list_path, crate::http::percent_encode(name));
                self.list_parent = Some(path);
                let body = self.tenant_page(api, c, c.query, false);
                self.list_parent = None;
                let body = match body {
                    Err(ClientError::Status { status: 404, .. }) => {
                        unasked.push(name.clone());
                        continue;
                    }
                    other => other?,
                };
                (body["name"].as_str() == Some(name)).then(|| body["values"].clone())
            } else {
                let mut query = c.query.to_vec();
                query.push((param, name));
                let body = self.tenant_page(api, c, &query, false)?;
                body["data"].get(name).cloned()
            };
            let Some(values @ Value::Array(_)) = values else {
                return Err(ClientError::InvalidJson {
                    method: Method::Get,
                    path: c.list_path.to_string(),
                    msg: "the response does not hold the values of the name it was asked for"
                        .to_string(),
                });
            };
            all.insert(name.clone(), values);
        }
        let data = Value::Object(all);
        let item = Value::Object(BTreeMap::from([("data".to_string(), data)]));
        Ok((vec![item], unasked))
    }

    /// `Paging::Object`: one request whose answer is the one item. It gets
    /// `scope::SINGLE_NAME` as its name when it has none, and an empty
    /// object is no item. Anything but an object is `InvalidJson`.
    fn list_object(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<Value>, ClientError> {
        let body = self.tenant_page(api, c, c.query, true)?;
        let Value::Object(mut fields) = body else {
            return Err(ClientError::InvalidJson {
                method: Method::Get,
                path: c.list_path.to_string(),
                msg: "the response is not an object".to_string(),
            });
        };
        if fields.is_empty() {
            return Ok(Vec::new());
        }
        fields
            .entry(c.name_key.to_string())
            .or_insert_with(|| Value::from(scope::SINGLE_NAME));
        Ok(vec![Value::Object(fields)])
    }

    /// `Paging::Single`: one request, whose items are under `list_key` or
    /// are the answer itself.
    fn list_single(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        size: Option<&str>,
        count: Option<&str>,
        whole: bool,
    ) -> Result<Vec<Value>, ClientError> {
        let path = c.list_path;
        let limit = self.tenant_page_size.unwrap_or(api.page_size);
        let shown = limit.to_string();
        let mut query = c.query.to_vec();
        if let Some(param) = size {
            query.push((param, shown.as_str()));
        }
        let mut body = self.tenant_page(api, c, &query, true)?;
        let counted = count.and_then(|k| body.get(k)).and_then(Value::as_u64);
        let total = body.get("total_count").and_then(Value::as_u64);
        let more = match body.get("next_query") {
            None | Some(Value::Null) => false,
            Some(Value::Object(fields)) => !fields.is_empty(),
            Some(Value::String(text)) => !text.is_empty(),
            Some(_) => true,
        };
        let items = match &mut body {
            Value::Array(items) => std::mem::take(items),
            other => tenant_items(other, c, 0)?,
        };
        check_objects(&items, c, 0)?;
        let fail = |msg: String| ClientError::Pagination {
            path: path.to_string(),
            msg,
        };
        if let Some(counted) = counted.filter(|n| *n != items.len() as u64) {
            return Err(fail(format!(
                "the response holds {} items and says {counted}",
                items.len()
            )));
        }
        if let (true, Some(total)) = (whole, total.filter(|n| *n != items.len() as u64)) {
            return Err(fail(format!(
                "the response holds {} items and says total_count {total}",
                items.len()
            )));
        }
        if whole && more {
            return Err(fail(format!(
                "the response holds {} items and a next_query, so more exist",
                items.len()
            )));
        }
        if size.is_some() && items.len() >= limit {
            return Err(fail(format!(
                "the response holds {} items, as many as were asked for, so it may be cut off",
                items.len()
            )));
        }
        Ok(items)
    }

    /// `Paging::SpringPage`: `page`, `size`, and `sort=<id key>,asc` in the
    /// query, and paging until `total_elements` items have arrived. Without
    /// a sort the live DLP API answered pages that overlap. An echoed page
    /// `number` that differs from the request, a total that changes, an
    /// empty page before the total is reached, a page identical to the one
    /// before, an id seen twice, and more items than the total are errors.
    /// The server may answer with a smaller page than was asked for (the
    /// DLP API caps `size` at 50) and says so in `size`: that size must stay
    /// the same, no page may hold more, and a page before the last must
    /// hold exactly that many.
    fn list_spring(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<Value>, ClientError> {
        let path = c.list_path;
        let fail = |msg: String| ClientError::Pagination {
            path: path.to_string(),
            msg,
        };
        let size = self.tenant_page_size.unwrap_or(api.page_size).to_string();
        let sort = format!("{},asc", c.id_key);
        let mut items: Vec<Value> = Vec::new();
        let mut prev: Vec<Value> = Vec::new();
        let mut first_total: Option<u64> = None;
        let mut first_size: Option<u64> = None;
        let mut ids = std::collections::HashSet::new();
        for page_number in 0..self.max_pages {
            let shown = page_number.to_string();
            let mut query = c.query.to_vec();
            query.extend([("page", shown.as_str()), ("size", size.as_str())]);
            if !c.id_key.is_empty() {
                query.push(("sort", sort.as_str()));
            }
            let mut body = self.tenant_page(api, c, &query, page_number == 0)?;
            let total = ["total_elements", "totalElements"]
                .iter()
                .find_map(|k| body.get(k).and_then(Value::as_u64))
                .ok_or_else(|| fail("the response has no total_elements".to_string()))?;
            match first_total {
                None => first_total = Some(total),
                Some(first) if first != total => {
                    return Err(fail(format!(
                        "total_elements changed from {first} to {total} during the listing; the \
                         collection changed while it was being read, so retry"
                    )))
                }
                Some(_) => {}
            }
            if let Some(n) = body.get("number").and_then(Value::as_u64) {
                if n != page_number as u64 {
                    return Err(fail(format!(
                        "requested page {page_number} but the response says page {n}"
                    )));
                }
            }
            let page = tenant_items(&mut body, c, items.len())?;
            check_objects(&page, c, items.len())?;
            if page.is_empty() {
                return match (items.len() as u64) < total {
                    true => Err(fail(format!(
                        "server returned an empty page after {} of {total} items",
                        items.len()
                    ))),
                    false => Ok(items),
                };
            }
            if page == prev {
                return Err(fail(format!(
                    "page {page_number} repeats the previous page; the server may be ignoring \
                     the page number"
                )));
            }
            check_ids(&page, c, &mut ids).map_err(fail)?;
            let echoed = body.get("size").and_then(Value::as_u64);
            if let Some(echoed) = echoed {
                match first_size {
                    None => first_size = Some(echoed),
                    Some(first) if first != echoed => {
                        return Err(fail(format!(
                            "the page size changed from {first} to {echoed} during the listing"
                        )))
                    }
                    Some(_) => {}
                }
                if page.len() as u64 > echoed {
                    return Err(fail(format!(
                        "page {page_number} holds {} items, but the response says size {echoed}",
                        page.len()
                    )));
                }
            }
            items.extend_from_slice(&page);
            let got = items.len() as u64;
            if got > total {
                return Err(fail(format!(
                    "{got} items arrived, but the response says total_elements {total}"
                )));
            }
            if got == total {
                return Ok(items);
            }
            if let Some(echoed) = echoed.filter(|e| (page.len() as u64) < *e) {
                return Err(fail(format!(
                    "page {page_number} holds {} items before the end, but the response says \
                     size {echoed}",
                    page.len()
                )));
            }
            prev = page;
        }
        Err(fail(format!(
            "stopped after {} pages and {} items without reaching the end",
            self.max_pages,
            items.len()
        )))
    }

    /// `Paging::Offset`: `offset` and the page size under `limit`, until a
    /// page holds fewer items than were asked for. A page identical to the
    /// one before and an id seen twice are errors. When the answer has a
    /// numeric `total`, it must stay the same on every page and equal the
    /// number of items at the end; an answer without one is taken as it is.
    fn list_offset(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        skip: &str,
        limit: &str,
    ) -> Result<Vec<Value>, ClientError> {
        let path = c.list_path;
        let fail = |msg: String| ClientError::Pagination {
            path: path.to_string(),
            msg,
        };
        let size = self.tenant_page_size.unwrap_or(api.page_size);
        let shown = size.to_string();
        let mut items: Vec<Value> = Vec::new();
        let mut prev: Vec<Value> = Vec::new();
        let mut ids = std::collections::HashSet::new();
        let mut first_total: Option<u64> = None;
        // The total of each page counts that page (`page_total`).
        let mut per_page = false;
        for _ in 0..self.max_pages {
            let offset = items.len();
            let off = offset.to_string();
            let mut query = c.query.to_vec();
            query.extend([(skip, off.as_str()), (limit, shown.as_str())]);
            let mut body = self.tenant_page(api, c, &query, offset == 0)?;
            let total = body.get("total").and_then(Value::as_u64).or_else(|| {
                body.get("pagination")
                    .and_then(|p| p.get("total_items"))
                    .and_then(Value::as_u64)
            });
            let page = tenant_items(&mut body, c, offset)?;
            check_objects(&page, c, offset)?;
            let counted = page.len() as u64;
            match (first_total, total) {
                (None, Some(total)) => {
                    first_total = Some(total);
                    per_page = c.page_total && page.len() == size && total == counted;
                }
                (Some(first), Some(total)) if per_page => {
                    if total != counted && total != first {
                        return Err(fail(format!(
                            "the page at offset {offset} holds {counted} items, but the \
                             response says total {total}"
                        )));
                    }
                }
                (Some(first), Some(total)) if first != total => {
                    return Err(fail(format!(
                        "total changed from {first} to {total} during the listing; the \
                         collection changed while it was being read, so retry"
                    )))
                }
                (Some(first), None) => {
                    return Err(fail(format!(
                        "the page at offset {offset} has no total, where the first page said \
                         {first}; the listing cannot be known to be whole"
                    )))
                }
                _ => {}
            }
            if !page.is_empty() && page == prev {
                return Err(fail(format!(
                    "page at offset {offset} repeats the previous page; the server may be \
                     ignoring offset"
                )));
            }
            check_ids(&page, c, &mut ids).map_err(fail)?;
            let short = page.len() < size;
            items.extend_from_slice(&page);
            if let Some(total) = first_total.filter(|t| !per_page && (items.len() as u64) > *t) {
                return Err(fail(format!(
                    "{} items arrived by offset {offset}, more than the total of {total}",
                    items.len()
                )));
            }
            if short {
                if per_page {
                    return Ok(items);
                }
                return match first_total.filter(|t| *t != items.len() as u64) {
                    Some(total) => Err(fail(format!(
                        "{} items arrived, but the response says total {total}",
                        items.len()
                    ))),
                    None => Ok(items),
                };
            }
            prev = page;
        }
        Err(fail(format!(
            "stopped after {} pages and {} items without reaching the end",
            self.max_pages,
            items.len()
        )))
    }

    /// `Paging::Cursor`: `limit`, and from the second page on the `cursor`
    /// the page before gave. A page that says there is a next one without
    /// a cursor, a cursor seen before, and an id seen twice are errors.
    fn list_cursor(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<Value>, ClientError> {
        let path = c.list_path;
        let fail = |msg: String| ClientError::Pagination {
            path: path.to_string(),
            msg,
        };
        let size = self.tenant_page_size.unwrap_or(api.page_size).to_string();
        let mut items: Vec<Value> = Vec::new();
        let mut ids = std::collections::HashSet::new();
        let mut cursors = std::collections::HashSet::new();
        let mut cursor: Option<String> = None;
        // The first page says how many items exist, when it says so.
        let mut total: Option<u64> = None;
        for _ in 0..self.max_pages {
            let mut query = c.query.to_vec();
            query.push(("limit", size.as_str()));
            if let Some(cursor) = &cursor {
                query.push(("cursor", cursor.as_str()));
            }
            let mut body = self.tenant_page(api, c, &query, cursor.is_none())?;
            let info = body.get("pageInfo");
            let more = match info.and_then(|i| i.get("hasNextPage")) {
                Some(Value::Bool(more)) => *more,
                _ => return Err(fail("the response has no pageInfo.hasNextPage".to_string())),
            };
            let next = info
                .and_then(|i| i.get("cursor"))
                .and_then(Value::as_str)
                .filter(|next| !next.is_empty())
                .map(str::to_string);
            if cursor.is_none() {
                total = info
                    .and_then(|i| i.get("totalCount"))
                    .and_then(Value::as_u64);
            }
            let page = tenant_items(&mut body, c, items.len())?;
            check_objects(&page, c, items.len())?;
            check_ids(&page, c, &mut ids).map_err(fail)?;
            items.extend(page);
            if !more {
                return match total.filter(|n| *n != items.len() as u64) {
                    Some(n) => Err(fail(format!(
                        "{} items arrived, but the first page says totalCount {n}",
                        items.len()
                    ))),
                    None => Ok(items),
                };
            }
            let Some(next) = next else {
                return Err(fail(
                    "the response says there is a next page and gives no cursor".to_string(),
                ));
            };
            if !cursors.insert(next.clone()) {
                return Err(fail(
                    "the response repeats a cursor; the server may be ignoring it".to_string(),
                ));
            }
            cursor = Some(next);
        }
        Err(fail(format!(
            "stopped after {} pages and {} items without reaching the end",
            self.max_pages,
            items.len()
        )))
    }

    /// `Paging::OffsetWithTotalItems` (see `list_tenant`).
    fn list_total_items(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<Value>, ClientError> {
        let path = c.list_path;
        let fail = |msg: String| ClientError::Pagination {
            path: path.to_string(),
            msg,
        };
        let invalid = |msg: String| ClientError::InvalidJson {
            method: Method::Get,
            path: path.to_string(),
            msg,
        };
        let limit = self.tenant_page_size.unwrap_or(api.page_size).to_string();
        let mut items: Vec<Value> = Vec::new();
        let mut prev: Vec<Value> = Vec::new();
        let mut first_total: Option<u64> = None;
        let mut seen_ids = std::collections::HashSet::new();
        for _ in 0..self.max_pages {
            let offset = items.len();
            let off = offset.to_string();
            let mut query = c.query.to_vec();
            query.extend([("offset", off.as_str()), ("limit", limit.as_str())]);
            let mut body = self.tenant_page(api, c, &query, offset == 0)?;
            let pagination = body.get("pagination");
            let total = pagination
                .and_then(|p| p.get("total_items"))
                .and_then(Value::as_u64)
                .ok_or_else(|| fail("the response has no pagination.total_items".to_string()))?;
            match first_total {
                None => first_total = Some(total),
                Some(first) if first != total => {
                    return Err(fail(format!(
                        "total_items changed from {first} to {total} during the listing; the \
                         collection changed while it was being read, so retry"
                    )))
                }
                Some(_) => {}
            }
            if let Some(skip) = pagination
                .and_then(|p| p.get("skip"))
                .and_then(Value::as_u64)
            {
                if skip != offset as u64 {
                    return Err(fail(format!(
                        "requested offset {offset} but the response says skip {skip}"
                    )));
                }
            }
            let next = body.get("next_offset").and_then(Value::as_u64);
            let page = match body.get_mut(c.list_key).map(Value::take) {
                Some(Value::Array(page)) => page,
                _ => return Err(invalid(format!("response has no \"{}\" array", c.list_key))),
            };
            if let Some(i) = page.iter().position(|v| v.as_object().is_none()) {
                return Err(invalid(format!(
                    "item {} in \"{}\" is not an object",
                    offset + i,
                    c.list_key
                )));
            }
            if page.is_empty() {
                return match (offset as u64) < total {
                    true => Err(fail(format!(
                        "server returned an empty page after {offset} of {total} items"
                    ))),
                    false => Ok(items),
                };
            }
            if page == prev {
                return Err(fail(format!(
                    "page at offset {offset} repeats the previous page; the server may be \
                     ignoring offset"
                )));
            }
            for id in page
                .iter()
                .filter_map(|i| i.get(c.id_key).and_then(Value::as_str))
            {
                if !seen_ids.insert(id.to_string()) {
                    return Err(fail(format!(
                        "an item id appeared more than once by offset {offset}; the collection \
                         changed while it was being read, so retry"
                    )));
                }
            }
            items.extend_from_slice(&page);
            let got = items.len() as u64;
            if got > total {
                return Err(fail(format!(
                    "{got} items arrived, but the response says total_items {total}"
                )));
            }
            if got == total {
                return match next {
                    Some(n) if n != 0 => Err(fail(format!(
                        "all {total} items arrived, but the response says next_offset {n}"
                    ))),
                    _ => Ok(items),
                };
            }
            if let Some(n) = next.filter(|n| *n != got) {
                return Err(fail(format!(
                    "{got} of {total} items arrived, but the response says next_offset {n}"
                )));
            }
            prev = page;
        }
        Err(fail(format!(
            "stopped after {} pages and {} items without reaching the end",
            self.max_pages,
            items.len()
        )))
    }

    /// Reads each of `items` by its id (`GET <list_path>/<id>`, or below
    /// `detail_path`) and adds the fields of `TenantCollection::detail`
    /// that the listing left out (`TenantCollection::merge_detail`). An
    /// item that is not read by id (`reads_detail`) is left as it is. An
    /// item that should be read and has no id of the collection's shape,
    /// and an answer of another shape, are `InvalidJson`, because the item
    /// would otherwise reach the snapshot without its details. The
    /// requests go through the prefetch workers first.
    ///
    /// A list the answer holds in pages (`detail_pages`) is read to its
    /// total. When a later page cannot be read or does not fit the pages
    /// before it, what was read is kept with the total next to it, and the
    /// returned lines say for which object and how much is missing.
    pub fn tenant_details(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        items: &mut [Value],
    ) -> Result<Vec<String>, ClientError> {
        if let Some((segment, key)) = c.download {
            for item in items.iter_mut() {
                let id = item.get(c.id_key).and_then(Value::as_str);
                let Some(id) = id.and_then(|id| id_segment(c, id).ok()) else {
                    continue;
                };
                let path = format!("{}/{id}/{segment}", c.list_path);
                let resp = self.send_to(api.base_url, Method::Get, &path, &[], None)?;
                let text = String::from_utf8_lossy(&resp.body).into_owned();
                if let Some(fields) = item.as_object_mut() {
                    fields.insert(key.to_string(), Value::from(text));
                }
            }
        }
        if c.detail.is_empty() {
            return Ok(Vec::new());
        }
        let first_query: Vec<(&str, String)> = match c.detail_pages {
            Some(pages) => vec![
                (pages.limit.0, pages.limit.1.to_string()),
                (pages.offset, "0".to_string()),
            ],
            None => Vec::new(),
        };
        let paths: Vec<Option<String>> = items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                if !c.reads_detail(item) {
                    return Ok(None);
                }
                let id = item
                    .get(c.id_key)
                    .and_then(Value::as_str)
                    .and_then(|id| id_segment(c, id).ok());
                // A folder the listing gives without an id keeps what the
                // listing says of it; discovery reads the same listing.
                if id.is_none() && c.is_folders {
                    return Ok(None);
                }
                let id = id.ok_or_else(|| ClientError::InvalidJson {
                    method: Method::Get,
                    path: c.list_path.to_string(),
                    msg: format!(
                        "item {i} has no `{}` of the form the collection's ids have, so it \
                             cannot be read by id for {}",
                        c.id_key,
                        c.detail.join(", ")
                    ),
                })?;
                let below = match c.detail_path {
                    "" => c.list_path,
                    path => path,
                };
                Ok(Some(format!("{below}/{id}")))
            })
            .collect::<Result<_, ClientError>>()?;
        let query_text = |query: &[(&str, String)]| -> String {
            let pairs: Vec<String> = query.iter().map(|(k, v)| format!("{k}={v}")).collect();
            match pairs.is_empty() {
                true => String::new(),
                false => format!("?{}", pairs.join("&")),
            }
        };
        let urls: Vec<String> = paths
            .iter()
            .flatten()
            .map(|path| format!("{}{path}{}", api.base_url, query_text(&first_query)))
            .collect();
        self.prefetch_urls(urls)?;
        let mut partial = Vec::new();
        for (item, path) in items.iter_mut().zip(&paths) {
            let Some(path) = path else { continue };
            let unreadable = |reason: String| ClientError::InvalidJson {
                method: Method::Get,
                path: path.clone(),
                msg: reason,
            };
            let borrowed: Vec<(&str, &str)> =
                first_query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let resp = self.send_to(api.base_url, Method::Get, path, &borrowed, None)?;
            let detail = parse_body(Method::Get, path, &resp)?;
            c.merge_detail(item, detail).map_err(unreadable)?;
            let Some(pages) = c.detail_pages else {
                continue;
            };
            // The first page is in the item now. The pages after it are
            // read until the list holds as many entries as its total.
            let page_of = |item: &Value| -> Option<(usize, u64)> {
                let list = item.get(pages.key)?;
                let entries = list.get(pages.items)?.as_array()?.len();
                Some((entries, list.get(pages.total)?.as_u64()?))
            };
            let Some((mut read, total)) = page_of(item) else {
                return Err(unreadable(format!(
                    "`{}` is no page with `{}` and a numeric `{}`",
                    pages.key, pages.items, pages.total
                )));
            };
            let name = c.name_of(item).unwrap_or_default().to_string();
            let mut prev: Option<Value> = item
                .get(pages.key)
                .and_then(|list| list.get(pages.items))
                .cloned();
            let mut why: Option<String> = None;
            let mut requests = 1;
            while (read as u64) < total && why.is_none() {
                if requests >= self.max_pages {
                    why = Some(format!("stopped after {requests} pages"));
                    break;
                }
                requests += 1;
                let offset = read.to_string();
                let size = pages.limit.1.to_string();
                let query = [
                    (pages.limit.0, size.as_str()),
                    (pages.offset, offset.as_str()),
                ];
                let next = self
                    .send_to(api.base_url, Method::Get, path, &query, None)
                    .and_then(|resp| parse_body(Method::Get, path, &resp));
                let next = match next {
                    Ok(next) => next,
                    // The connection, the token, and the rate limit are
                    // failures of the export as everywhere.
                    Err(
                        e @ ClientError::Status {
                            status: 401 | 429, ..
                        },
                    ) => return Err(e),
                    Err(e @ (ClientError::Status { .. } | ClientError::InvalidJson { .. })) => {
                        why = Some(e.to_string());
                        break;
                    }
                    Err(e) => return Err(e),
                };
                let mut page = Value::Object(json::Map::new());
                let more = c
                    .merge_detail(&mut page, next)
                    .ok()
                    .and_then(|()| page_of(&page));
                match more {
                    Some((0, _)) => why = Some("a page before the total was empty".to_string()),
                    Some((_, other)) if other != total => {
                        why = Some(format!("the total changed from {total} to {other}"));
                    }
                    Some((entries, _)) if (read + entries) as u64 > total => {
                        why = Some("the pages hold more entries than the total".to_string());
                    }
                    Some((_, _))
                        if page.get(pages.key).and_then(|list| list.get(pages.items))
                            == prev.as_ref() =>
                    {
                        why = Some("a page repeats the one before it".to_string());
                    }
                    Some((entries, _)) => {
                        let added = page
                            .get_mut(pages.key)
                            .and_then(|list| list.get_mut(pages.items))
                            .map(Value::take);
                        prev = added.clone();
                        let held = item
                            .get_mut(pages.key)
                            .and_then(|list| list.get_mut(pages.items));
                        if let (Some(Value::Array(held)), Some(Value::Array(mut added))) =
                            (held, added)
                        {
                            held.append(&mut added);
                        }
                        read += entries;
                    }
                    None => why = Some("a page had another shape".to_string()),
                }
            }
            if let Some(why) = why {
                partial.push(format!(
                    "`{}` of {} `{}` holds {read} of {total} entries, because a later page could \
                     not be read ({})",
                    pages.key,
                    c.noun,
                    crate::text::printable(&name),
                    crate::text::printable(&why)
                ));
            }
        }
        Ok(partial)
    }

    /// Creates an object in a tenant-level collection: `POST <create_path>`
    /// with `body`, which the caller builds with
    /// `TenantCollection::write_body`, as an array of the one object when
    /// the collection is `wrap`. Returns what the answer says of the stored
    /// object (see `TenantCollection::create_reply`): the object, an object
    /// with only its id, or nothing. Sent once. A collection that is never
    /// created in, and a body with a value at a secret path, are refused
    /// before anything is sent.
    #[cfg(test)]
    pub fn tenant_create(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        body: &Value,
    ) -> Result<Option<Value>, ClientError> {
        self.tenant_create_in(api, c, None, body)
    }

    /// `tenant_create` for a collection whose objects belong to an object
    /// of another collection: `parent` is the id of that object, which the
    /// path holds (`TenantCollection::within`).
    pub fn tenant_create_in(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parent: Option<&str>,
        body: &Value,
    ) -> Result<Option<Value>, ClientError> {
        if !c.creates || c.create_path.is_empty() {
            return Err(never(api, c, "creates"));
        }
        tenant_body(c, body, true)?;
        let path = placed(api, c, c.create_path, parent)?;
        let mut body = body.clone();
        let mut path = kinded(c, &path, Some(&mut body), "")?;
        if let (Some(key), Some(fields)) = (c.path_name, body.as_object_mut()) {
            let named = fields.remove(key);
            let named = named.as_ref().and_then(Value::as_str).unwrap_or("");
            if named.trim().is_empty() || !scope::is_path_name(named) {
                return Err(ClientError::BadArgument(format!(
                    "a {} names no usable `{key}`",
                    c.noun
                )));
            }
            path = path.replace(scope::NAMED, &crate::http::percent_encode(named));
        }
        if let Some(fields) = body.as_object_mut() {
            for key in c.create_nulls {
                fields.entry(key.to_string()).or_insert(Value::Null);
            }
        }
        if c.whole_schema {
            self.fill_schema(api, c, parent, &mut body)?;
        }
        self.decode_given(c, &mut body);
        // A secret scmuggler made goes out in the encoding the request
        // wants; the plan and the passwords file hold the secret itself.
        if let Some(new) = c.new_secret.filter(|new| new.base64) {
            let encoded = new
                .made(&body)
                .and_then(Value::as_str)
                .map(|secret| crate::http::base64_encode(secret.as_bytes()));
            if let Some(encoded) = encoded {
                // Neither form may show in a server answer that quotes
                // the request.
                let made = new.made(&body).and_then(Value::as_str).map(str::to_string);
                self.also_hidden
                    .extend(made.into_iter().chain([encoded.clone()]));
                new.set(&mut body, Value::from(encoded));
            }
        }
        self.upload_assets(api, c, &mut body)?;
        let sent = wrapped(c, body);
        let headers = self.headers_of(api, c)?;
        let base = api.base_url;
        let trained = c.upload.is_some_and(|u| u.training.is_some());
        // What is there before the create is never cleaned up after it.
        let before = match trained {
            true => self.ids_of(api, c, parent)?,
            false => BTreeSet::new(),
        };
        self.uploading = c.upload;
        let method = method_of(c.create_verb);
        let resp = self.send_with(base, method, &path, c.write_query, Some(&sent), &headers);
        self.uploading = None;
        if trained && matches!(&resp, Err(ClientError::Status { status: 400, .. })) {
            self.drop_half_made(api, c, parent, &sent, &before);
        }
        tenant_reply(c, c.create_reply, method, &path, &resp?)
    }

    /// Uploads each file `body` names by its path (`scope::Asset`: where
    /// the plan put `{path, sha256}` in the place of an id) and puts the id
    /// the upload gave there. A file that changed since the plan was made
    /// is refused, and a file two objects name is sent once.
    fn upload_assets(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        body: &mut Value,
    ) -> Result<(), ClientError> {
        let mut failed = None;
        c.each_asset_mut(body, &mut |_, asset, named| {
            if failed.is_some() || named.as_object().is_none() {
                return None;
            }
            match self.upload_asset(api, asset, named) {
                Ok(id) => Some(Value::from(id)),
                Err(e) => {
                    failed = Some(e);
                    None
                }
            }
        });
        failed.map_or(Ok(()), Err)
    }

    fn upload_asset(
        &mut self,
        api: &TenantApi,
        asset: &'static scope::Asset,
        named: &Value,
    ) -> Result<String, ClientError> {
        let told = |key: &str| {
            named
                .get(key)
                .and_then(Value::as_str)
                .filter(|_| !asset.path.is_empty())
        };
        let (Some(path), Some(digest)) = (told("path"), told("sha256")) else {
            return Err(ClientError::BadArgument(format!(
                "no file is named for the {}",
                asset.what
            )));
        };
        let file = training_file(path).map_err(ClientError::BadArgument)?;
        if file.path != path || file.digest != digest {
            return Err(ClientError::BadArgument(format!(
                "{} changed since the plan was made",
                crate::text::printable(path)
            )));
        }
        let key = (asset.path, file.path.clone(), file.digest.clone());
        if let Some(id) = self.uploaded.get(&key) {
            return Ok(id.clone());
        }
        let kind = match file
            .name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
        {
            Some(e) if e == "png" => "image/png",
            Some(e) if e == "jpg" || e == "jpeg" => "image/jpeg",
            Some(e) if e == "gif" => "image/gif",
            Some(e) if e == "svg" => "image/svg+xml",
            Some(e) if e == "html" || e == "htm" => "text/html",
            Some(e) if e == "pac" || e == "dat" || e == "js" => "application/x-ns-proxy-autoconfig",
            _ => "application/octet-stream",
        };
        let digest = crate::sha256::sha256(&[file.bytes.as_slice()]);
        let boundary = format!("scmuggler-{}", crate::sha256::hex(&digest));
        let mut form = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; \
             filename=\"{}\"\r\nContent-Type: {kind}\r\n\r\n",
            file.name
        )
        .into_bytes();
        form.extend_from_slice(&file.bytes);
        form.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let mut headers = self.api_headers(api)?;
        headers.extend(asset.headers.iter().map(|(k, v)| (*k, v.to_string())));
        self.form = Some((format!("multipart/form-data; boundary={boundary}"), form));
        let sent = self.send_with(api.base_url, Method::Post, asset.path, &[], None, &headers);
        self.form = None;
        let answer = parse_body(Method::Post, asset.path, &sent?)?;
        let Some(id) = answer[asset.reply].as_str().filter(|id| !id.is_empty()) else {
            return Err(ClientError::InvalidJson {
                method: Method::Post,
                path: asset.path.to_string(),
                msg: format!("the response holds no `{}`", asset.reply),
            });
        };
        self.uploaded.insert(key, id.to_string());
        Ok(id.to_string())
    }

    /// Deletes the object that a refused create with training files left
    /// behind: the DLP API answers HTTP 400 for a file it cannot use and
    /// keeps the document type, untrained (seen live), and the next run
    /// would take it for the snapshot's. Only one object of that name that
    /// was not there right before the create (`before`) is deleted. A
    /// failure here changes nothing about the refusal that is reported.
    fn drop_half_made(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parent: Option<&str>,
        sent: &Value,
        before: &BTreeSet<String>,
    ) {
        let Some(name) = c.key_of(sent) else { return };
        let Ok(listed) = self.list_tenant_in(api, c, parent) else {
            return;
        };
        let new: Vec<&str> = listed
            .iter()
            .filter(|v| !c.is_locked(v) && c.key_of(v).as_deref() == Some(name.as_str()))
            .filter_map(|v| v.get(c.id_key)?.as_str())
            .filter(|id| !before.contains(*id))
            .collect();
        if let [id] = new.as_slice() {
            let _ = self.tenant_delete_in(api, c, parent, id, &name);
        }
    }

    /// The ids of the objects a tenant-level collection holds now.
    fn ids_of(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parent: Option<&str>,
    ) -> Result<BTreeSet<String>, ClientError> {
        let listed = self.list_tenant_in(api, c, parent)?;
        let ids = listed.iter().filter_map(|v| v.get(c.id_key)?.as_str());
        Ok(ids.map(str::to_string).collect())
    }

    /// Turns the secrets of a tenant-level body that are in the plain form
    /// (values of the file of missing secrets) into their text, at the
    /// collection's secret paths alone, and keeps each text out of a
    /// server answer that quotes the request.
    fn decode_given(&mut self, c: &TenantCollection, body: &mut Value) {
        let mut given = false;
        crate::snapshot::each_secret_mut(body, c.secrets, &[], &mut |_, value| {
            let text = crate::snapshot::plain_text(value)?;
            given = true;
            Some(Value::from(text))
        });
        let mut urls = Vec::new();
        c.each_secret_url(body, &mut |url| {
            let text = crate::snapshot::plain_text(&Value::from(url))?;
            urls.push(text.clone());
            Some(text)
        });
        if !urls.is_empty() {
            let mut held = json::Map::new();
            let urls = urls.into_iter().map(Value::from).collect();
            held.insert("url".to_string(), Value::Array(urls));
            self.also_hidden.extend(crate::snapshot::secrets_to_hide(
                &Value::Object(held),
                &["url"],
            ));
        }
        // The texts, and the credential parts of a URL among them.
        if given {
            self.also_hidden
                .extend(crate::snapshot::secrets_to_hide(body, c.secrets));
        }
    }

    /// Adds to a create body the keys that a listed object of the
    /// collection has and the body lacks (`TenantCollection::whole_schema`).
    /// A collection that lists nothing, or that the API does not list,
    /// leaves the body as it is. For a collection whose objects belong to
    /// a parent, the listed object is one of the same parent or, when that
    /// parent holds none, of the first other parent that holds one; what
    /// was found is kept for the next create of the collection.
    fn fill_schema(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parent: Option<&str>,
        body: &mut Value,
    ) -> Result<(), ClientError> {
        // One look per collection and run: what a listed object showed, or
        // that none was listed, is kept for the next create, with or
        // without a parent.
        let keys = match self.schemas.get(&(api.name, c.name)) {
            Some(known) => known.clone(),
            None => {
                let found = self.sample_keys(api, c, parent)?;
                self.schemas.insert((api.name, c.name), found.clone());
                found
            }
        };
        let (Some(keys), Some(fields)) = (keys, body.as_object_mut()) else {
            return Ok(());
        };
        for key in keys {
            if key.starts_with('_') || key == c.id_key || fields.contains_key(&key) {
                continue;
            }
            // The fill runs after the checks of the body, so it never adds
            // what those checks refuse: a key at a secret path, or one that
            // holds the id of another object. The other attributes of the
            // family go along as `null`, because the API refuses a create
            // that lacks one (seen live for `clone_from`, which the
            // registry never sends); the plan says so in a note.
            let mut probe = json::Map::new();
            probe.insert(key.clone(), Value::Null);
            if c.id_keys.contains(&key.as_str()) || c.has_secret(&Value::Object(probe)) {
                continue;
            }
            let flag = c
                .locked
                .iter()
                .any(|lock| matches!(lock, scope::Lock::Flag(k) if *k == key));
            let value = if flag {
                Value::Bool(false)
            } else {
                Value::Null
            };
            fields.insert(key, value);
        }
        Ok(())
    }

    /// The keys of one listed object of `c`, or `None` when the API lists
    /// none or does not list the collection.
    fn sample_keys(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parent: Option<&str>,
    ) -> Result<Option<Vec<String>>, ClientError> {
        // A listing that fails for a reason other than the connection or
        // the token says nothing about the schema, so the body stays.
        let soft = |listed: Result<Vec<Value>, ClientError>| match listed {
            Ok(items) => Ok(items),
            Err(
                ClientError::TenantApiUnavailable { .. }
                | ClientError::Status { .. }
                | ClientError::InvalidJson { .. }
                | ClientError::Pagination { .. },
            ) => Ok(Vec::new()),
            Err(e) => Err(e),
        };
        let keys = |items: &[Value]| {
            let sample = items.iter().find_map(Value::as_object)?;
            Some(sample.keys().cloned().collect::<Vec<String>>())
        };
        let own = soft(self.list_tenant_in(api, c, parent))?;
        if let Some(found) = keys(&own) {
            return Ok(Some(found));
        }
        let holder = c.within.and_then(|w| api.collection(w.parent));
        let Some(holder) = holder else {
            return Ok(None);
        };
        for other in soft(self.list_tenant(api, holder))? {
            let id = other.get(holder.id_key).and_then(Value::as_str);
            let Some(id) = id.filter(|id| Some(*id) != parent && id_segment(holder, id).is_ok())
            else {
                continue;
            };
            let listed = soft(self.list_tenant_in(api, c, Some(id)))?;
            if let Some(found) = keys(&listed) {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// Replaces an object of a tenant-level collection. The request names
    /// the object as `TenantCollection::update_at` says: `PUT
    /// <update_path>/<id>`, `PUT <update_path>/<name>`, or `PUT
    /// <update_path>` with the id or the name added to the body. With
    /// `TenantCollection::etag`, the object is read by id first and the PUT
    /// sends the etag that answer carries. Sent once; returns as
    /// `tenant_create` does.
    #[cfg(test)]
    pub fn tenant_update(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        id: &str,
        name: &str,
        body: &Value,
    ) -> Result<Option<Value>, ClientError> {
        self.tenant_update_in(api, c, None, id, name, body)
    }

    /// `tenant_update` for an object that belongs to the object with the
    /// id `parent` (`TenantCollection::within`).
    pub fn tenant_update_in(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parent: Option<&str>,
        id: &str,
        name: &str,
        body: &Value,
    ) -> Result<Option<Value>, ClientError> {
        if !c.changes || c.update_path.is_empty() {
            return Err(never(api, c, "updates"));
        }
        tenant_body(c, body, false)?;
        let update_path = placed(api, c, c.update_path, parent)?;
        let list_path = placed(api, c, c.list_path, parent)?;
        let mut body = body.clone();
        let update_path = kinded(c, &update_path, Some(&mut body), name)?;
        let (path, query, extra) = addressed(c, c.update_at, &update_path, id, name)?;
        if let (Some(extra), Some(fields)) = (extra, body.as_object_mut()) {
            fields.extend(extra);
        }
        if let (Some(key), Some(parent), Some(fields)) =
            (c.parent_in_body, parent, body.as_object_mut())
        {
            fields.insert(key.to_string(), Value::from(parent));
        }
        if !c.carried.is_empty() {
            let listed = self.list_tenant_in(api, c, parent)?;
            let own = listed.iter().find(|v| {
                c.paging == Some(scope::Paging::Object)
                    || v.get(c.id_key).and_then(Value::as_str) == Some(id)
            });
            let Some(own) = own else {
                return Err(ClientError::BadArgument(format!(
                    "the tenant no longer lists this {}, and the request needs its `{}`",
                    c.noun,
                    c.carried.join("`, `")
                )));
            };
            if let Some(fields) = body.as_object_mut() {
                for key in c.carried {
                    if let Some(value) = own.get(key) {
                        // Serial numbers of firewalls, for one: no server
                        // answer that quotes them may show them.
                        let texts = value.as_array().into_iter().flatten();
                        self.also_hidden
                            .extend(texts.filter_map(Value::as_str).map(str::to_string));
                        fields.insert(key.to_string(), value.clone());
                    }
                }
            }
        }
        let mut headers: Vec<(&str, String)> = self.headers_of(api, c)?;
        if let Some(key) = c.body_etag {
            let read = match c.update_at {
                At::Path => update_path.clone(),
                _ => format!("{update_path}/{}", id_segment(c, id)?),
            };
            let resp = self.send_with(api.base_url, Method::Get, &read, &[], None, &headers)?;
            let stored = parse_object(Method::Get, &read, &resp)?;
            let Some(tag) = stored.get(key).filter(|tag| !matches!(tag, Value::Null)) else {
                return Err(ClientError::BadArgument(format!(
                    "GET {read} gave no `{key}`, which the update must send"
                )));
            };
            // The update replaces the object, so it is the stored object
            // with the snapshot's keys laid over it: a key the snapshot does
            // not keep (the rule order of a policy set) stays as the tenant
            // has it. The server's own `_` keys are not sent back.
            let mut merged = json::Map::new();
            for (name, value) in stored.as_object().into_iter().flatten() {
                if !name.starts_with('_') {
                    merged.insert(name.clone(), value.clone());
                }
            }
            for name in c.update_sends.or(c.sends).into_iter().flatten() {
                merged.remove(*name);
            }
            c.carry_stripped(&stored, &mut body);
            if let Some(fields) = body.as_object() {
                merged.extend(fields.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
            merged.insert(key.to_string(), tag.clone());
            // An object named by its path has the id it was read with.
            if c.update_at != At::Path {
                merged.insert(c.id_key.to_string(), Value::from(id));
            }
            for (key, added) in c.update_adds {
                let value = match (added, parent) {
                    (scope::Added::Parent, Some(id)) => id.to_string(),
                    (scope::Added::Parent, None) => continue,
                    (scope::Added::Tenant, _) => self.auth.tsg_id().to_string(),
                };
                merged.insert(key.to_string(), Value::from(value));
            }
            body = Value::Object(merged);
        }
        self.decode_given(c, &mut body);
        self.upload_assets(api, c, &mut body)?;
        let sent = wrapped(c, body.clone());
        if let Some(header) = c.etag {
            let read = format!("{list_path}/{}", id_segment(c, id)?);
            let resp = self.send_to(api.base_url, Method::Get, &read, &[], None)?;
            let Some(tag) = resp.header(header).map(str::to_string) else {
                return Err(ClientError::BadArgument(format!(
                    "GET {read} gave no `{header}` header, which the update must send"
                )));
            };
            headers.push((header, tag));
        }
        let mut query: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        query.extend(c.write_query);
        let method = method_of(c.update_verb);
        self.uploading = c.upload.filter(|u| u.training.is_none());
        let resp = self.send_with(api.base_url, method, &path, &query, Some(&sent), &headers);
        self.uploading = None;
        tenant_reply(c, c.update_reply, method, &path, &resp?)
    }

    /// Deletes an object of a tenant-level collection, named as
    /// `TenantCollection::delete_at` says: `DELETE <delete_path>/<id>`,
    /// `/<name>`, `?<param>=<name>`, or with a body that names it. The
    /// answer's body is ignored. Sent once. A collection that is never
    /// deleted from (`TenantCollection::deletes`) is refused before anything
    /// is sent.
    #[cfg(test)]
    pub fn tenant_delete(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        id: &str,
        name: &str,
    ) -> Result<(), ClientError> {
        self.tenant_delete_in(api, c, None, id, name)
    }

    /// `tenant_delete` for an object that belongs to the object with the
    /// id `parent` (`TenantCollection::within`).
    pub fn tenant_delete_in(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parent: Option<&str>,
        id: &str,
        name: &str,
    ) -> Result<(), ClientError> {
        if !c.deletes || c.delete_path.is_empty() {
            return Err(never(api, c, "deletes"));
        }
        let delete_path = placed(api, c, c.delete_path, parent)?;
        let delete_path = kinded(c, &delete_path, None, name)?;
        if let Some(body_of) = c.delete_put {
            let body = body_of(id_segment(c, id)?);
            let headers = self.headers_of(api, c)?;
            let base = api.base_url;
            self.send_with(base, Method::Put, &delete_path, &[], Some(&body), &headers)?;
            return Ok(());
        }
        let (path, query, body) = addressed(c, c.delete_at, &delete_path, id, name)?;
        let query: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let body = body.map(Value::Object);
        let headers = self.headers_of(api, c)?;
        let base = api.base_url;
        self.send_with(base, Method::Delete, &path, &query, body.as_ref(), &headers)?;
        Ok(())
    }

    /// Sends one authenticated request to the SCM config API.
    fn send(
        &mut self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Response, ClientError> {
        self.send_to(BASE_URL, method, path, query, body)
    }

    /// Sends one authenticated request. On 401 it drops the cached token and
    /// sends the request once more: a 401 means the server refused it before
    /// acting, so that repeat is safe for a write too. Nothing else is
    /// repeated here, and a write is not marked `retry_safe`, so the retry
    /// layer leaves it alone as well.
    fn send_to(
        &mut self,
        base: &str,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Response, ClientError> {
        self.send_with(base, method, path, query, body, &[])
    }

    /// `send_to` with more request headers.
    fn send_with(
        &mut self,
        base: &str,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
        headers: &[(&str, String)],
    ) -> Result<Response, ClientError> {
        let url = if query.is_empty() {
            format!("{base}{path}")
        } else {
            format!("{base}{path}?{}", http::encode_pairs(query))
        };
        if (method == Method::Get || self.reading) && self.interrupt.requested() {
            return Err(ClientError::Interrupted {
                method,
                path: path.to_string(),
            });
        }
        let upload = self.uploading.filter(|_| body.is_some());
        let mut retried = false;
        let mut session_calls = 0;
        loop {
            let token = self.auth.token(self.transport.as_ref())?;
            // An API with a session call gets it once with each token,
            // before anything else; that covers the repeat after a 401.
            if let Some((name, session)) = session_of(base, path) {
                if self.sessions.get(name) != Some(&token) {
                    session_calls += 1;
                    if session_calls > MAX_SESSION_CALLS {
                        return Err(ClientError::Auth(AuthError::InvalidResponse(format!(
                            "the token changed with every request, so the session call {session} \
                             was made {MAX_SESSION_CALLS} times for one request of {path}; the \
                             token service may give tokens that expire at once"
                        ))));
                    }
                    self.send_with(base, Method::Get, session, &[], None, &[])?;
                    let current = self.auth.token(self.transport.as_ref())?;
                    self.sessions.insert(name, current);
                    continue;
                }
            }
            let req = match method {
                Method::Get => Request::get(&url),
                Method::Post => Request::post(&url),
                Method::Put => Request::put(&url),
                Method::Patch => Request::patch(&url),
                Method::Delete => Request::delete(&url),
            };
            let mut req = req.header("Authorization", format!("Bearer {token}"));
            for (name, value) in headers {
                req = req.header(name, value.clone());
            }
            // A secret in the plain form goes out as its text, and only in
            // a write of folder or snippet config: those bodies passed
            // `write_body_in`, which lets the form through at a secret path
            // alone. A tenant-level body is sent as it is, so no text of a
            // snapshot or of the tenant is ever turned into another.
            let folder_config = base == BASE_URL
                && all_collections().any(|c| {
                    path.strip_prefix(c.path)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', ':']))
                });
            let mut plain_texts = Vec::new();
            let wire = body.map(|body| {
                let mut wire = body.clone();
                if folder_config {
                    crate::snapshot::decode_plain(&mut wire, &mut Vec::new());
                    // What to hide in the answer is decided by the secret
                    // paths of the collections at this path.
                    for c in all_collections().filter(|c| {
                        path.strip_prefix(c.path)
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', ':']))
                    }) {
                        plain_texts.extend(crate::snapshot::secrets_to_hide(&wire, c.secrets));
                    }
                }
                wire
            });
            let req = match (&wire, upload) {
                _ if self.form.is_some() => {
                    let (kind, form) = self.form.clone().unwrap_or_default();
                    req.body(kind, form)
                }
                (Some(body), Some(upload)) => {
                    let (kind, form) = form_of(upload, body).map_err(ClientError::BadArgument)?;
                    req.body(kind, form)
                }
                (Some(body), None) => req.json(body),
                (None, _) => req,
            };
            let req = match self.reading {
                true => req.retry_safe(),
                false => req,
            };
            let ahead = match method {
                Method::Get => self.prefetched.remove(&url),
                _ => None,
            };
            let was_ahead = ahead.is_some();
            let resp = ahead
                .unwrap_or_else(|| self.transport.send(&req))
                .map_err(|source| ClientError::Network {
                    method,
                    path: path.to_string(),
                    source,
                })?;
            let hidden = || {
                let mut values = self.auth.hidden_values();
                values.push(token.clone());
                if let Some(sent) = body {
                    stored_secrets_anywhere(sent, &mut values);
                }
                values.extend(plain_texts.iter().filter(|t| !t.is_empty()).cloned());
                values.extend(self.also_hidden.iter().cloned());
                values
            };
            match resp.status {
                401 if !retried => {
                    // The other answers fetched ahead used the same token,
                    // so they are dropped and asked for again in order.
                    // Without this, each of them would cost a token request.
                    if was_ahead {
                        self.prefetched.clear();
                    }
                    self.auth.invalidate();
                    retried = true;
                }
                401 => {
                    return Err(ClientError::Unauthorized {
                        method,
                        path: path.to_string(),
                        body: resp.body_snippet_hiding(&hidden()),
                    })
                }
                _ if resp.is_success() => return Ok(resp),
                400 if method == Method::Get
                    && query.iter().any(|(k, _)| *k == "folder")
                    && is_folder_refusal(&resp.body) =>
                {
                    return Err(ClientError::FolderUnavailable {
                        path: path.to_string(),
                        status: 400,
                        body: resp.body_snippet_hiding(&hidden()),
                    })
                }
                400 if method == Method::Get
                    && query.iter().any(|(k, _)| *k == "snippet")
                    && is_snippet_refusal(&resp.body) =>
                {
                    return Err(ClientError::SnippetUnavailable {
                        path: path.to_string(),
                        status: 400,
                        body: resp.body_snippet_hiding(&hidden()),
                    })
                }
                status => {
                    return Err(ClientError::Status {
                        method,
                        path: path.to_string(),
                        status,
                        body: resp.body_snippet_hiding(&hidden()),
                    })
                }
            }
        }
    }
}

/// How often one request may make the session call of its API before the
/// client gives up: each call is made with a new token, and a token service
/// whose tokens change with every request would loop it without end.
const MAX_SESSION_CALLS: usize = 3;

/// The API whose session call must come before a request to `path` on
/// `base` (`TenantApi::session_path`), with that call's path. The session
/// call itself needs none.
fn session_of(base: &str, path: &str) -> Option<(&'static str, &'static str)> {
    scope::TENANT_APIS.iter().find_map(|api| {
        let session = api.session_path?;
        let under = path
            .strip_prefix(api.prefix)
            .is_some_and(|rest| rest.starts_with('/'));
        (base == api.base_url && under && path != session).then_some((api.name, session))
    })
}

/// Sends a GET with `token` for each URL on up to `jobs` threads, each with
/// a transport of its own from `factory`, and returns the answers by URL.
fn fetch_ahead(
    factory: &TransportFactory,
    jobs: usize,
    token: &str,
    urls: &[String],
    stop: &crate::interrupt::Interrupt,
) -> Vec<(String, Result<Response, HttpError>)> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let answers = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs.min(urls.len()) {
            scope.spawn(|| {
                let Ok(transport) = factory() else {
                    return;
                };
                loop {
                    // A run that was asked to stop sends no further read.
                    if stop.requested() {
                        return;
                    }
                    let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(url) = urls.get(at) else {
                        return;
                    };
                    let request =
                        Request::get(url).header("Authorization", format!("Bearer {token}"));
                    let answer = transport.send(&request);
                    if let Ok(mut done) = answers.lock() {
                        done.push((url.clone(), answer));
                    }
                }
            });
        }
    });
    answers.into_inner().unwrap_or_default()
}

/// What an error says for a collection the tenant does not serve.
const NOT_SERVED: &str = "the tenant answers this path with HTTP 404 `Not Found`, as for a path \
                          that does not exist";

/// The answer for a collection the tenant does not serve: a refusal for
/// a folder, so that an export records it and never drops what an earlier
/// snapshot holds, and no object for a snippet, because a refused snippet
/// is skipped as a whole.
fn not_served(collection: &Collection, container: Container) -> Result<Vec<Value>, ClientError> {
    match container {
        Container::Folder(_) => Err(ClientError::FolderUnavailable {
            path: collection.path.to_string(),
            status: 404,
            body: NOT_SERVED.to_string(),
        }),
        Container::Snippet(_) => Ok(Vec::new()),
    }
}

/// True for the answer two rulebases give in place of a rule listing for a
/// folder they do not serve (seen live for `sdwan-rules` and
/// `network_packet_broker_rules` in `Mobile Users`, `Remote Networks`, and
/// two more folders): HTTP 200 whose `data` is one object with the single
/// key `count`. It holds no rule, and it does not say the rulebase is
/// empty, so the collection counts as not available for that folder.
fn is_count_only(items: &[Value]) -> bool {
    match items {
        [only] => only
            .as_object()
            .is_some_and(|o| o.len() == 1 && matches!(o.get("count"), Some(Value::Number(_)))),
        _ => false,
    }
}

/// True for an object that is the envelope of a paged list (a `data` array
/// next to `total`, `limit`, or `offset`) and so no settings object.
fn is_paged_envelope(fields: &json::Map) -> bool {
    matches!(fields.get("data"), Some(Value::Array(_)))
        && ["total", "limit", "offset"]
            .iter()
            .any(|k| fields.contains_key(*k))
}

/// True for the HTTP 400 bodies the live API sends when a list request
/// names a `snippet` it does not know: `API_I00013` with `details.message`
/// "Snippet <name> doesn't exist. ...", and `PRISMA_ACCESS_API_I00013` with
/// a `details.errors` entry whose `msg` is that sentence (the collections
/// of `Collection::listed_folder_name`). Any other 400 stays an ordinary
/// error.
fn is_snippet_refusal(body: &[u8]) -> bool {
    let Ok(body) = json::parse_bytes(body) else {
        return false;
    };
    let missing = |m: &str| m.starts_with("Snippet ") && m.contains("doesn't exist");
    let errors = body.get("_errors").and_then(Value::as_array);
    errors.into_iter().flatten().any(|e| {
        let details = e.get("details");
        match e.get("code").and_then(Value::as_str) {
            Some("API_I00013") => details
                .and_then(|d| d.get("message"))
                .and_then(Value::as_str)
                .is_some_and(missing),
            Some("PRISMA_ACCESS_API_I00013") => details
                .and_then(|d| d.get("errors"))
                .and_then(Value::as_array)
                .is_some_and(|list| {
                    list.iter()
                        .filter_map(|e| e.get("msg").and_then(Value::as_str))
                        .any(missing)
                }),
            _ => false,
        }
    })
}

/// True for the HTTP 400 bodies the live API sends when a folder from the
/// folders listing cannot be used as the `folder` of a list request:
///
/// - `API_I00013` with `details.message` "Folder <name> doesn't exist. ..."
///   (seen for `Colo Connect`, and for a name that is in no listing)
/// - `PRISMA_ACCESS_API_I00013` with a `details.errors` entry whose `msg`
///   is that same sentence (the collections of `Collection::
///   listed_folder_name` answer this way, for `Colo Connect` and for
///   `Shared`, which they know as `Prisma Access`)
/// - `API_I00035` with a `details` list whose text starts with `"folder"`
///   (seen as `"folder" with value "Service Connections" fails to match the
///   required pattern` and as `"folder" must be one of [Remote Networks,
///   Service Connections]`)
///
/// Any other answer stays an ordinary error, so a request that is wrong for
/// another reason is never taken for an unavailable folder. An HTTP 500
/// never counts, also the empty one two network collections answer for
/// every folder of the lab tenant.
fn is_folder_refusal(body: &[u8]) -> bool {
    let Ok(body) = json::parse_bytes(body) else {
        return false;
    };
    let Some(errors) = body.get("_errors").and_then(Value::as_array) else {
        return false;
    };
    let missing = |m: &str| m.starts_with("Folder ") && m.contains("doesn't exist");
    errors.iter().any(|e| {
        let details = e.get("details");
        match e.get("code").and_then(Value::as_str) {
            Some("API_I00013") => details
                .and_then(|d| d.get("message"))
                .and_then(Value::as_str)
                .is_some_and(missing),
            Some("PRISMA_ACCESS_API_I00013") => details
                .and_then(|d| d.get("errors"))
                .and_then(Value::as_array)
                .is_some_and(|list| {
                    list.iter()
                        .filter_map(|e| e.get("msg").and_then(Value::as_str))
                        .any(missing)
                }),
            Some("API_I00035") => details.and_then(Value::as_array).is_some_and(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .any(|d| d.starts_with("\"folder\" "))
            }),
            _ => false,
        }
    })
}

fn parse_body(method: Method, path: &str, resp: &Response) -> Result<Value, ClientError> {
    json::parse_bytes(&resp.body).map_err(|e| ClientError::InvalidJson {
        method,
        path: path.to_string(),
        msg: e.to_string(),
    })
}

/// Parses the answer to a create or update, which is the stored object.
fn parse_object(method: Method, path: &str, resp: &Response) -> Result<Value, ClientError> {
    let value = parse_body(method, path, resp)?;
    if value.as_object().is_none() {
        return Err(ClientError::InvalidJson {
            method,
            path: path.to_string(),
            msg: "the response is not an object".to_string(),
        });
    }
    Ok(value)
}

/// Parses the answer to a write on the collection path. A collection that
/// is addressed by name answers a create with a list that holds the stored
/// object (seen live for tunnel and agent profiles on 2026-12-14), so a list
/// of exactly one object is taken as that object there. Such a write names
/// its object only by `sent`, so a stored object with another string `name`
/// is reported like an answer that cannot be read: the write may have been
/// applied, to an object the request did not mean.
fn parse_stored(
    collection: &Collection,
    method: Method,
    resp: &Response,
    sent: Option<&str>,
) -> Result<Value, ClientError> {
    if collection.address != Address::Name {
        return parse_object(method, collection.path, resp);
    }
    let stored = match parse_body(method, collection.path, resp)? {
        Value::Array(mut items) if items.len() == 1 && items[0].as_object().is_some() => {
            items.remove(0)
        }
        _ => parse_object(method, collection.path, resp)?,
    };
    if let (Some(got), Some(sent)) = (stored.get("name").and_then(Value::as_str), sent) {
        if got != sent {
            return Err(ClientError::InvalidJson {
                method,
                path: collection.path.to_string(),
                msg: format!(
                    "the stored object has another name ({}) than the one sent ({})",
                    crate::text::printable(got),
                    crate::text::printable(sent)
                ),
            });
        }
    }
    Ok(stored)
}

/// Refuses a tenant-level write body that is not a JSON object or that
/// has a value at one of the collection's secret paths.
fn tenant_body(c: &TenantCollection, body: &Value, create: bool) -> Result<(), ClientError> {
    if body.as_object().is_none() {
        return Err(ClientError::BadArgument(
            "the object to write must be a JSON object".to_string(),
        ));
    }
    if c.secret_blocks(body, create) {
        return Err(ClientError::BadArgument(format!(
            "a {} with a value at a secret path is never sent",
            c.noun
        )));
    }
    Ok(())
}

/// The refusal of a write a tenant-level collection never takes.
fn never(api: &TenantApi, c: &TenantCollection, verb: &str) -> ClientError {
    let article = match c
        .noun
        .starts_with(['a', 'e', 'i', 'o', 'u', 'A', 'E', 'I', 'O', 'U'])
    {
        true => "an",
        false => "a",
    };
    ClientError::BadArgument(format!(
        "scmuggler never {verb} {article} {} of tenant {}",
        c.noun, api.name
    ))
}

/// `template` with the id of the parent object where a collection's paths
/// hold it (`TenantCollection::within`). A collection with a parent is
/// never addressed without one, a collection without one never with one,
/// and the id must have the shape of the parent collection's ids, because
/// it becomes a path segment.
fn placed(
    api: &TenantApi,
    c: &TenantCollection,
    template: &str,
    parent: Option<&str>,
) -> Result<String, ClientError> {
    match (c.within, parent) {
        (None, None) if !template.contains(scope::PARENT) => Ok(template.to_string()),
        (Some(within), Some(id)) => {
            let Some(holder) = api.collection(within.parent) else {
                return Err(ClientError::BadArgument(format!(
                    "tenant {} has no collection `{}`",
                    api.name, within.parent
                )));
            };
            Ok(template.replace(scope::PARENT, id_segment(holder, id)?))
        }
        (Some(within), None) => Err(ClientError::BadArgument(format!(
            "a {} of tenant {} belongs to an object of `{}`, whose id the request needs",
            c.noun, api.name, within.parent
        ))),
        (None, _) => Err(ClientError::BadArgument(format!(
            "a {} of tenant {} belongs to no other object",
            c.noun, api.name
        ))),
    }
}

fn method_of(verb: scope::Verb) -> Method {
    match verb {
        scope::Verb::Post => Method::Post,
        scope::Verb::Put => Method::Put,
        scope::Verb::Patch => Method::Patch,
    }
}

/// `path` with the segment for the kind of object `body` is
/// (`TenantCollection::kind`), or the object `name` when there is no body.
/// The key goes out of a body whose request does not take it.
fn kinded(
    c: &TenantCollection,
    path: &str,
    body: Option<&mut Value>,
    name: &str,
) -> Result<String, ClientError> {
    let Some(kind) = c.kind else {
        return Ok(path.to_string());
    };
    let segment = kind.segment(body.as_deref(), name);
    if let (false, Some(fields)) = (kind.sent, body.and_then(Value::as_object_mut)) {
        fields.remove(kind.key);
    }
    if !path.contains(scope::KIND) {
        return Ok(path.to_string());
    }
    let segment = segment.ok_or_else(|| {
        ClientError::BadArgument(format!(
            "a {} has a `{}` that no request path is known for",
            c.noun, kind.key
        ))
    })?;
    Ok(path.replace(scope::KIND, segment))
}

/// `body` as `multipart/form-data` (see `scope::Upload`): the content type
/// with its boundary, and the bytes. The boundary is the digest of the
/// parts, so no part holds it.
fn form_of(upload: scope::Upload, body: &Value) -> Result<(String, Vec<u8>), String> {
    // Each part: its name line, its content type line, and its bytes.
    let mut files: Vec<(String, String, Vec<u8>)> = Vec::new();
    let mut rest = body.clone();
    let kind = format!("Content-Type: {}\r\n", upload.kind);
    match upload.training {
        Some(parts_of) => {
            for part in parts_of(body) {
                let given = body.get(scope::TRAINING).and_then(|files| files.get(part));
                let told = |key: &str| given.and_then(|file| file.get(key)?.as_str());
                let (Some(path), Some(digest)) = (told("path"), told("sha256")) else {
                    return Err(format!("no training file is named for `{part}`"));
                };
                let file = training_file(path)?;
                if file.path != path || file.digest != digest {
                    return Err(format!(
                        "{} changed since the plan was made",
                        crate::text::printable(path)
                    ));
                }
                let TrainingFile { name, bytes, .. } = file;
                files.push((
                    format!("name=\"{part}\"; filename=\"{name}\""),
                    kind.clone(),
                    bytes,
                ));
                if let Some(fields) = rest.as_object_mut() {
                    fields
                        .entry("original_file_name".to_string())
                        .or_insert_with(|| Value::from(name));
                }
            }
        }
        None => files.push((
            format!(
                "name=\"{}\"; filename=\"{}\"",
                upload.file, upload.file_name
            ),
            kind,
            upload.text(body)?.into_bytes(),
        )),
    }
    let mut parts: Vec<(String, String, Vec<u8>)> = Vec::new();
    if let Some(fields) = rest.as_object_mut() {
        fields.remove(upload.from.split('.').next().unwrap_or_default());
        fields.remove(scope::TRAINING);
        if let Some(key) = upload.named_by {
            fields
                .entry(key.to_string())
                .or_insert_with(|| Value::from(upload.file_name));
        }
        match upload.json {
            Some(part) => {
                let json = "Content-Type: application/json\r\n".to_string();
                let text = rest.to_string().into_bytes();
                parts.push((format!("name=\"{part}\""), json, text));
            }
            None => {
                for (key, value) in fields.iter() {
                    if let Some(text) = value.as_str() {
                        let text = text.as_bytes().to_vec();
                        parts.push((format!("name=\"{key}\""), String::new(), text));
                    }
                }
            }
        }
    }
    parts.append(&mut files);
    let texts: Vec<&[u8]> = parts.iter().map(|(_, _, text)| text.as_slice()).collect();
    let boundary = crate::sha256::hex(&crate::sha256::sha256(&texts));
    let mut form = Vec::new();
    for (name, kind, text) in &parts {
        form.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; {name}\r\n{kind}\r\n")
                .as_bytes(),
        );
        form.extend_from_slice(text);
        form.extend_from_slice(b"\r\n");
    }
    form.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok((format!("multipart/form-data; boundary={boundary}"), form))
}

/// The largest training file that is sent.
const MAX_TRAINING_BYTES: u64 = 64 * 1024 * 1024;

/// A training file as it is now: its real path (a link is followed once,
/// here, so the plan names the file that is read), its bytes, and their
/// digest, which the plan holds and the request is checked against.
#[cfg_attr(test, derive(Debug))]
pub struct TrainingFile {
    pub path: String,
    name: String,
    bytes: Vec<u8>,
    pub digest: String,
}

/// Reads the training file at `path`. The name goes into a header of the
/// form, so one that could end the header is refused.
pub fn training_file(path: &str) -> Result<TrainingFile, String> {
    use std::io::Read;
    let shown = crate::text::printable(path);
    let cannot = |e: std::io::Error| format!("cannot read {shown}: {e}");
    let real = std::fs::canonicalize(path).map_err(cannot)?;
    let name = real.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.is_empty() || name.contains(|c: char| c == '"' || c == '\\' || c.is_control()) {
        return Err(format!("{shown} is no file name a request can carry"));
    }
    let file = open_waiting_for_nobody(&real).map_err(cannot)?;
    if !file.metadata().map_err(cannot)?.is_file() {
        return Err(format!("{shown} is no regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_TRAINING_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_TRAINING_BYTES {
        return Err(format!("{shown} is empty or larger than 64 MiB"));
    }
    let digest = crate::sha256::hex(&crate::sha256::sha256(&[bytes.as_slice()]));
    Ok(TrainingFile {
        path: real.to_str().unwrap_or_default().to_string(),
        name: name.to_string(),
        bytes,
        digest,
    })
}

/// Opens a file for reading without waiting for the writer of a FIFO
/// (`O_NONBLOCK`). The numbers are those of the `libc` crate, as in
/// `trace.rs`.
pub fn open_waiting_for_nobody(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut open = std::fs::OpenOptions::new();
    open.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(0o4000);
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(0x4);
    }
    open.open(path)
}

/// `body`, or an array of it for a collection whose writes send arrays.
fn wrapped(c: &TenantCollection, body: Value) -> Value {
    match c.wrap {
        true => Value::Array(vec![body]),
        false => body,
    }
}

/// `id` as a path segment or body value, when it has the collection's
/// id shape.
fn id_segment<'a>(c: &TenantCollection, id: &'a str) -> Result<&'a str, ClientError> {
    let good = match c.id_shape {
        IdShape::Uuid => is_uuid(id),
        IdShape::Token => scope::is_token(id),
    };
    match good {
        true => Ok(id),
        false => Err(ClientError::BadArgument(match c.id_shape {
            IdShape::Uuid => "the object id must be a UUID".to_string(),
            IdShape::Token => {
                "the object id must be 1 to 128 letters, digits, `-`, `_`, and `.`".to_string()
            }
        })),
    }
}

/// Where a tenant-level write goes: the path, the query, and the keys `at`
/// puts into the body (`At::Body`). An id or a name that cannot be sent is
/// refused.
#[allow(clippy::type_complexity)]
fn addressed(
    c: &TenantCollection,
    at: At,
    path: &str,
    id: &str,
    name: &str,
) -> Result<(String, Vec<(&'static str, String)>, Option<json::Map>), ClientError> {
    let usable_name = || match is_usable_name(name) {
        true => Ok(name),
        false => Err(ClientError::BadArgument(
            "the object name is empty".to_string(),
        )),
    };
    match at {
        At::IdInPath => Ok((format!("{path}/{}", id_segment(c, id)?), Vec::new(), None)),
        At::Path => Ok((path.to_string(), Vec::new(), None)),
        At::IdInQuery(param) => Ok((
            path.to_string(),
            vec![(param, id_segment(c, id)?.to_string())],
            None,
        )),
        At::NameInPath if !scope::is_path_name(name) => Err(ClientError::BadArgument(
            "a name of `.` or `..` cannot be a path segment".to_string(),
        )),
        At::NameInPath => Ok((
            format!("{path}/{}", http::percent_encode(usable_name()?)),
            Vec::new(),
            None,
        )),
        At::NameInQuery(param) => Ok((
            path.to_string(),
            vec![(param, usable_name()?.to_string())],
            None,
        )),
        At::Body(parts) => {
            let mut body = json::Map::new();
            for (key, part) in parts {
                let value = match part {
                    Part::Name => Value::from(usable_name()?),
                    Part::Id => Value::from(id_segment(c, id)?),
                    Part::IdList => Value::Array(vec![Value::from(id_segment(c, id)?)]),
                    Part::NameList => Value::Array(vec![Value::from(usable_name()?)]),
                };
                body.insert(key.to_string(), value);
            }
            Ok((path.to_string(), Vec::new(), Some(body)))
        }
    }
}

/// What the answer to a tenant-level create or update says of the stored
/// object (see `scope::Reply`). An answer that `reply` cannot read is
/// `InvalidJson`, so the report says the write was applied and not read.
fn tenant_reply(
    c: &TenantCollection,
    reply: Reply,
    method: Method,
    path: &str,
    resp: &Response,
) -> Result<Option<Value>, ClientError> {
    match reply {
        Reply::Ignored => Ok(None),
        Reply::Object => parse_object(method, path, resp).map(Some),
        Reply::Results => {
            let answer = parse_object(method, path, resp)?;
            let results = answer.get("results").and_then(Value::as_array);
            let failed = results.into_iter().flatten().any(|one| {
                let error = one.get("error").is_some_and(|e| !matches!(e, Value::Null));
                let status = one.get("status").and_then(Value::as_str);
                error || status.is_some_and(|s| s.eq_ignore_ascii_case("error"))
            });
            match failed {
                true => Err(ClientError::Status {
                    method,
                    path: path.to_string(),
                    status: resp.status,
                    body: resp.body_snippet_hiding(&[]),
                }),
                false => Ok(None),
            }
        }
        Reply::Under(key) => {
            let mut answer = parse_object(method, path, resp)?;
            match answer.get_mut(key).map(Value::take) {
                Some(stored @ Value::Object(_)) => Ok(Some(stored)),
                _ => Err(ClientError::InvalidJson {
                    method,
                    path: path.to_string(),
                    msg: format!("the response has no object under \"{key}\""),
                }),
            }
        }
        Reply::Id => {
            let text = String::from_utf8_lossy(&resp.body);
            let text = text.trim();
            let id = match json::parse(text) {
                Ok(Value::String(id)) => id,
                Ok(_) => String::new(),
                Err(_) => text.to_string(),
            };
            if id.is_empty() || !c.usable_id(&id) || c.id_key.is_empty() {
                return Err(ClientError::InvalidJson {
                    method,
                    path: path.to_string(),
                    msg: "the response is not the id of the new object".to_string(),
                });
            }
            let mut stored = json::Map::new();
            stored.insert(c.id_key.to_string(), Value::from(id));
            Ok(Some(Value::Object(stored)))
        }
    }
}

/// The items of one page of a tenant-level listing, under `list_key`.
fn tenant_items(
    body: &mut Value,
    c: &TenantCollection,
    offset: usize,
) -> Result<Vec<Value>, ClientError> {
    // The ADNS resolver answers `"data": null` with `"total": 0` for a
    // listing that holds nothing (seen live on 2026-12-15).
    let none = body.get("total").and_then(Value::as_u64) == Some(0);
    let found = match c.list_key {
        "" => Some(body.take()),
        key => body.get_mut(key).map(Value::take),
    };
    match found {
        Some(Value::Array(page)) => Ok(page),
        Some(Value::Null) if none && !c.list_key.is_empty() => Ok(Vec::new()),
        _ => Err(ClientError::InvalidJson {
            method: Method::Get,
            path: c.list_path.to_string(),
            msg: match c.list_key {
                "" => "the response is not an array".to_string(),
                key => format!("response has no \"{key}\" array at offset {offset}"),
            },
        }),
    }
}

/// Refuses a page with an item that is not a JSON object.
fn check_objects(page: &[Value], c: &TenantCollection, offset: usize) -> Result<(), ClientError> {
    match page.iter().position(|v| v.as_object().is_none()) {
        Some(i) => Err(ClientError::InvalidJson {
            method: Method::Get,
            path: c.list_path.to_string(),
            msg: format!("item {} is not an object", offset + i),
        }),
        None => Ok(()),
    }
}

/// Refuses a page that repeats an id an earlier page or item had.
fn check_ids(
    page: &[Value],
    c: &TenantCollection,
    seen: &mut std::collections::HashSet<String>,
) -> Result<(), String> {
    if c.id_key.is_empty() {
        return Ok(());
    }
    for id in page
        .iter()
        .filter_map(|i| i.get(c.id_key).and_then(Value::as_str))
    {
        if !seen.insert(id.to_string()) {
            return Err(
                "an item id appeared more than once; the collection changed while it was \
                 being read, so retry"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Object ids are UUIDs (spec `format: uuid`, and every id seen live). The
/// id becomes a path segment, so anything else is refused before it can add
/// a `/`, a `?`, or a `:` to the URL.
pub fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn item_path(collection_path: &str, id: &str) -> Result<String, ClientError> {
    if !is_uuid(id) {
        return Err(ClientError::BadArgument(
            "the object id must be a UUID".to_string(),
        ));
    }
    Ok(format!("{collection_path}/{id}"))
}

/// Refuses any write to a collection the registry marks `Writes::Never`.
/// Refuses a write that names its folder in the query for a folder the
/// collection does not exist in: nothing else checks that folder.
fn outside_binding(collection: &Collection, folder: &str) -> Result<(), ClientError> {
    match collection.folder_in == FolderIn::Query && !collection.serves(folder) {
        true => Err(ClientError::BadArgument(format!(
            "{} does not exist in that folder",
            collection.name
        ))),
        false => Ok(()),
    }
}

fn never_written(collection: &Collection) -> Result<(), ClientError> {
    match collection.writes {
        Writes::Allowed => Ok(()),
        Writes::Never(_) => Err(ClientError::BadArgument(format!(
            "{} is a collection scmuggler never writes",
            collection.name
        ))),
    }
}

/// Refuses a missing name and one that is only whitespace, for a request
/// that names its object by name.
fn named(name: Option<&str>) -> Result<(), ClientError> {
    match name {
        Some(name) if is_usable_name(name) => Ok(()),
        _ => Err(ClientError::BadArgument(
            "the object name is empty".to_string(),
        )),
    }
}

/// True when `name` can name an object in a request: it holds more than
/// whitespace.
pub fn is_usable_name(name: &str) -> bool {
    !name.trim().is_empty()
}

/// The error for a write request the API does not have for `collection`.
fn no_request(collection: &Collection, what: &str) -> ClientError {
    ClientError::BadArgument(format!("{} has no {what} request", collection.name))
}

/// Builds the body of a create or update: `object` without `id`, which the
/// spec marks read-only, and with `folder` set when the collection takes
/// the folder in the body (`FolderIn::Body`). For any other collection the
/// body holds no `folder`.
///
/// The spec requires exactly one of `folder`, `snippet`, and `device` in the
/// body, so an object that names a snippet or a device is refused, and so is
/// one whose own `folder` differs from the target, because writing it
/// elsewhere would be a silent move. A collection that is never written is
/// refused, and so is an object with any value at one of the collection's
/// secret paths: a snapshot holds a placeholder there, and neither that nor
/// a `null` nor a hand-written text is sent as a secret. The import planner
/// leaves such objects out already; this is the second line. Messages never
/// quote the object.
/// Every string of `v`, at any depth, that is in the stored form of a
/// secret, for hiding in a server answer that echoes the request.
fn stored_secrets_anywhere(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) if crate::snapshot::is_sendable_secret(v) => out.push(s.clone()),
        Value::Array(members) => members.iter().for_each(|m| stored_secrets_anywhere(m, out)),
        Value::Object(map) => {
            // The base64 of a key file and its passphrase are secrets by
            // their place in an import request.
            for key in ["key_file", "passphrase"] {
                out.extend(map.get(key).and_then(Value::as_str).map(str::to_string));
            }
            map.values().for_each(|m| stored_secrets_anywhere(m, out))
        }
        _ => {}
    }
}

fn write_body(collection: &Collection, folder: &str, object: &Value) -> Result<Value, ClientError> {
    write_body_in(collection, Container::Folder(folder), object)
}

/// The snippets that hold the predefined objects: `predefined-snippet` is
/// in the snippets listing, and `predefined` is the `snippet` value of the
/// objects every snippet's listing repeats (seen live). No write names one.
pub const LOCKED_SNIPPETS: &[&str] = &[crate::scope::PREDEFINED_SNIPPET, "predefined"];

/// Whether `name` is one of `LOCKED_SNIPPETS` in any letter case, around
/// any surrounding whitespace.
pub fn is_locked_snippet_name(name: &str) -> bool {
    LOCKED_SNIPPETS
        .iter()
        .any(|l| l.eq_ignore_ascii_case(name.trim()))
}

/// As `write_body`, for a folder or a snippet. For a snippet the body
/// carries `snippet` in place of `folder`; an object that names a folder,
/// a device, or another snippet is refused, and so is a collection that
/// does not exist in a snippet or does not take its container in the body.
fn write_body_in(
    collection: &Collection,
    container: Container,
    object: &Value,
) -> Result<Value, ClientError> {
    let bad = |msg: &str| Err(ClientError::BadArgument(msg.to_string()));
    never_written(collection)?;
    let Some(map) = object.as_object() else {
        return bad("the object to write must be a JSON object");
    };
    let (own_key, name) = container.pair();
    if name.is_empty() {
        return bad(match container {
            Container::Folder(_) => "the folder name is empty",
            Container::Snippet(_) => "the snippet name is empty",
        });
    }
    match container {
        Container::Folder(_) => {
            if map.contains_key("snippet") || map.contains_key("device") {
                return bad("the object is defined in a snippet or on a device, not in a folder");
            }
        }
        Container::Snippet(snippet) => {
            if is_locked_snippet_name(snippet) {
                return bad("the snippet holds predefined objects, which are never written");
            }
            // An object that is written by name was never written into a
            // snippet, and its update names a folder.
            if !collection.in_snippets()
                || collection.folder_in != FolderIn::Body
                || collection.address == Address::Name
            {
                return bad("the collection has no write request for a snippet");
            }
            if map.contains_key("folder") || map.contains_key("device") {
                return bad("the object is defined in a folder or on a device, not in a snippet");
            }
        }
    }
    match (map.get(own_key), container) {
        (None, _) => {}
        (Some(Value::String(own)), _) if own == name => {}
        (Some(_), Container::Folder(_)) => {
            return bad("the object's folder field does not name the target folder")
        }
        (Some(_), Container::Snippet(_)) => {
            return bad("the object's snippet field does not name the target snippet")
        }
    }
    if collection.holds_unsendable_secret(object) {
        return bad("the object has a value in a secret field, which is never sent");
    }
    // A side that keeps no secrets hands out a marker in place of a text
    // in the form of a secret that sits outside the secret fields.
    // Sending the marker would write it over the tenant's text.
    if crate::snapshot::holds_hidden_text(object) {
        return bad(
            "the object holds a text that was not read because it has the form of a secret",
        );
    }
    if crate::snapshot::plain_outside_secrets(object, collection.secrets) {
        return bad("the object has a secret in the plain form outside a secret field");
    }
    if let Some(keyed) = collection.keyed {
        if let Some(why) = keyed.refusal(object) {
            return bad(why);
        }
    }
    let mut map = map.clone();
    map.remove("id");
    if !collection.only_sends.is_empty() {
        // Only these keys are the user's; each goes out under the name
        // the request wants.
        let mut sent = std::collections::BTreeMap::new();
        for (listed, wire) in collection.only_sends {
            if let Some(value) = map.get(*listed) {
                sent.insert(wire.to_string(), value.clone());
            }
        }
        if let Some(own) = map.get(own_key) {
            sent.insert(own_key.to_string(), own.clone());
        }
        map = sent;
    }
    match (collection.folder_in, container) {
        (FolderIn::Body, _) => {
            map.insert(own_key.to_string(), Value::from(name));
        }
        (FolderIn::Query | FolderIn::Nowhere, _) => {
            map.remove("folder");
        }
    }
    let mut body = Value::from(map);
    collection.drop_refused_empties(&mut body);
    Ok(body)
}

/// Why `create` or `update` would refuse to send `object` to `folder`, so
/// the import planner can leave such an object out before anything is sent.
#[cfg(test)]
pub fn write_refusal(collection: &Collection, folder: &str, object: &Value) -> Option<String> {
    write_refusal_in(collection, Container::Folder(folder), object)
}

/// As `write_refusal`, for a folder or a snippet.
pub fn write_refusal_in(
    collection: &Collection,
    container: Container,
    object: &Value,
) -> Option<String> {
    match write_body_in(collection, container, object) {
        Err(ClientError::BadArgument(msg)) => Some(msg),
        _ => None,
    }
}

/// The items of the fixture `tests/fixtures/api/<name>.json` of a
/// collection, read as its answer shape says.
#[cfg(test)]
pub(crate) fn fixture_items(c: &Collection) -> Vec<Value> {
    let path = format!(
        "{}/tests/fixtures/api/{}.json",
        env!("CARGO_MANIFEST_DIR"),
        c.name
    );
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let mut page = json::parse(&body).unwrap();
    match c.answer {
        Answer::Object => vec![page],
        Answer::Bare => page.as_array().expect("an array").clone(),
        Answer::Paged => match page.get_mut("data").map(Value::take) {
            Some(Value::Array(items)) => items,
            _ => panic!("{path} has no data array"),
        },
    }
}

/// The default collections an export asks for the folder `folder`.
#[cfg(test)]
pub(crate) fn asked_in(folder: &str) -> Vec<&'static Collection> {
    default_collections().filter(|c| c.serves(folder)).collect()
}

/// The answer of a collection that holds `items`, in the shape the
/// collection answers with.
#[cfg(test)]
pub(crate) fn answer_of(c: &Collection, items: &[Value]) -> String {
    match c.answer {
        Answer::Paged => {
            let mut page = json::Map::new();
            page.insert("data".to_string(), Value::Array(items.to_vec()));
            page.insert("total".to_string(), Value::from(items.len() as u64));
            Value::from(page).to_string()
        }
        Answer::Bare => Value::Array(items.to_vec()).to_string(),
        Answer::Object => match items {
            [] => "{}".to_string(),
            [one] => one.to_string(),
            _ => panic!("{} holds one object", c.name),
        },
    }
}

/// Queues an answer for every shaped collection an export asks for
/// `folder`: `refusal` as an HTTP 400 body, or else an empty answer. A test
/// that refuses a folder calls this for the folders before it too, because
/// the shaped collections have one queue.
#[cfg(test)]
pub(crate) fn queue_shaped(
    t: &crate::http::fake::FakeTransport,
    folder: &str,
    refusal: Option<&str>,
) {
    for c in SHAPED_PATHS.iter().filter(|c| c.serves(folder)) {
        match refusal {
            Some(body) => t.respond_shaped_for(c.name, 400, body),
            None => t.respond_shaped_for(c.name, 200, &answer_of(c, &[])),
        };
    }
    for c in ON_REQUEST_PATHS.iter().filter(|c| c.catalog.is_some()) {
        match refusal {
            Some(body) => t.respond_catalog(400, body),
            None => t.respond_catalog(200, &answer_of(c, &[])),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const PATH: &str = "/config/objects/v1/addresses";

    #[test]
    fn the_production_transport_retries_with_the_default_policy() {
        use crate::retry::RetryPolicy;
        use std::time::Duration;
        let transport = production_transport().unwrap();
        let policy = transport.policy();
        assert_eq!(policy, RetryPolicy::default());
        assert_eq!(policy.max_attempts, 4);
        assert_eq!(policy.base_delay, Duration::from_millis(500));
        assert_eq!(policy.max_delay, Duration::from_secs(30));
        assert_eq!(policy.max_retry_after, Duration::from_secs(60));
        // The trace sits between the retry layer and the network, so each
        // attempt is traced; without `--trace` it passes everything on.
        let _: &ReqwestTransport = transport.inner().inner();
        // It is the transport for every method, which keeps no connection:
        // a write gets as far as the URL check, where the GET-only one
        // would have refused the method first.
        let refusal = transport
            .send(&Request::post("http://plain.invalid/x"))
            .unwrap_err()
            .to_string();
        assert!(!refusal.contains("GET requests only"), "{refusal}");
    }

    /// A worker sends list requests over a kept connection, so it must be
    /// the GET-only transport, and it has its own retry layer for a 429, a
    /// 5xx, and a stale connection.
    #[test]
    fn a_worker_transport_is_get_only_and_retries_with_the_default_policy() {
        use crate::retry::RetryPolicy;
        let transport = worker_transport().unwrap();
        assert_eq!(transport.policy(), RetryPolicy::default());
        let refusal = transport
            .send(&Request::post("https://api.test.invalid/x"))
            .unwrap_err()
            .to_string();
        assert!(refusal.contains("GET requests only"), "{refusal}");
        let source: String = include_str!("client.rs").split_whitespace().collect();
        assert!(source.contains(
            "client.workers=Some(Box::new(||{worker_transport().map(|t|Box::new(t)asBox<dynTransport>)}));"
        ));
    }

    mod rev40_mut {
        use super::*;

        /// Only a 204 counts as no settings object: an empty body with
        /// HTTP 200 is still no JSON.
        #[test]
        fn an_empty_answer_that_is_no_204_is_still_no_json() {
            let one = super::super::collection_named("auto-vpn-settings")
                .unwrap()
                .1;
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond_shaped_for("auto-vpn-settings", 200, "");
            let mut c = client(&t, 200);
            assert!(matches!(
                c.list_collection(one, "All").unwrap_err(),
                ClientError::InvalidJson { .. }
            ));
        }
    }

    /// Item 76: the lab tenant answers two paths of the spec with the HTTP
    /// 404 of a path that does not exist. The client asks about such a
    /// collection once per run, without a folder: when that answer is the
    /// 404 twice, a folder gets a refusal and a snippet no object, and no
    /// listing is sent. A served collection fails on a 404 like any other.
    #[test]
    fn a_collection_the_tenant_does_not_serve_is_asked_about_once_and_never_listed() {
        const NOT_FOUND: &str = r#"{"statusCode": 404, "error": "Not Found"}"#;
        let only: Vec<&str> = super::all_collections()
            .filter(|c| c.unserved)
            .map(|c| c.name)
            .collect();
        assert_eq!(only, ["ha-interface-profiles", "steering-rules"]);
        let of = |name: &str| super::collection_named(name).unwrap().1;
        let (steering, interfaces) = (of("steering-rules"), of("ha-interface-profiles"));
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.does_not_serve(steering.name);
        let mut c = client(&t, 200);
        for folder in ["Branch", "Other"] {
            assert!(matches!(
                c.list_collection(steering, folder),
                Err(ClientError::FolderUnavailable { status: 404, .. })
            ));
        }
        assert!(c
            .list_in(steering, Container::Snippet("s"))
            .unwrap()
            .is_empty());
        // Asked twice, so that one passing failure hides nothing, and
        // never listed.
        assert_eq!(t.service_requests().len(), 2);
        assert!(t.shaped_requests().is_empty() && t.snippet_requests().is_empty());
        assert_eq!(
            c.unserved().into_iter().collect::<Vec<_>>(),
            [steering.name]
        );
        // A served collection of that kind is listed, and a 404 of its
        // listing is an error on any page, for a folder and a snippet.
        t.respond_shaped_for(interfaces.name, 404, NOT_FOUND);
        assert!(matches!(
            c.list_collection(interfaces, "Branch"),
            Err(ClientError::Status { status: 404, .. })
        ));
        t.respond_snippet(interfaces.name, 404, NOT_FOUND);
        assert!(matches!(
            c.list_in(interfaces, Container::Snippet("s")),
            Err(ClientError::Status { status: 404, .. })
        ));
        assert_eq!(t.service_requests().len(), 3);
        // A collection without the mark is never asked about.
        let groups = of("ha-group-profiles");
        t.respond_shaped_for(groups.name, 404, NOT_FOUND);
        assert!(matches!(
            c.list_collection(groups, "Branch"),
            Err(ClientError::Status { status: 404, .. })
        ));
        assert_eq!(t.service_requests().len(), 3);
    }

    /// A tenant whose mobile users are not set up answers the
    /// infrastructure settings with an empty object in place of a list and
    /// the locations with HTTP 500 (seen live on 2026-12-25): both hold
    /// nothing. Any other collection still fails on a 500.
    #[test]
    fn a_tenant_without_mobile_users_holds_no_infrastructure_settings_or_locations() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 200);
        let infra = super::collection_named("mobile-agent-infrastructure-settings")
            .unwrap()
            .1;
        t.respond_shaped_for(infra.name, 200, "{}");
        assert!(c.list_collection(infra, "Mobile Users").unwrap().is_empty());
        let locations = super::collection_named("mobile-agent-locations").unwrap().1;
        assert_eq!(locations.unset_statuses, [500]);
        t.respond_shaped_for(locations.name, 500, r#"{"_errors": []}"#);
        assert!(c
            .list_collection(locations, "Mobile Users")
            .unwrap()
            .is_empty());
        let only: Vec<&str> = super::all_collections()
            .filter(|c| !c.unset_statuses.is_empty())
            .map(|c| c.name)
            .collect();
        assert_eq!(only, ["mobile-agent-locations"]);
        let global = super::collection_named("mobile-agent-global-settings")
            .unwrap()
            .1;
        t.respond_shaped_for(global.name, 500, r#"{"_errors": []}"#);
        assert!(matches!(
            c.list_collection(global, "Mobile Users").unwrap_err(),
            ClientError::Status { status: 500, .. }
        ));
    }

    /// A one-object collection that a tenant answers with HTTP 204 and no
    /// body has no object in that folder (seen live for `auto-vpn-settings`
    /// in `All`). A 204 with a body is read as before, and a bare list
    /// answered with an empty 204 is still no JSON.
    #[test]
    fn a_settings_object_answered_with_no_content_is_none() {
        let one = super::collection_named("auto-vpn-settings").unwrap().1;
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond_shaped_for("auto-vpn-settings", 204, "");
        t.respond_shaped_for(
            "auto-vpn-settings",
            204,
            r#"{"enable_mesh_between_hubs": true}"#,
        );
        let mut c = client(&t, 200);
        assert!(c.list_collection(one, "All").unwrap().is_empty());
        assert_eq!(c.list_collection(one, "All").unwrap().len(), 1);
        let bare = super::collection_named("route-access-lists").unwrap().1;
        t.respond_shaped_for("route-access-lists", 204, "");
        assert!(matches!(
            c.list_collection(bare, "All").unwrap_err(),
            ClientError::InvalidJson { .. }
        ));
    }

    /// The subscription's instance listing gives the `app_id` of each
    /// product and nothing else leaves the client; an answer that is no
    /// list is an error.
    #[test]
    fn the_licensed_products_are_the_app_ids_of_the_instance_listing() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond_subscription(
            200,
            r#"[{"app_id": "dlp", "auth_code": "I1", "extra": {"wildfire_api_key": "k"}},
                {"app_id": "cgx"}, {"no_app_id": true}, {"app_id": 5}]"#,
        );
        t.respond_subscription(200, r#"{"items": []}"#);
        let mut c = client(&t, 200);
        let apps = c.licensed_apps().unwrap();
        assert_eq!(apps.into_iter().collect::<Vec<_>>(), ["cgx", "dlp"]);
        let asked = t.subscription_requests();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            asked[0].url,
            format!("{SUBSCRIPTION_BASE}{SUBSCRIPTION_INSTANCES}")
        );
        assert!(matches!(
            c.licensed_apps().unwrap_err(),
            ClientError::InvalidJson { .. }
        ));
    }

    /// Security review of 2026-12-18: an error answer of the subscription
    /// API that echoes an instance must not put its auth code, email
    /// address, API key, serial number, or sales account into the error
    /// text, which `export::pull` prints in its stderr note.
    mod rev38_sec {
        use super::*;

        const ECHO: &str = r#"{"_errors": [{"message": "bad", "details": {"instance":
            {"app_id": "dlp", "auth_code": "I886699", "created_by": "user@example.com",
             "serial_number": "5566", "wildfire_api_key": "wfkeyABCDEF",
             "sales_account_name": "Acme Corp"}}}]}"#;

        #[test]
        fn rev38_sec_a_subscription_error_that_echoes_an_instance_shows_none_of_its_fields() {
            for status in [400, 403, 500] {
                let t = FakeTransport::default();
                t.respond(200, &token_body("tok-1", 900));
                t.respond_subscription(status, ECHO);
                let mut c = client(&t, 200);
                let text = format!("{:#}", c.licensed_apps().unwrap_err());
                for value in [
                    "I886699",
                    "user@example.com",
                    "5566",
                    "wfkeyABCDEF",
                    "Acme Corp",
                ] {
                    assert!(!text.contains(value), "{status}: {value} in {text}");
                }
            }
        }
    }

    fn client(t: &FakeTransport, page_size: usize) -> ScmClient {
        let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        c.page_size = page_size;
        c
    }

    fn page(names: &[&str]) -> String {
        let data: Vec<_> = names.iter().map(|n| json!({ "name": (*n) })).collect();
        json!({ "data": data }).to_string()
    }

    fn names(items: &[Value]) -> Vec<&str> {
        items.iter().map(|v| v["name"].as_str().unwrap()).collect()
    }

    #[test]
    fn list_all_sends_bearer_token_and_query() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page(&["a"]));
        client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();

        let req = &t.requests()[1];
        assert_eq!(
            req.url,
            "https://api.strata.paloaltonetworks.com/config/objects/v1/addresses?folder=Shared&limit=2&offset=0"
        );
        assert_eq!(req.header_value("authorization"), Some("Bearer tok-1"));
    }

    #[test]
    fn list_all_follows_pagination() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page(&["a", "b"]))
            .respond(200, &page(&["c", "d"]))
            .respond(200, &page(&["e"]));
        let items = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();

        assert_eq!(names(&items), ["a", "b", "c", "d", "e"]);
        let urls: Vec<_> = t.requests().iter().skip(1).map(|r| r.url.clone()).collect();
        assert!(urls[1].ends_with("offset=2"));
        assert!(urls[2].ends_with("offset=4"));
    }

    #[test]
    fn list_all_stops_on_empty_page_after_full_page() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page(&["a", "b"]))
            .respond(200, &page(&[]));
        let items = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();
        assert_eq!(names(&items), ["a", "b"]);
    }

    #[test]
    fn expired_token_mid_export_is_refreshed_and_request_retried() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(401, "expired")
            .respond(200, &token_body("tok-2", 900))
            .respond(200, &page(&["a"]));
        let items = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();

        assert_eq!(names(&items), ["a"]);
        let reqs = t.requests();
        assert_eq!(reqs[3].header_value("authorization"), Some("Bearer tok-2"));
    }

    #[test]
    fn second_401_is_unauthorized_not_a_loop() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(401, "no")
            .respond(200, &token_body("tok-2", 900))
            .respond(401, "still no");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Unauthorized { .. }), "{err:?}");
        assert_eq!(t.requests().len(), 4);
    }

    #[test]
    fn non_success_status_is_reported_with_body() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(404, "no such path");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(
            matches!(err, ClientError::Status { status: 404, .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("no such path"));
    }

    #[test]
    fn invalid_json_is_reported() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, "<html>");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
    }

    fn api_fixture(file: &str) -> String {
        let path = format!("{}/tests/fixtures/api/{file}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    fn fixture_for(collection: &str) -> String {
        match collection {
            "security-rules" => api_fixture("security-rules-pre.json"),
            other => api_fixture(&format!("{other}.json")),
        }
    }

    #[test]
    fn body_that_is_not_utf8_is_invalid_json() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond_bytes(200, b"{\"data\": [{\"name\": \"a\xffb\"}]}");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
        assert!(err.to_string().contains("UTF-8"), "{err}");
    }

    #[test]
    fn every_export_path_fixture_parses_through_list_all() {
        for c in all_collections() {
            let (name, path) = (c.name, c.path);
            let body = fixture_for(name);
            let fixture = json::parse(&body).unwrap();
            let total = match c.answer {
                Answer::Paged => fixture["total"].as_u64().unwrap() as usize,
                Answer::Bare => fixture.as_array().unwrap().len(),
                Answer::Object => 1,
            };

            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            match (c.catalog, SHAPED_PATHS.iter().any(|s| s.name == name)) {
                (Some(_), _) => t.respond_catalog(200, &body),
                (None, true) => t.respond_shaped(200, &body),
                (None, false) => t.respond(200, &body),
            };
            let items = client(&t, 200).list_collection(c, "Shared").unwrap();

            assert_eq!(items.len(), total, "{name}");
            assert!(
                items.iter().all(|i| c.key_of(i).is_some()),
                "{name}: every item has what identifies it"
            );
            // A collection behind a predefined catalog asks for the size
            // of the catalog first.
            let requests: Vec<_> = t
                .all_requests()
                .into_iter()
                .filter(|r| !r.url.contains("?snippet="))
                // A collection the tenant may not serve is asked about once.
                .filter(|r| !r.url.ends_with("?limit=1&offset=0"))
                .collect();
            assert_eq!(requests.len(), 2, "{name}: one page is enough");
            assert!(requests[1].url.contains(&format!("{path}?folder=Shared")));
            assert_eq!(
                requests[1].url.contains("limit="),
                c.answer == Answer::Paged,
                "{name}: only a paged listing sends limit and offset"
            );
        }
    }

    #[test]
    fn post_rules_fixture_parses_through_list_all() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &api_fixture("security-rules-post.json"));
        let items = client(&t, 200)
            .list_all("/config/security/v1/security-rules", "Shared", &[])
            .unwrap();
        assert_eq!(names(&items), ["example-web-security-rule"]);
        assert_eq!(items[0]["position"], "post");
    }

    #[test]
    fn folders_fixture_parses_through_get_json() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &api_fixture("folders.json"));
        let body = client(&t, 200)
            .get_json(FOLDERS_PATH, &[("limit", "200")])
            .unwrap();

        let folders = body["data"].as_array().unwrap();
        assert_eq!(
            names(folders),
            [
                "All",
                "example-firewalls",
                "example-branch",
                "example-cloud",
                "000000000000001"
            ]
        );
        assert!(
            !names(folders).contains(&"Shared"),
            "the live listing has no Shared folder"
        );
        assert_eq!(folders[0]["parent"], "");
        assert!(folders[0].get("display_name").is_none());
        assert_eq!(folders[2]["snippets"], json!(["example-snippet"]));
        assert_eq!(folders[3]["type"], "cloud");
        let device = &folders[4];
        assert_eq!(device["type"], "on-prem");
        assert_eq!(device["device_only"], true);
        assert!(device["model"].as_str().is_some() && device["serial_number"].as_str().is_some());
        assert_eq!(
            t.requests()[1].url,
            "https://api.strata.paloaltonetworks.com/config/setup/v1/folders?limit=200"
        );
    }

    #[test]
    fn response_without_data_array_is_an_error_not_an_empty_list() {
        for body in [r#"{"total": 3}"#, r#"{"data": {"name": "x"}}"#, "[]"] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(200, body);
            let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
            assert!(matches!(err, ClientError::InvalidJson { .. }), "{body}");
            assert!(err.to_string().contains("data"), "{err}");
        }
    }

    #[test]
    fn item_that_is_not_an_object_is_an_error() {
        for (pages, index) in [
            (vec![r#"{"data": [1], "total": 1}"#], 0),
            (vec![r#"{"data": [{"name": "a"}, "stray"], "total": 2}"#], 1),
            (
                vec![
                    r#"{"data": [{"name": "a"}, {"name": "b"}], "total": 4}"#,
                    r#"{"data": [{"name": "c"}, null], "total": 4}"#,
                ],
                3,
            ),
            (vec![r#"{"data": [[{"name": "a"}]], "total": 1}"#], 0),
        ] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            for body in &pages {
                t.respond(200, body);
            }
            let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
            assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
            let text = err.to_string();
            assert!(text.contains(PATH), "{text}");
            assert!(text.contains(&format!("item {index} ")), "{text}");
            assert!(!text.contains("stray"), "{text}");
        }
    }

    fn page_with_total(names: &[&str], total: usize) -> String {
        let data: Vec<_> = names.iter().map(|n| json!({ "name": (*n) })).collect();
        json!({ "data": data, "total": total }).to_string()
    }

    #[test]
    fn short_pages_continue_until_total_is_reached() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["a", "b"], 5))
            .respond(200, &page_with_total(&["c", "d"], 5))
            .respond(200, &page_with_total(&["e"], 5));
        let items = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap();

        assert_eq!(names(&items), ["a", "b", "c", "d", "e"]);
        let urls: Vec<_> = t.requests().iter().skip(1).map(|r| r.url.clone()).collect();
        assert!(urls[1].ends_with("offset=2"), "{urls:?}");
        assert!(urls[2].ends_with("offset=4"), "{urls:?}");
    }

    #[test]
    fn full_last_page_with_total_needs_no_extra_request() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["a", "b"], 4))
            .respond(200, &page_with_total(&["c", "d"], 4));
        let items = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap();
        assert_eq!(names(&items), ["a", "b", "c", "d"]);
        assert_eq!(t.requests().len(), 3);
    }

    #[test]
    fn empty_page_before_total_is_reached_is_an_error() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["a"], 3))
            .respond(200, &page_with_total(&[], 3));
        let err = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("1 of 3"), "{msg}");
        assert_eq!(t.requests().len(), 3, "no request after the empty page");
    }

    #[test]
    fn repeated_page_is_an_error_not_a_long_loop() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        for _ in 0..5 {
            t.respond(200, &page_with_total(&["a"], 1_000_000));
        }
        let err = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("repeats"), "{err}");
        assert_eq!(t.requests().len(), 3);
    }

    #[test]
    fn echoed_offset_that_does_not_match_the_request_is_an_error() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(
                200,
                &json!({"data": [{"name": "a"}], "offset": 0, "total": 3}).to_string(),
            )
            .respond(
                200,
                &json!({"data": [{"name": "b"}], "offset": 0, "total": 3}).to_string(),
            );
        let err = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("offset"), "{err}");
    }

    #[test]
    fn total_that_changes_between_pages_is_an_error() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["a", "b"], 4))
            .respond(200, &page_with_total(&["c", "d", "e"], 5));
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("changed from 4 to 5"), "{err}");
    }

    #[test]
    fn id_repeated_across_pages_is_an_error() {
        let item = |id: &str, n: &str| json!({"id": id, "name": n});
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(
                200,
                &json!({"data": [(item("1", "a")), (item("2", "b"))], "total": 4}).to_string(),
            )
            .respond(
                200,
                &json!({"data": [(item("2", "b")), (item("3", "c"))], "total": 4}).to_string(),
            );
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("more than once"), "{err}");
    }

    #[test]
    fn extra_query_goes_between_folder_and_paging() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page(&["a"]));
        client(&t, 2)
            .list_all(PATH, "Shared", &[("position", "post")])
            .unwrap();
        assert!(
            t.requests()[1]
                .url
                .ends_with("?folder=Shared&position=post&limit=2&offset=0"),
            "{}",
            t.requests()[1].url
        );
    }

    #[test]
    fn page_count_is_capped() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        for n in ["a", "b", "c", "d"] {
            t.respond(200, &page_with_total(&[n], 1_000_000));
        }
        let mut c = client(&t, 200);
        c.max_pages = 3;
        let err = c.list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains("3 pages"), "{err}");
        assert_eq!(t.requests().len(), 4);
    }

    #[test]
    fn auth_error_message_is_not_repeated_in_the_source_chain() {
        let t = FakeTransport::default();
        t.respond(401, "invalid_client");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        let top = err.to_string();
        let mut source = std::error::Error::source(&err);
        while let Some(e) = source {
            assert_ne!(e.to_string(), top, "duplicate message in chain");
            source = e.source();
        }
    }

    #[test]
    fn auth_failure_surfaces_as_auth_error() {
        let t = FakeTransport::default();
        t.respond(401, "invalid_client");
        let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
        assert!(
            matches!(err, ClientError::Auth(AuthError::Rejected { .. })),
            "{err:?}"
        );
    }

    #[test]
    fn error_text_escapes_control_and_bidi_characters_from_the_server_body() {
        for status in [401, 500] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(status, "oops\u{1b}[31m\u{202e}\u{2028}end");
            if status == 401 {
                t.respond(200, &token_body("tok-2", 900));
                t.respond(status, "oops\u{1b}[31m\u{202e}\u{2028}end");
            }
            let err = client(&t, 200).list_all(PATH, "Shared", &[]).unwrap_err();
            let text = err.to_string();
            assert!(
                text.ends_with(r"oops\u{1b}[31m\u{202e}\u{2028}end"),
                "{text:?}"
            );
            assert!(
                !text.chars().any(crate::text::is_unsafe_for_terminal),
                "{text:?}"
            );
        }
    }

    const ID: &str = "00000000-0000-4000-8000-0000000000a1";
    const OTHER_ID: &str = "00000000-0000-4000-8000-0000000000B2";
    const API: &str = "https://api.strata.paloaltonetworks.com";

    fn collection_named(name: &str) -> &'static Collection {
        EXPORT_PATHS.iter().find(|c| c.name == name).unwrap()
    }

    fn address() -> Value {
        json!({"name": "example-host", "ip_netmask": "192.0.2.10/32", "tag": ["example-tag"]})
    }

    fn stored(object: &Value) -> String {
        let mut map = object.as_object().unwrap().clone();
        map.insert("id".to_string(), Value::from(ID));
        map.insert("folder".to_string(), Value::from("Shared"));
        Value::from(map).to_string()
    }

    fn body_text(req: &Request) -> &str {
        std::str::from_utf8(&req.body).unwrap()
    }

    #[test]
    fn create_posts_the_object_with_folder_in_the_body() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(201, &stored(&address()));
        let created = client(&t, 200)
            .create(collection_named("addresses"), "Shared", &address())
            .unwrap();

        assert_eq!(created["id"], ID);
        assert_eq!(created["name"], "example-host");
        let reqs = t.requests();
        assert_eq!(reqs.len(), 2);
        let req = &reqs[1];
        assert_eq!(req.method, Method::Post);
        assert_eq!(req.url, format!("{API}/config/objects/v1/addresses"));
        assert_eq!(req.header_value("authorization"), Some("Bearer tok-1"));
        assert_eq!(req.header_value("content-type"), Some("application/json"));
        assert_eq!(req.headers.len(), 2);
        assert_eq!(
            body_text(req),
            r#"{"folder":"Shared","ip_netmask":"192.0.2.10/32","name":"example-host","tag":["example-tag"]}"#
        );
        assert!(!req.retry_safe, "a create must not be repeated");
    }

    #[test]
    fn create_drops_id_and_accepts_a_matching_folder_field() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(201, &stored(&address()));
        let object = json!({"id": OTHER_ID, "folder": "My Folder", "name": "a"});
        client(&t, 200)
            .create(collection_named("tags"), "My Folder", &object)
            .unwrap();
        assert_eq!(
            body_text(&t.requests()[1]),
            r#"{"folder":"My Folder","name":"a"}"#
        );
    }

    #[test]
    fn create_sends_the_rulebase_as_the_position_query() {
        for (name, query) in [
            ("security-rules", "?position=pre"),
            ("security-rules-post", "?position=post"),
        ] {
            let t = FakeTransport::default();
            let rule = json!({"name": "example-rule", "action": "allow"});
            t.respond(200, &token_body("tok-1", 900))
                .respond(201, &stored(&rule));
            client(&t, 200)
                .create(collection_named(name), "Shared", &rule)
                .unwrap();
            let req = &t.requests()[1];
            assert_eq!(req.method, Method::Post);
            assert_eq!(
                req.url,
                format!("{API}/config/security/v1/security-rules{query}")
            );
            assert_eq!(
                body_text(req),
                r#"{"action":"allow","folder":"Shared","name":"example-rule"}"#
            );
        }
    }

    #[test]
    fn only_the_rulebases_are_ordered_collections() {
        let ordered: Vec<(&str, bool)> = EXPORT_PATHS
            .iter()
            .filter(|c| c.ordered)
            .map(|c| (c.name, c.movable))
            .collect();
        assert_eq!(
            ordered,
            [
                ("security-rules", true),
                ("security-rules-post", true),
                ("decryption-rules", true),
                ("decryption-rules-post", true),
                ("authentication-rules", true),
                ("authentication-rules-post", true),
                ("app-override-rules", true),
                ("app-override-rules-post", true),
                ("qos-policy-rules", true),
                ("qos-policy-rules-post", true),
                ("nat-rules", false),
                ("nat-rules-post", false),
                ("pbf-rules", false),
                ("pbf-rules-post", false),
                ("dos-protection-rules", false),
                ("dos-protection-rules-post", false),
                ("sdwan-rules", false),
                ("sdwan-rules-post", false),
                ("network_packet_broker_rules", false),
                ("network_packet_broker_rules-post", false),
            ]
        );
        assert!(EXPORT_PATHS.iter().all(|c| c.ordered || !c.movable));
    }

    #[test]
    fn a_rulebase_knows_its_position_its_twin_and_its_snippet_collection() {
        for c in EXPORT_PATHS.iter().filter(|c| c.ordered) {
            let post = c.name.ends_with("-post");
            let expected = match post {
                true => (Rulebase::Post, "position=post"),
                false => (Rulebase::Pre, "position=pre"),
            };
            assert_eq!(c.rulebase(), Some(expected.0), "{}", c.name);
            let query: Vec<String> = c.query.iter().map(|(k, v)| format!("{k}={v}")).collect();
            assert_eq!(query, [expected.1], "{}", c.name);
            let twin = c.other_rulebase().unwrap();
            let pre = c.name.trim_end_matches("-post");
            assert_eq!(twin.path, c.path);
            assert_eq!(
                twin.name,
                if post {
                    pre.to_string()
                } else {
                    format!("{pre}-post")
                }
            );
            assert_eq!(c.snippet_collection().unwrap().name, pre);
            let key = match pre {
                "security-rules" | "decryption-rules" | "qos-policy-rules" | "sdwan-rules" => {
                    Some("action")
                }
                "authentication-rules" => Some("source"),
                "nat-rules" => Some("service"),
                "dos-protection-rules" => Some("protection"),
                "app-override-rules" | "pbf-rules" | "network_packet_broker_rules" => None,
                other => panic!("no content key decided for {other}"),
            };
            assert_eq!(c.content_key, key, "{}", c.name);
            let warns = key.is_some() && c.name != "security-rules-post";
            assert_eq!(c.warns_without_content(), warns, "{}", c.name);
        }
        assert_eq!(of("tags").rulebase(), None);
        assert!(of("tags").other_rulebase().is_none() && of("tags").snippet_collection().is_none());
        let picked = snippet_collections(&[
            of("tags"),
            of("nat-rules-post"),
            of("security-rules"),
            of("remote-networks"),
            of("applications"),
        ]);
        let names: Vec<&str> = picked.iter().map(|c| c.name).collect();
        assert_eq!(names, ["tags", "security-rules", "nat-rules"]);
        assert!(snippet_collection_named("nat-rules").is_some());
        assert!(snippet_collection_named("nat-rules-post").is_none());
        assert!(snippet_collection_named("tags").is_some());
        assert!(snippet_collection_named("remote-networks").is_none());
        assert!(snippet_collection_named("applications").is_none());
        assert!(snippet_collection_named("no such collection").is_none());
    }

    #[test]
    fn only_the_rulebases_declare_sets_and_strip_position() {
        for c in EXPORT_PATHS {
            if c.ordered && c.path != SECURITY_RULES {
                assert_eq!(c.strip, ["position"], "{}", c.name);
                assert!(
                    c.sets.is_empty(),
                    "{}: the spec marks no array a set",
                    c.name
                );
            } else if c.ordered {
                assert_eq!(c.strip, ["position"], "{}", c.name);
                assert_eq!(
                    c.sets,
                    [
                        "application",
                        "category",
                        "destination",
                        "destination_hip",
                        "from",
                        "service",
                        "source",
                        "source_user",
                        "tag",
                        "to"
                    ],
                    "{}",
                    c.name
                );
            } else if c.name == "variables" {
                assert_eq!(c.strip, ["used_in", "overridden"]);
                assert!(c.sets.is_empty());
            } else {
                assert!(c.strip.is_empty() && c.sets.is_empty(), "{}", c.name);
            }
        }
    }

    #[test]
    fn write_urls_for_every_export_collection() {
        // A keyed collection (certificates) has requests of its own, which
        // `a_certificate_is_imported_with_its_key_and_exported_by_id` pins.
        for c in EXPORT_PATHS
            .iter()
            .filter(|c| c.writes == Writes::Allowed && c.keyed.is_none())
            .filter(|c| c.address == Address::Id)
        {
            let t = FakeTransport::default();
            let object = json!({"name": "a"});
            t.respond(200, &token_body("tok-1", 900))
                .respond(201, &stored(&object))
                .respond(200, &stored(&object))
                .respond(200, "");
            let mut client = client(&t, 200);
            client.create(c, "Shared", &object).unwrap();
            client.update(c, ID, "Shared", &object).unwrap();
            client.delete(c, ID).unwrap();

            let reqs = t.requests();
            let seen: Vec<_> = reqs[1..]
                .iter()
                .map(|r| (r.method, r.url.clone(), r.retry_safe))
                .collect();
            let position = match c.rulebase() {
                Some(Rulebase::Pre) => "?position=pre",
                Some(Rulebase::Post) => "?position=post",
                None => "",
            };
            assert_eq!(
                seen,
                [
                    (Method::Post, format!("{API}{}{position}", c.path), false),
                    (Method::Put, format!("{API}{}/{ID}", c.path), false),
                    (Method::Delete, format!("{API}{}/{ID}", c.path), false),
                ],
                "{}",
                c.name
            );
            assert!(
                reqs.iter().all(|r| !r.url.contains("folder=")),
                "folder is never a query parameter on a write"
            );
        }
    }

    #[test]
    fn update_puts_the_object_to_its_id() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &stored(&address()));
        let mut object = address();
        object
            .as_object_mut()
            .unwrap()
            .insert("id".to_string(), Value::from(ID));
        let updated = client(&t, 200)
            .update(collection_named("addresses"), ID, "Shared", &object)
            .unwrap();

        assert_eq!(updated["id"], ID);
        let req = &t.requests()[1];
        assert_eq!(req.method, Method::Put);
        assert_eq!(req.url, format!("{API}/config/objects/v1/addresses/{ID}"));
        assert_eq!(req.header_value("authorization"), Some("Bearer tok-1"));
        assert_eq!(req.header_value("content-type"), Some("application/json"));
        assert_eq!(
            body_text(req),
            r#"{"folder":"Shared","ip_netmask":"192.0.2.10/32","name":"example-host","tag":["example-tag"]}"#
        );
        assert!(!req.retry_safe);
    }

    #[test]
    fn delete_sends_no_body_and_ignores_the_answer_body() {
        for answer in ["", "{}", "deleted", r#"{"id": "x"}"#] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(200, answer);
            client(&t, 200)
                .delete(collection_named("tags"), ID)
                .unwrap();
            let req = &t.requests()[1];
            assert_eq!(req.method, Method::Delete);
            assert_eq!(req.url, format!("{API}/config/objects/v1/tags/{ID}"));
            assert!(req.body.is_empty());
            assert_eq!(req.header_value("authorization"), Some("Bearer tok-1"));
            assert_eq!(req.header_value("content-type"), None);
            assert!(!req.retry_safe);
        }
    }

    fn rules_of(rulebase: Rulebase) -> &'static Collection {
        match rulebase {
            Rulebase::Pre => of("security-rules"),
            Rulebase::Post => of("security-rules-post"),
        }
    }

    #[test]
    fn move_security_rule_posts_destination_and_rulebase() {
        let cases = [
            (
                Rulebase::Pre,
                MoveTo::Top,
                r#"{"destination":"top","rulebase":"pre"}"#.to_string(),
            ),
            (
                Rulebase::Post,
                MoveTo::Bottom,
                r#"{"destination":"bottom","rulebase":"post"}"#.to_string(),
            ),
            (
                Rulebase::Pre,
                MoveTo::Before(OTHER_ID.to_string()),
                format!(
                    r#"{{"destination":"before","destination_rule":"{OTHER_ID}","rulebase":"pre"}}"#
                ),
            ),
            (
                Rulebase::Post,
                MoveTo::After(OTHER_ID.to_string()),
                format!(
                    r#"{{"destination":"after","destination_rule":"{OTHER_ID}","rulebase":"post"}}"#
                ),
            ),
        ];
        for (rulebase, to, body) in cases {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(200, "");
            client(&t, 200)
                .move_rule(rules_of(rulebase), ID, &to)
                .unwrap();
            let req = &t.requests()[1];
            assert_eq!(req.method, Method::Post);
            assert_eq!(
                req.url,
                format!("{API}/config/security/v1/security-rules/{ID}:move")
            );
            assert_eq!(body_text(req), body);
            assert_eq!(req.header_value("content-type"), Some("application/json"));
            assert_eq!(req.header_value("authorization"), Some("Bearer tok-1"));
            assert!(!req.retry_safe, "a move must not be repeated");
        }
    }

    #[test]
    fn move_refuses_a_bad_anchor_before_sending() {
        let t = FakeTransport::default();
        let mut c = client(&t, 200);
        for to in [
            MoveTo::Before("not-a-uuid".to_string()),
            MoveTo::After(String::new()),
            MoveTo::Before(ID.to_string()),
            MoveTo::After(ID.to_ascii_uppercase()),
        ] {
            let err = c.move_rule(rules_of(Rulebase::Pre), ID, &to).unwrap_err();
            assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
        }
        assert!(t.requests().is_empty(), "not even a token request");
    }

    #[test]
    fn an_id_that_is_not_a_uuid_never_reaches_the_url() {
        let bad_ids = [
            "",
            "x",
            "../addresses",
            "00000000-0000-4000-8000-0000000000a1/",
            "00000000-0000-4000-8000-0000000000a1?x=1",
            "00000000-0000-4000-8000-0000000000a1:move",
            "00000000-0000-4000-8000-0000000000a",
            "00000000-0000-4000-8000-0000000000a11",
            "00000000 0000-4000-8000-0000000000a1",
            "00000000-0000-4000-8000_0000000000a1",
            "0000000-00000-4000-8000-0000000000a1",
            "g0000000-0000-4000-8000-0000000000a1",
            "00000000-0000-4000-8000-0000000000\u{e9}",
            "\u{ff10}0000000-0000-4000-8000-0000000000a1",
        ];
        let t = FakeTransport::default();
        let mut c = client(&t, 200);
        let col = collection_named("addresses");
        for id in bad_ids {
            let errors = [
                c.update(col, id, "Shared", &address()).unwrap_err(),
                c.delete(col, id).unwrap_err(),
                c.move_rule(rules_of(Rulebase::Pre), id, &MoveTo::Top)
                    .unwrap_err(),
            ];
            for err in errors {
                assert!(
                    matches!(err, ClientError::BadArgument(_)),
                    "{id:?}: {err:?}"
                );
                let text = err.to_string();
                assert!(text.starts_with("request not sent: "), "{text}");
                assert!(id.is_empty() || !text.contains(id), "{text}");
            }
        }
        assert!(t.requests().is_empty());
        assert!(is_uuid(ID) && is_uuid(OTHER_ID) && is_uuid(&ID.to_ascii_uppercase()));
    }

    #[test]
    fn objects_that_cannot_be_written_to_the_folder_are_refused() {
        let cases = [
            (json!(["a"]), "Shared", "must be a JSON object"),
            (json!("a"), "Shared", "must be a JSON object"),
            (json!({"name": "a"}), "", "folder name is empty"),
            (json!({"name": "a", "snippet": "s"}), "Shared", "snippet"),
            (json!({"name": "a", "device": "d"}), "Shared", "device"),
            (
                json!({"name": "a", "folder": "Shared", "snippet": "s"}),
                "Shared",
                "snippet",
            ),
            (
                json!({"name": "secret-name", "folder": "All"}),
                "Shared",
                "does not name the target folder",
            ),
            (
                json!({"name": "a", "folder": 1}),
                "Shared",
                "does not name the target folder",
            ),
            (
                json!({"name": "a", "folder": "shared"}),
                "Shared",
                "does not name the target folder",
            ),
        ];
        let t = FakeTransport::default();
        let mut c = client(&t, 200);
        let col = collection_named("addresses");
        for (object, folder, expected) in cases {
            for err in [
                c.create(col, folder, &object).unwrap_err(),
                c.update(col, ID, folder, &object).unwrap_err(),
            ] {
                assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                let text = err.to_string();
                assert!(text.contains(expected), "{text}");
                assert!(!text.contains("secret-name"), "{text}");
                assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            }
        }
        assert!(t.requests().is_empty());
    }

    type Write = fn(&mut ScmClient) -> Result<(), ClientError>;

    /// Every write operation with its method and path as errors print them.
    fn writes() -> [(Write, &'static str); 4] {
        [
            (
                |c| {
                    c.create(collection_named("addresses"), "Shared", &address())
                        .map(drop)
                },
                "POST /config/objects/v1/addresses",
            ),
            (
                |c| {
                    c.update(collection_named("addresses"), ID, "Shared", &address())
                        .map(drop)
                },
                "PUT /config/objects/v1/addresses/00000000-0000-4000-8000-0000000000a1",
            ),
            (
                |c| c.delete(collection_named("addresses"), ID),
                "DELETE /config/objects/v1/addresses/00000000-0000-4000-8000-0000000000a1",
            ),
            (
                |c| c.move_rule(rules_of(Rulebase::Pre), ID, &MoveTo::Top),
                "POST /config/security/v1/security-rules/00000000-0000-4000-8000-0000000000a1:move",
            ),
        ]
    }

    #[test]
    fn a_401_on_a_write_refreshes_the_token_and_sends_it_once_more() {
        for (write, label) in writes() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(401, "expired")
                .respond(200, &token_body("tok-2", 900))
                .respond(200, &stored(&address()));
            write(&mut client(&t, 200)).unwrap();

            let reqs = t.requests();
            assert_eq!(reqs.len(), 4, "{label}");
            assert_eq!(reqs[1].header_value("authorization"), Some("Bearer tok-1"));
            assert_eq!(reqs[3].header_value("authorization"), Some("Bearer tok-2"));
            assert_eq!(reqs[1].method, reqs[3].method);
            assert_eq!(reqs[1].url, reqs[3].url);
            assert_eq!(reqs[1].body, reqs[3].body);
            assert!(!reqs[3].retry_safe);
        }
    }

    #[test]
    fn a_second_401_on_a_write_is_unauthorized() {
        for (write, label) in writes() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(401, "no")
                .respond(200, &token_body("tok-2", 900))
                .respond(401, "still no");
            let err = write(&mut client(&t, 200)).unwrap_err();
            assert!(matches!(err, ClientError::Unauthorized { .. }), "{err:?}");
            assert_eq!(t.requests().len(), 4);
            let text = err.to_string();
            assert!(text.starts_with(&format!("{label}: HTTP 401")), "{text}");
            assert!(text.ends_with("still no"), "{text}");
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
        }
    }

    #[test]
    fn a_refused_write_reports_method_status_and_server_text() {
        let conflict = r#"{"_errors":[{"code":"API_I00013","message":"Name Not Unique","details":{}}],"_request_id":"00000000-0000-4000-8000-000000000000"}"#;
        for (write, label) in writes() {
            for status in [400, 403, 404, 409, 429] {
                let t = FakeTransport::default();
                t.respond(200, &token_body("tok-1", 900))
                    .respond(status, conflict);
                let err = write(&mut client(&t, 200)).unwrap_err();
                match &err {
                    ClientError::Status { status: s, .. } => assert_eq!(*s, status),
                    other => panic!("{other:?}"),
                }
                assert_eq!(
                    err.to_string(),
                    format!("{label}: HTTP {status}: {conflict}")
                );
                assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
                assert_eq!(t.requests().len(), 2, "sent once");
            }
        }
    }

    const UNKNOWN_NOTE: &str = "may or may not have been applied";

    #[test]
    fn a_server_error_on_a_write_is_not_repeated_and_leaves_the_outcome_open() {
        for (write, label) in writes() {
            for status in [500, 502, 503, 504] {
                let t = FakeTransport::default();
                t.respond(200, &token_body("tok-1", 900))
                    .respond(status, "upstream\u{1b}[2J");
                let err = write(&mut client(&t, 200)).unwrap_err();
                assert_eq!(err.write_outcome(), WriteOutcome::Unknown);
                let text = err.to_string();
                assert!(
                    text.starts_with(&format!("{label}: HTTP {status}: upstream\\u{{1b}}[2J. ")),
                    "{text}"
                );
                assert!(text.contains(UNKNOWN_NOTE), "{text}");
                assert_eq!(t.requests().len(), 2, "sent once");
            }
        }
    }

    #[test]
    fn a_network_failure_on_a_write_is_not_repeated_and_leaves_the_outcome_open() {
        for (write, label) in writes() {
            for (failure, outcome) in [
                (HttpError::closed_early(), WriteOutcome::Unknown),
                (
                    HttpError::Network("timed out".into()),
                    WriteOutcome::Unknown,
                ),
                (HttpError::Tls("bad record".into()), WriteOutcome::Unknown),
                (
                    HttpError::Protocol("no status".into()),
                    WriteOutcome::Unknown,
                ),
                (HttpError::TooLarge { limit: 1 }, WriteOutcome::Unknown),
                (
                    HttpError::Redirect {
                        status: 307,
                        location: None,
                    },
                    WriteOutcome::Unknown,
                ),
                (
                    HttpError::InvalidRequest("bad header".into()),
                    WriteOutcome::NotApplied,
                ),
                (HttpError::Proxy("refused".into()), WriteOutcome::NotApplied),
            ] {
                let t = FakeTransport::default();
                let cause = failure.to_string();
                t.respond(200, &token_body("tok-1", 900)).fail_with(failure);
                let err = write(&mut client(&t, 200)).unwrap_err();
                assert!(matches!(err, ClientError::Network { .. }), "{err:?}");
                assert_eq!(err.write_outcome(), outcome, "{cause}");
                let text = err.to_string();
                assert!(text.starts_with(&format!("{label}: {cause}")), "{text}");
                assert_eq!(
                    text.contains(UNKNOWN_NOTE),
                    outcome == WriteOutcome::Unknown,
                    "{text}"
                );
                assert_eq!(t.requests().len(), 2, "sent once");
            }
        }
    }

    /// Item 51: the worker threads that fetch listings ahead stop taking
    /// URLs once a stop was asked for.
    #[test]
    fn nothing_is_fetched_ahead_once_a_stop_was_asked_for() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        struct Counting(Arc<AtomicUsize>);
        impl Transport for Counting {
            fn send(&self, _: &Request) -> Result<Response, HttpError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(HttpError::Network("no answer".to_string()))
            }
        }
        let sent = Arc::new(AtomicUsize::new(0));
        let counter = sent.clone();
        let factory: TransportFactory =
            Box::new(move || Ok(Box::new(Counting(counter.clone())) as Box<dyn Transport>));
        let urls: Vec<String> = (0..20).map(|i| format!("https://x.example/{i}")).collect();
        let stop = crate::interrupt::Interrupt::new();
        assert_eq!(fetch_ahead(&factory, 4, "tok", &urls, &stop).len(), 20);
        assert_eq!(sent.load(Ordering::SeqCst), 20);
        stop.request();
        assert!(fetch_ahead(&factory, 4, "tok", &urls, &stop).is_empty());
        assert_eq!(sent.load(Ordering::SeqCst), 20);
    }

    /// Item 51: once a stop was asked for, a read is not sent, not even
    /// its token request, and a write still is: whoever sends writes stops
    /// between operations.
    #[test]
    fn an_interrupted_client_sends_no_read_and_still_sends_a_write() {
        let t = FakeTransport::default();
        let stop = crate::interrupt::Interrupt::new();
        let mut c = client(&t, 200).with_interrupt(stop.clone());
        stop.request();
        assert!(c.interrupted());
        let col = collection_named("addresses");
        let err = c.list_collection(col, "Shared").unwrap_err();
        assert!(matches!(err, ClientError::Interrupted { .. }), "{err:?}");
        assert_eq!(
            err.to_string(),
            "GET /config/objects/v1/addresses: request not sent: the run was interrupted (Ctrl-C)"
        );
        assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
        assert!(c.get_json("/config/setup/v1/folders", &[]).is_err());
        assert!(t.requests().is_empty());

        t.respond(200, &token_body("tok-1", 900))
            .respond(201, &json!({"id": ID, "name": "a"}).to_string());
        c.create(col, "Shared", &address()).unwrap();
        assert_eq!(t.requests().len(), 2);
    }

    #[test]
    fn a_failed_token_request_before_a_write_sends_no_write() {
        for (write, _) in writes() {
            let t = FakeTransport::default();
            t.respond(401, "invalid_client");
            let err = write(&mut client(&t, 200)).unwrap_err();
            assert!(matches!(err, ClientError::Auth(_)), "{err:?}");
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            assert!(!err.to_string().contains(UNKNOWN_NOTE));
            assert_eq!(t.requests().len(), 1);
        }
    }

    #[test]
    fn an_unreadable_answer_to_an_accepted_write_says_the_change_is_in_place() {
        let col = collection_named("addresses");
        for body in ["", "<html>", "[]", "null", "\"ok\""] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(201, body)
                .respond(200, body);
            let mut c = client(&t, 200);
            for err in [
                c.create(col, "Shared", &address()).unwrap_err(),
                c.update(col, ID, "Shared", &address()).unwrap_err(),
            ] {
                assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
                assert_eq!(err.write_outcome(), WriteOutcome::Applied);
                let text = err.to_string();
                assert!(text.contains("do not send it again"), "{text}");
                assert!(!text.contains(UNKNOWN_NOTE), "{text}");
            }
            assert_eq!(t.requests().len(), 3);
        }
    }

    #[test]
    fn read_errors_carry_no_note_about_a_change() {
        let failures: [fn(&FakeTransport); 4] = [
            |t| {
                t.respond(500, "boom");
            },
            |t| {
                t.fail("reset");
            },
            |t| {
                t.respond(200, "<html>");
            },
            |t| {
                t.respond(404, "none");
            },
        ];
        for queue in failures {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            queue(&t);
            let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied, "{err:?}");
            let text = err.to_string();
            assert!(
                text.starts_with("GET /config/objects/v1/addresses: "),
                "{text}"
            );
            assert!(!text.contains("change"), "{text}");
        }
    }

    #[derive(Clone, Default)]
    struct CountingEnv {
        sleeps: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl crate::retry::RetryEnv for CountingEnv {
        fn sleep(&self, _: std::time::Duration) {
            self.sleeps.set(self.sleeps.get() + 1);
        }

        fn unix_now(&self) -> u64 {
            0
        }

        fn notice(&self, _: &str) {}
    }

    /// A client wired like production: the retry layer around the transport.
    fn retrying_client(t: &FakeTransport, env: &CountingEnv) -> ScmClient {
        let retry = RetryTransport::with(
            t.clone(),
            crate::retry::RetryPolicy::default(),
            Box::new(env.clone()),
        );
        ScmClient::new(Box::new(retry), authenticator(&FakeClock::new()))
    }

    #[test]
    fn the_retry_layer_repeats_reads_but_never_a_write() {
        for (write, label) in writes() {
            let t = FakeTransport::default();
            let env = CountingEnv::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond_with_headers(503, &[("Retry-After", "1")], b"busy");
            let err = write(&mut retrying_client(&t, &env)).unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: 503, .. }),
                "{label}: {err:?}"
            );
            assert_eq!(t.requests().len(), 2, "{label}: the write went out once");
            assert_eq!(env.sleeps.get(), 0);

            let t = FakeTransport::default();
            let env = CountingEnv::default();
            t.respond(200, &token_body("tok-1", 900)).fail("reset");
            let err = write(&mut retrying_client(&t, &env)).unwrap_err();
            assert!(
                matches!(err, ClientError::Network { .. }),
                "{label}: {err:?}"
            );
            assert_eq!(t.requests().len(), 2, "{label}: the write went out once");
            assert_eq!(env.sleeps.get(), 0);
        }

        let t = FakeTransport::default();
        let env = CountingEnv::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(503, "busy")
            .respond(200, &page(&["a"]));
        let items = retrying_client(&t, &env)
            .list_all(PATH, "Shared", &[])
            .unwrap();
        assert_eq!(names(&items), ["a"]);
        assert_eq!(env.sleeps.get(), 1, "the GET was retried");
    }

    #[test]
    fn list_folders_pages_without_a_folder_parameter() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &api_fixture("folders.json"));
        let folders = client(&t, 200).list_folders().unwrap();
        assert_eq!(
            names(&folders),
            [
                "All",
                "example-firewalls",
                "example-branch",
                "example-cloud",
                "000000000000001"
            ]
        );
        let reqs = t.requests();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[1].method, Method::Get);
        assert_eq!(
            reqs[1].url,
            format!("{API}/config/setup/v1/folders?limit=200&offset=0")
        );
        assert!(reqs[1].retry_safe);

        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["All", "a"], 3))
            .respond(200, &page_with_total(&["b"], 3));
        let folders = client(&t, 2).list_folders().unwrap();
        assert_eq!(names(&folders), ["All", "a", "b"]);
        assert_eq!(
            t.requests()[2].url,
            format!("{API}/config/setup/v1/folders?limit=2&offset=2")
        );
    }

    #[test]
    fn list_folders_fails_on_a_listing_that_does_not_add_up() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &page_with_total(&["All"], 3))
            .respond(200, &page_with_total(&[], 3));
        let err = client(&t, 200).list_folders().unwrap_err();
        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        assert!(err.to_string().contains(FOLDERS_PATH), "{err}");
    }
    const FOLDER_MISSING: &str = include_str!("../tests/fixtures/api/error-folder-missing.json");
    const FOLDER_PATTERN: &str = include_str!("../tests/fixtures/api/error-folder-pattern.json");

    const FOLDER_MISSING_PRISMA: &str =
        include_str!("../tests/fixtures/api/error-folder-missing-prisma.json");
    const FOLDER_ONE_OF: &str = include_str!("../tests/fixtures/api/error-folder-one-of.json");

    /// A refusal is recognized by its code together with its text, and
    /// only on a 400. Anything close to one stays an ordinary error.
    #[test]
    fn an_answer_that_only_resembles_a_folder_refusal_is_an_ordinary_error() {
        let wrong_text = FOLDER_MISSING_PRISMA.replace("Folder example-unused", "Object x");
        let wrong_code = FOLDER_MISSING_PRISMA.replace("PRISMA_ACCESS_API_I00013", "OTHER_1");
        let other_field = FOLDER_ONE_OF.replace("\\\"folder\\\"", "\\\"limit\\\"");
        assert_ne!(other_field, FOLDER_ONE_OF);
        // The word alone is not enough: the detail must start with the
        // quoted parameter name.
        let mentions = FOLDER_ONE_OF.replace(
            "\\\"folder\\\" must be one of",
            "\\\"name\\\" is not allowed with \\\"folder\\\" in",
        );
        assert_ne!(mentions, FOLDER_ONE_OF);
        let answers = [
            (400, wrong_text.as_str()),
            (400, wrong_code.as_str()),
            (400, other_field.as_str()),
            (400, mentions.as_str()),
            (400, ""),
            (500, ""),
            (500, FOLDER_MISSING_PRISMA),
            (403, FOLDER_MISSING),
            (404, FOLDER_ONE_OF),
        ];
        for (status, body) in answers {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            // A 500 is retried by nothing here: the fake has no retry layer.
            t.respond(status, body);
            let err = client(&t, 200)
                .list_all("/config/network/v1/zones", "example-unused", &[])
                .unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: s, .. } if s == status),
                "{status} {body}: {err:?}"
            );
        }
    }

    /// A transport every worker thread can share: it records the requests
    /// and answers by URL.
    #[derive(Clone, Default)]
    struct Workers {
        seen: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
    }

    impl Transport for Workers {
        fn send(&self, req: &Request) -> Result<Response, HttpError> {
            let auth = req
                .headers
                .iter()
                .find(|(k, _)| k == "Authorization")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            self.seen.lock().unwrap().push((req.url.clone(), auth));
            let (status, body) = if req.url.contains("/zones?") {
                (400, FOLDER_MISSING_PRISMA.to_string())
            } else if req.url.contains("/addresses?") {
                (401, "expired".to_string())
            } else if req.url.contains("/services?") {
                return Err(HttpError::Network("worker lost the connection".to_string()));
            } else {
                (200, page_with_total(&["ahead-1", "ahead-2"], 3))
            };
            Ok(Response {
                status,
                headers: Vec::new(),
                body: body.into_bytes(),
            })
        }
    }

    fn client_with_workers(t: &FakeTransport, jobs: usize) -> (ScmClient, Workers) {
        let workers = Workers::default();
        let mut c = client(t, 2);
        let shared = workers.clone();
        c.workers = Some(Box::new(move || {
            Ok(Box::new(shared.clone()) as Box<dyn Transport>)
        }));
        c.jobs = jobs;
        (c, workers)
    }

    fn of(name: &str) -> &'static Collection {
        super::collection_named(name).unwrap().1
    }

    /// The answers fetched ahead go through the same handling as answers
    /// received in order: paging, refusal, 401, and transport errors.
    // Goes into the `mod tests` of src/client.rs, in the module that holds
    // `client_with_workers` and `of`, after
    // `prefetched_first_pages_are_used_once_and_everything_else_is_sent_in_order`.
    /// Review of item 51: once a stop was asked for, a prefetch of
    /// listings sends nothing, not even a token request, as `prefetch_urls`
    /// and a read in order do.
    #[test]
    fn rev51_bug_a_prefetch_after_a_stop_sends_no_token_request() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (c, workers) = client_with_workers(&t, 3);
        let stop = crate::interrupt::Interrupt::new();
        let mut c = c.with_interrupt(stop.clone());
        stop.request();
        c.prefetch(&[(of("tags"), "Shared"), (of("addresses"), "Shared")])
            .unwrap();
        assert!(workers.seen.lock().unwrap().is_empty());
        assert!(t.requests().is_empty(), "{:?}", t.requests().len());
    }

    #[test]
    fn prefetched_first_pages_are_used_once_and_everything_else_is_sent_in_order() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, workers) = client_with_workers(&t, 3);
        let listings = [
            (of("tags"), "Shared"),
            (of("zones"), "Prisma Access"),
            (of("addresses"), "Shared"),
            (of("services"), "Shared"),
        ];
        c.prefetch(&listings).unwrap();

        let mut seen = workers.seen.lock().unwrap().clone();
        seen.sort();
        let urls: Vec<&str> = seen.iter().map(|(u, _)| u.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://api.strata.paloaltonetworks.com/config/network/v1/zones?folder=Prisma%20Access&limit=2&offset=0",
                "https://api.strata.paloaltonetworks.com/config/objects/v1/addresses?folder=Shared&limit=2&offset=0",
                "https://api.strata.paloaltonetworks.com/config/objects/v1/services?folder=Shared&limit=2&offset=0",
                "https://api.strata.paloaltonetworks.com/config/objects/v1/tags?folder=Shared&limit=2&offset=0",
            ]
        );
        assert!(seen.iter().all(|(_, auth)| auth == "Bearer tok-1"));
        assert_eq!(
            t.requests().len(),
            1,
            "only the token went through the main transport"
        );

        // The second page of a prefetched listing is asked for in order.
        t.respond(200, &page_with_total(&["later"], 3));
        let tags = c.list_collection(of("tags"), "Shared").unwrap();
        assert_eq!(names(&tags), ["ahead-1", "ahead-2", "later"]);
        assert!(t.requests()[1]
            .url
            .ends_with("/tags?folder=Shared&limit=2&offset=2"));

        let refused = c.list_collection(of("zones"), "Prisma Access").unwrap_err();
        assert!(
            matches!(refused, ClientError::FolderUnavailable { .. }),
            "{refused:?}"
        );

        let lost = c.list_collection(of("services"), "Shared").unwrap_err();
        assert!(matches!(lost, ClientError::Network { .. }), "{lost:?}");

        // A 401 fetched ahead is answered like any other: new token, once more.
        t.respond(200, &token_body("tok-2", 900))
            .respond(200, &page_with_total(&["live"], 1));
        let addresses = c.list_collection(of("addresses"), "Shared").unwrap();
        assert_eq!(names(&addresses), ["live"]);

        // An answer is taken once; the same listing again is sent in order.
        t.respond(200, &page_with_total(&["again"], 1));
        let again = c.list_collection(of("tags"), "Shared").unwrap();
        assert_eq!(names(&again), ["again"]);
        assert_eq!(
            workers.seen.lock().unwrap().len(),
            4,
            "nothing more went to the workers"
        );
    }

    /// Every answer fetched ahead used one token. When that token is
    /// refused, the first 401 gets a new token and the other answers are
    /// dropped, so the listings that follow cost one request each and no
    /// token request.
    #[test]
    fn a_prefetched_401_costs_one_token_request_whatever_the_number_of_listings() {
        #[derive(Clone, Default)]
        struct Expired(std::sync::Arc<std::sync::Mutex<usize>>);
        impl Transport for Expired {
            fn send(&self, _: &Request) -> Result<Response, HttpError> {
                *self.0.lock().unwrap() += 1;
                Ok(Response {
                    status: 401,
                    headers: Vec::new(),
                    body: b"expired".to_vec(),
                })
            }
        }
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 2);
        let expired = Expired::default();
        let shared = expired.clone();
        c.workers = Some(Box::new(move || {
            Ok(Box::new(shared.clone()) as Box<dyn Transport>)
        }));
        let wanted = ["tags", "addresses", "services", "regions", "schedules"];
        let listings: Vec<(&Collection, &str)> = wanted.iter().map(|n| (of(n), "Shared")).collect();
        c.prefetch(&listings).unwrap();
        assert_eq!(*expired.0.lock().unwrap(), 5);

        t.respond(200, &token_body("tok-2", 900));
        for _ in wanted {
            t.respond(200, &page_with_total(&["live"], 1));
        }
        for (collection, folder) in &listings {
            let items = c.list_collection(collection, folder).unwrap();
            assert_eq!(names(&items), ["live"]);
        }
        let sent = t.requests();
        let tokens = sent.iter().filter(|r| r.method == Method::Post).count();
        assert_eq!(tokens, 2, "the first token and one new one");
        assert_eq!(sent.len(), 2 + wanted.len());
        assert!(sent[2..]
            .iter()
            .all(|r| r.header_value("authorization") == Some("Bearer tok-2")));
    }

    /// A write whose URL equals a list URL that was fetched ahead must go to
    /// the network: only a GET takes a kept answer.
    #[test]
    fn a_post_to_a_url_that_was_fetched_ahead_is_sent() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, _) = client_with_workers(&t, 2);
        let url = format!("{API}/config/objects/v1/tags");
        let kept = Response {
            status: 200,
            headers: Vec::new(),
            body: b"{\"id\":\"kept\",\"name\":\"kept\"}".to_vec(),
        };
        c.prefetched.insert(url.clone(), Ok(kept));
        let stored = json!({"id": "00000000-0000-4000-8000-000000000001", "name": "sent"});
        t.respond(201, &stored.to_string());
        let answer = c
            .create(of("tags"), "Shared", &json!({"name": "sent"}))
            .unwrap();
        assert_eq!(answer["name"], "sent");
        assert_eq!(t.requests().last().unwrap().method, Method::Post);
        assert!(
            c.prefetched.contains_key(&url),
            "the kept answer was not used"
        );
    }

    /// An answer of one round that was not used must not serve the next.
    #[test]
    fn a_new_prefetch_round_drops_the_unused_answers_of_the_one_before() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, workers) = client_with_workers(&t, 2);
        c.prefetch(&[(of("tags"), "Shared"), (of("regions"), "Shared")])
            .unwrap();
        c.prefetch(&[(of("schedules"), "Shared"), (of("hip-objects"), "Shared")])
            .unwrap();
        assert_eq!(workers.seen.lock().unwrap().len(), 4);
        assert_eq!(c.prefetched.len(), 2);
        t.respond(200, &page_with_total(&["live"], 1));
        let tags = c.list_collection(of("tags"), "Shared").unwrap();
        assert_eq!(
            names(&tags),
            ["live"],
            "asked again, not taken from the first round"
        );
    }

    #[test]
    fn a_worker_factory_that_fails_leaves_every_request_to_be_sent_in_order() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 2);
        c.workers = Some(Box::new(|| Err(HttpError::Tls("no roots".to_string()))));
        c.prefetch(&[(of("tags"), "Shared"), (of("regions"), "Shared")])
            .unwrap();
        assert!(c.prefetched.is_empty());
        t.respond(200, &page_with_total(&["live"], 1));
        assert_eq!(c.list_collection(of("tags"), "Shared").unwrap().len(), 1);
    }

    #[test]
    fn a_prefetch_asks_with_the_page_size_of_each_collection() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, workers) = client_with_workers(&t, 1);
        // The size of the catalog is asked once, by the first listing;
        // from then on a folder listing is fetched ahead from that offset.
        t.catalog_of(2);
        assert!(c
            .list_collection(of("applications"), "All")
            .unwrap()
            .is_empty());
        c.prefetch(&[(of("applications"), "Shared"), (of("tags"), "Shared")])
            .unwrap();
        let seen = workers.seen.lock().unwrap().clone();
        assert!(
            seen[0]
                .0
                .ends_with("/applications?folder=Shared&limit=1000&offset=1"),
            "{seen:?}"
        );
        assert!(
            seen[1].0.ends_with("/tags?folder=Shared&limit=2&offset=0"),
            "{seen:?}"
        );
        // The kept answer is found again under that URL. The worker's page
        // does not start with a catalog entry, so the layout is not the
        // one seen and the folder is listed whole, with one more request.
        let asked = t.catalog_requests().len();
        let apps = c.list_collection(of("applications"), "Shared").unwrap();
        assert!(apps.is_empty());
        assert_eq!(t.requests().len(), 1, "the token");
        assert_eq!(t.catalog_requests().len(), asked + 1);
        // The kept first page of an ordinary collection is followed by
        // its second page, asked for in order.
        t.respond(200, &page_with_total(&["later"], 3));
        assert_eq!(c.list_collection(of("tags"), "Shared").unwrap().len(), 3);
        let sent = t.requests();
        assert_eq!(sent.len(), 2, "the token and the second page");
        assert!(
            sent[1]
                .url
                .ends_with("/tags?folder=Shared&limit=2&offset=2"),
            "{}",
            sent[1].url
        );
    }

    /// The second line behind the import planner: the client itself sends
    /// no write to a collection that is never written and no body with a
    /// value in a secret field.
    #[test]
    fn the_client_refuses_writes_the_registry_forbids_before_anything_is_sent() {
        let t = FakeTransport::default();
        let mut c = client(&t, 200);
        let never = json!({"name": "a"});
        // The requests the API was seen not to have for these collections.
        for (refused, why) in [
            (
                c.update(of("saas-tenant-restrictions"), ID, "Shared", &never)
                    .map(|_| ()),
                "saas-tenant-restrictions has no update by id request",
            ),
            (
                c.delete_named(of("saas-tenant-restrictions"), "Shared", "a"),
                "saas-tenant-restrictions has no delete by name request",
            ),
            (
                c.create(of("shared-infrastructure-settings"), "Shared", &never)
                    .map(|_| ()),
                "shared-infrastructure-settings has no create request",
            ),
        ] {
            assert_eq!(
                refused.unwrap_err().to_string(),
                format!("request not sent: {why}")
            );
        }
        // A certificate is created and replaced by its import request. An
        // object without the PEM text, a key without its
        // passphrase, a key that is no PEM block, and a passphrase the API
        // would refuse are all stopped here.
        const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        const KEY: &str =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";
        let certs = of("certificates");
        for (cert, why) in [
            (
                json!({"name": "a", "common_name": "a.example.com"}),
                "no certificate",
            ),
            (
                json!({"name": "a", "public_key": PEM, "private_key": KEY}),
                "come together",
            ),
            (
                json!({"name": "a", "public_key": PEM, "passphrase": "p"}),
                "secret field",
            ),
            (
                json!({"name": "a", "public_key": PEM, "private_key": "typed", "passphrase": "p"}),
                "secret field",
            ),
            (
                json!({"name": "a", "public_key": PEM, "private_key": KEY,
                       "passphrase": "0123456789012345678901234567890x"}),
                "secret field",
            ),
        ] {
            let mut keeping = client(&t, 200).with_stored_secrets(true);
            let err = keeping
                .create(certs, "Shared", &cert)
                .unwrap_err()
                .to_string();
            assert!(err.contains(why), "{err}");
            assert!(write_refusal(certs, "Shared", &cert).is_some());
        }
        let placeholder = crate::snapshot::SECRET_PLACEHOLDER;
        for secret in [json!(placeholder), json!(null), json!("typed by hand")] {
            let user = json!({"name": "u", "password": secret});
            for refused in [
                c.create(of("local-users"), "Shared", &user).map(|_| ()),
                c.update(of("local-users"), ID, "Shared", &user).map(|_| ()),
            ] {
                let err = refused.unwrap_err();
                assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                let text = err.to_string();
                assert!(text.contains("secret field"), "{text}");
                assert!(!text.contains("typed by hand"), "{text}");
            }
        }
        assert!(t.requests().is_empty(), "not even a token request");
        // The same text outside a secret path is ordinary content.
        t.respond(200, &token_body("tok-1", 900))
            .respond(201, &stored(&address()));
        let described = json!({"name": "h", "fqdn": "h.example.com", "description": placeholder});
        c.create(of("addresses"), "Shared", &described).unwrap();
    }

    /// The two requests of a keyed collection, as the lab tenant took them
    /// on 2026-12-24: the import carries the base64 of the PEM texts, and
    /// the export answers the key block after the certificate.
    #[test]
    fn a_certificate_is_imported_with_its_key_and_exported_by_id() {
        const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        const KEY: &str =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";
        const PASS: &str = "scmk1-0123456789abcdef01234567";
        let certs = of("certificates");
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, r#"{"id": "x", "name": "a"}"#)
            .respond(200, r#"{"name": "b"}"#)
            .respond(
                200,
                &json!({"certificate": (format!("{PEM}\n{KEY}\n"))}).to_string(),
            )
            .respond(200, &json!({"certificate": PEM}).to_string())
            .respond(200, "");
        let mut c = client(&t, 200).with_stored_secrets(true);
        let keyed = json!({"name": "a", "common_name": "a", "public_key": PEM,
                           "private_key": KEY, "passphrase": PASS});
        c.create(certs, "Shared", &keyed).unwrap();
        let plain = json!({"name": "b", "public_key": PEM});
        c.create(certs, "Shared", &plain).unwrap();
        assert_eq!(c.export_key(certs, ID, PASS).unwrap().as_deref(), Some(KEY));
        assert_eq!(c.export_key(certs, ID, PASS).unwrap(), None);
        c.delete(certs, ID).unwrap();
        assert!(c.export_key(certs, "not-a-uuid", PASS).is_err());
        assert!(c.export_key(of("tags"), ID, PASS).is_err());

        let reqs = t.requests();
        let body = |i: usize| json::parse_bytes(&reqs[i].body).unwrap();
        let b64 = |text: &str| http::base64_encode(format!("{text}\n").as_bytes());
        assert_eq!(reqs[1].method, Method::Post);
        assert_eq!(reqs[1].url, format!("{API}{}:import", certs.path));
        assert!(!reqs[1].retry_safe);
        assert_eq!(
            body(1),
            json!({"name": "a", "folder": "Shared", "format": "pem",
                   "certificate_file": (b64(PEM)), "key_file": (b64(KEY)), "passphrase": PASS})
        );
        assert_eq!(
            body(2),
            json!({"name": "b", "folder": "Shared", "format": "pem",
                   "certificate_file": (b64(PEM))})
        );
        assert_eq!(reqs[3].url, format!("{API}{}/{ID}:export", certs.path));
        assert_eq!(body(3), json!({"format": "pem", "passphrase": PASS}));
        assert_eq!(reqs[5].method, Method::Delete);
        assert_eq!(reqs.len(), 6, "a refused export sends nothing");
        // A passphrase the user typed in this run is sent as typed.
        let t2 = FakeTransport::default();
        t2.respond(200, &token_body("tok-1", 900))
            .respond(200, "{}");
        let typed = json!({"name": "a", "public_key": PEM, "private_key": KEY,
                           "passphrase": (crate::snapshot::supplied("Typed Pass 9"))});
        client(&t2, 200)
            .with_stored_secrets(true)
            .create(certs, "Shared", &typed)
            .unwrap();
        let sent = json::parse_bytes(&t2.requests()[1].body).unwrap();
        assert_eq!(sent["passphrase"], "Typed Pass 9");
        let long = json!({"name": "a", "public_key": PEM, "private_key": KEY,
                          "passphrase": (crate::snapshot::supplied(&"x".repeat(32)))});
        assert!(write_refusal(certs, "Shared", &long).is_some());
        // A client that was not told to send secrets refuses the key.
        let mut closed = client(&t, 200);
        assert!(closed.create(certs, "Shared", &keyed).is_err());
        assert_eq!(t.requests().len(), 6);
    }

    /// A client that was not told to send secrets refuses a key block
    /// under `private_key`, and still sends one that sits inside
    /// `public_key` after the certificate: `holds_stored_secret` and
    /// `Keyed::refusal` look at whole strings only.
    #[test]
    fn rev54_sec_a_client_without_secrets_sends_no_private_key_inside_the_certificate_text() {
        const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        const KEY: &str = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----";
        let certs = of("certificates");
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, r#"{"name": "a"}"#);
        let mut closed = client(&t, 200);
        let bundle = json!({"name": "a", "public_key": (format!("{PEM}\n{KEY}\n"))});
        let sent = closed.create(certs, "Shared", &bundle);
        let carried = t.requests().iter().any(|r| {
            json::parse_bytes(&r.body)
                .ok()
                .and_then(|b| b["certificate_file"].as_str().map(str::to_string))
                .and_then(|b64| http::base64_decode(&b64))
                .is_some_and(|pem| String::from_utf8_lossy(&pem).contains("PRIVATE KEY"))
        });
        assert!(
            sent.is_err() && !carried,
            "a client without stored secrets sent a private key in certificate_file"
        );
    }

    /// The certificate import words a refusal with part of the request
    /// (seen live). The error hides the base64 of the key file only when
    /// the answer holds all of it; a cut echo prints the start of the key.
    #[test]
    fn rev54_sec_a_cut_echo_of_the_key_file_is_not_printed_in_the_error() {
        const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        const PASS: &str = "scmk1-0123456789abcdef01234567";
        let key = format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----",
            "MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQI".repeat(8)
        );
        let b64 = http::base64_encode(format!("{key}\n").as_bytes());
        let echoed = &b64[..120];
        let certs = of("certificates");
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(
            400,
            &json!({"_errors": [{"code": "API_I00035", "message": "Invalid Request Payload",
                "details": [(format!("\"key_file\" is invalid, value: {echoed}"))]}]})
            .to_string(),
        );
        let mut c = client(&t, 200).with_stored_secrets(true);
        let cert = json!({"name": "a", "public_key": PEM, "private_key": key, "passphrase": PASS});
        let err = c.create(certs, "Shared", &cert).unwrap_err().to_string();
        assert!(
            !err.contains(&b64[..40]),
            "the error prints the base64 of the private key: {err}"
        );
    }

    /// Every reference the registry declares, written out, so that a
    /// dropped or changed entry fails here.
    #[test]
    fn the_reference_fields_of_the_registry_are_exactly_these() {
        let any_interface: &[&str] = &[
            "ethernet-interfaces",
            "aggregate-interfaces",
            "layer2-subinterfaces",
            "layer3-subinterfaces",
            "vlan-interfaces",
            "loopback-interfaces",
            "tunnel-interfaces",
        ];
        let parents: &[&str] = &["ethernet-interfaces", "aggregate-interfaces"];
        let expected: &[(&str, &str, &[&str])] = &[
            ("address-groups", "static", &["addresses", "address-groups"]),
            ("service-groups", "members", &["services", "service-groups"]),
            (
                "certificate-profiles",
                "ca_certificates.name",
                &["certificates"],
            ),
            (
                "application-groups",
                "members",
                &["applications", "application-groups", "application-filters"],
            ),
            (
                "external-dynamic-lists",
                "type.domain.certificate_profile",
                &["certificate-profiles"],
            ),
            (
                "external-dynamic-lists",
                "type.imei.certificate_profile",
                &["certificate-profiles"],
            ),
            (
                "external-dynamic-lists",
                "type.imsi.certificate_profile",
                &["certificate-profiles"],
            ),
            (
                "external-dynamic-lists",
                "type.ip.certificate_profile",
                &["certificate-profiles"],
            ),
            (
                "external-dynamic-lists",
                "type.url.certificate_profile",
                &["certificate-profiles"],
            ),
            (
                "http-server-profiles",
                "server.certificate_profile",
                &["certificate-profiles"],
            ),
            (
                "log-forwarding-profiles",
                "match_list.send_syslog",
                &["syslog-server-profiles"],
            ),
            (
                "log-forwarding-profiles",
                "match_list.send_http",
                &["http-server-profiles"],
            ),
            (
                "config-match-list",
                "send_syslog",
                &["syslog-server-profiles"],
            ),
            ("config-match-list", "send_http", &["http-server-profiles"]),
            (
                "globalprotect-match-list",
                "send_syslog",
                &["syslog-server-profiles"],
            ),
            (
                "globalprotect-match-list",
                "send_http",
                &["http-server-profiles"],
            ),
            (
                "hipmatch-match-list",
                "send_syslog",
                &["syslog-server-profiles"],
            ),
            (
                "hipmatch-match-list",
                "send_http",
                &["http-server-profiles"],
            ),
            (
                "iptag-match-list",
                "send_syslog",
                &["syslog-server-profiles"],
            ),
            ("iptag-match-list", "send_http", &["http-server-profiles"]),
            (
                "system-match-list",
                "send_syslog",
                &["syslog-server-profiles"],
            ),
            ("system-match-list", "send_http", &["http-server-profiles"]),
            (
                "userid-match-list",
                "send_syslog",
                &["syslog-server-profiles"],
            ),
            ("userid-match-list", "send_http", &["http-server-profiles"]),
            ("tls-service-profiles", "certificate", &["certificates"]),
            ("saml-server-profiles", "certificate", &["certificates"]),
            ("mfa-servers", "mfa_cert_profile", &["certificate-profiles"]),
            ("local-user-groups", "user", &["local-users"]),
            (
                "authentication-profiles",
                "method.kerberos.server_profile",
                &["kerberos-server-profiles"],
            ),
            (
                "authentication-profiles",
                "method.ldap.server_profile",
                &["ldap-server-profiles"],
            ),
            (
                "authentication-profiles",
                "method.radius.server_profile",
                &["radius-server-profiles"],
            ),
            (
                "authentication-profiles",
                "method.saml_idp.server_profile",
                &["saml-server-profiles"],
            ),
            (
                "authentication-profiles",
                "method.saml_idp.certificate_profile",
                &["certificate-profiles"],
            ),
            (
                "authentication-profiles",
                "method.tacplus.server_profile",
                &["tacacs-server-profiles"],
            ),
            (
                "authentication-profiles",
                "multi_factor_auth.factors",
                &["mfa-servers"],
            ),
            (
                "authentication-sequences",
                "authentication_profiles",
                &["authentication-profiles"],
            ),
            (
                "ethernet-interfaces",
                "layer3.interface_management_profile",
                &["interface-management-profiles"],
            ),
            (
                "ethernet-interfaces",
                "aggregate_group",
                &["aggregate-interfaces"],
            ),
            ("layer2-subinterfaces", "parent_interface", parents),
            ("layer3-subinterfaces", "parent_interface", parents),
            ("dhcp-interfaces", "name", any_interface),
            (
                "zones",
                "network.zone_protection_profile",
                &["zone-protection-profiles"],
            ),
            ("zones", "network.log_setting", &["log-forwarding-profiles"]),
            ("zones", "network.layer3", any_interface),
            ("zones", "network.layer2", any_interface),
            ("zones", "network.virtual_wire", any_interface),
            ("zones", "network.tap", any_interface),
            (
                "ike-gateways",
                "protocol.ikev1.ike_crypto_profile",
                &["ike-crypto-profiles"],
            ),
            (
                "ike-gateways",
                "protocol.ikev2.ike_crypto_profile",
                &["ike-crypto-profiles"],
            ),
            (
                "ike-gateways",
                "authentication.certificate.certificate_profile",
                &["certificate-profiles"],
            ),
            ("ike-gateways", "local_address.interface", any_interface),
            (
                "ipsec-tunnels",
                "auto_key.ike_gateway.name",
                &["ike-gateways"],
            ),
            (
                "ipsec-tunnels",
                "auto_key.ipsec_crypto_profile",
                &["ipsec-crypto-profiles"],
            ),
            ("ipsec-tunnels", "tunnel_interface", &["tunnel-interfaces"]),
            ("gre-tunnels", "tunnel_interface", &["tunnel-interfaces"]),
            ("gre-tunnels", "local_address.interface", any_interface),
            ("dns-proxies", "interface", any_interface),
            (
                "logical-routers",
                "vrf.routing_table.ip.static_route.nexthop.next_lr",
                &["logical-routers"],
            ),
            (
                "logical-routers",
                "vrf.routing_table.ipv6.static_route.nexthop.next_lr",
                &["logical-routers"],
            ),
            (
                "logical-routers",
                "vrf.routing_table.ip.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            (
                "logical-routers",
                "vrf.routing_table.ipv6.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            ("logical-routers", "vrf.interface", any_interface),
            (
                "logical-routers",
                "vrf.routing_table.ip.static_route.interface",
                any_interface,
            ),
            (
                "logical-routers",
                "vrf.routing_table.ipv6.static_route.interface",
                any_interface,
            ),
            (
                "logical-routers",
                "vrf.ospf.area.interface.name",
                any_interface,
            ),
            ("logical-routers", "vrf.rip.interface.name", any_interface),
            (
                "logical-routers",
                "vrf.bgp.peer_group.peer.local_address.interface",
                any_interface,
            ),
            (
                "logical-routers",
                "vrf.ecmp.algorithm.weighted_round_robin.interface.name",
                any_interface,
            ),
            (
                "logical-routers",
                "vrf.multicast.static_route.interface",
                any_interface,
            ),
            (
                "virtual-routers",
                "routing_table.ip.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            (
                "virtual-routers",
                "routing_table.ipv6.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            ("virtual-routers", "interface", any_interface),
            (
                "virtual-routers",
                "routing_table.ip.static_route.interface",
                any_interface,
            ),
            (
                "virtual-routers",
                "routing_table.ipv6.static_route.interface",
                any_interface,
            ),
            (
                "virtual-routers",
                "protocol.ospf.area.interface.name",
                any_interface,
            ),
            (
                "virtual-routers",
                "protocol.ospfv3.area.interface.name",
                any_interface,
            ),
            (
                "virtual-routers",
                "protocol.rip.interface.name",
                any_interface,
            ),
            (
                "virtual-routers",
                "protocol.bgp.peer_group.peer.local_address.interface",
                any_interface,
            ),
            (
                "virtual-routers",
                "ecmp.algorithm.weighted_round_robin.interface.name",
                any_interface,
            ),
            (
                "virtual-routers",
                "multicast.interface_group.interface",
                any_interface,
            ),
            (
                "url-access-profiles",
                "alert",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "url-access-profiles",
                "allow",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "url-access-profiles",
                "block",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "url-access-profiles",
                "continue",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "url-access-profiles",
                "redirect",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "url-access-profiles",
                "credential_enforcement.alert",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "url-access-profiles",
                "credential_enforcement.allow",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "url-access-profiles",
                "credential_enforcement.block",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "url-access-profiles",
                "credential_enforcement.continue",
                &["url-categories", "external-dynamic-lists"],
            ),
            ("profile-groups", "spyware", &["anti-spyware-profiles"]),
            (
                "profile-groups",
                "vulnerability",
                &["vulnerability-protection-profiles"],
            ),
            (
                "profile-groups",
                "virus_and_wildfire_analysis",
                &["wildfire-anti-virus-profiles"],
            ),
            ("profile-groups", "url_filtering", &["url-access-profiles"]),
            (
                "profile-groups",
                "file_blocking",
                &["file-blocking-profiles"],
            ),
            ("profile-groups", "dns_security", &["dns-security-profiles"]),
            (
                "profile-groups",
                "data_filtering",
                &["data-filtering-profiles"],
            ),
            ("application-tags", "tags", &["tags"]),
            (
                "saas-tenant-restrictions",
                "saas_edl",
                &["external-dynamic-lists"],
            ),
            (
                "security-rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "security-rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            ("security-rules", "service", &["services", "service-groups"]),
            (
                "security-rules",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            (
                "security-rules",
                "category",
                &["url-categories", "external-dynamic-lists"],
            ),
            ("security-rules", "source_user", &["dynamic-user-groups"]),
            ("security-rules", "source_hip", &["hip-profiles"]),
            ("security-rules", "destination_hip", &["hip-profiles"]),
            ("security-rules", "from", &["zones"]),
            ("security-rules", "to", &["zones"]),
            ("security-rules", "schedule", &["schedules"]),
            (
                "security-rules",
                "log_setting",
                &["log-forwarding-profiles"],
            ),
            (
                "security-rules",
                "profile_setting.group",
                &["profile-groups"],
            ),
            (
                "security-rules",
                "block_url_category",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "security-rules",
                "allow_url_category.name",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "security-rules",
                "block_web_application",
                &["applications", "application-groups", "application-filters"],
            ),
            (
                "security-rules",
                "allow_web_application.name",
                &["applications", "application-groups", "application-filters"],
            ),
            (
                "security-rules-post",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "security-rules-post",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "security-rules-post",
                "service",
                &["services", "service-groups"],
            ),
            (
                "security-rules-post",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            (
                "security-rules-post",
                "category",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "security-rules-post",
                "source_user",
                &["dynamic-user-groups"],
            ),
            ("security-rules-post", "source_hip", &["hip-profiles"]),
            ("security-rules-post", "destination_hip", &["hip-profiles"]),
            ("security-rules-post", "from", &["zones"]),
            ("security-rules-post", "to", &["zones"]),
            ("security-rules-post", "schedule", &["schedules"]),
            (
                "security-rules-post",
                "log_setting",
                &["log-forwarding-profiles"],
            ),
            (
                "security-rules-post",
                "profile_setting.group",
                &["profile-groups"],
            ),
            (
                "security-rules-post",
                "block_url_category",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "security-rules-post",
                "allow_url_category.name",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "security-rules-post",
                "block_web_application",
                &["applications", "application-groups", "application-filters"],
            ),
            (
                "security-rules-post",
                "allow_web_application.name",
                &["applications", "application-groups", "application-filters"],
            ),
            (
                "decryption-rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "decryption-rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "decryption-rules",
                "service",
                &["services", "service-groups"],
            ),
            (
                "decryption-rules",
                "category",
                &["url-categories", "external-dynamic-lists"],
            ),
            ("decryption-rules", "source_user", &["dynamic-user-groups"]),
            ("decryption-rules", "source_hip", &["hip-profiles"]),
            ("decryption-rules", "destination_hip", &["hip-profiles"]),
            ("decryption-rules", "from", &["zones"]),
            ("decryption-rules", "to", &["zones"]),
            (
                "decryption-rules",
                "log_setting",
                &["log-forwarding-profiles"],
            ),
            ("decryption-rules", "profile", &["decryption-profiles"]),
            (
                "decryption-rules",
                "type.ssl_inbound_inspection.certificates",
                &["certificates"],
            ),
            (
                "decryption-rules-post",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "decryption-rules-post",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "decryption-rules-post",
                "service",
                &["services", "service-groups"],
            ),
            (
                "decryption-rules-post",
                "category",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "decryption-rules-post",
                "source_user",
                &["dynamic-user-groups"],
            ),
            ("decryption-rules-post", "source_hip", &["hip-profiles"]),
            (
                "decryption-rules-post",
                "destination_hip",
                &["hip-profiles"],
            ),
            ("decryption-rules-post", "from", &["zones"]),
            ("decryption-rules-post", "to", &["zones"]),
            (
                "decryption-rules-post",
                "log_setting",
                &["log-forwarding-profiles"],
            ),
            ("decryption-rules-post", "profile", &["decryption-profiles"]),
            (
                "decryption-rules-post",
                "type.ssl_inbound_inspection.certificates",
                &["certificates"],
            ),
            (
                "authentication-rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "authentication-rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "authentication-rules",
                "service",
                &["services", "service-groups"],
            ),
            (
                "authentication-rules",
                "category",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "authentication-rules",
                "source_user",
                &["dynamic-user-groups"],
            ),
            ("authentication-rules", "source_hip", &["hip-profiles"]),
            ("authentication-rules", "destination_hip", &["hip-profiles"]),
            ("authentication-rules", "hip_profiles", &["hip-profiles"]),
            ("authentication-rules", "from", &["zones"]),
            ("authentication-rules", "to", &["zones"]),
            (
                "authentication-rules",
                "log_setting",
                &["log-forwarding-profiles"],
            ),
            ("authentication-rules", "group_tag", &["tags"]),
            (
                "authentication-rules",
                "authentication_enforcement",
                &["authentication-profiles", "authentication-sequences"],
            ),
            (
                "authentication-rules-post",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "authentication-rules-post",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "authentication-rules-post",
                "service",
                &["services", "service-groups"],
            ),
            (
                "authentication-rules-post",
                "category",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "authentication-rules-post",
                "source_user",
                &["dynamic-user-groups"],
            ),
            ("authentication-rules-post", "source_hip", &["hip-profiles"]),
            (
                "authentication-rules-post",
                "destination_hip",
                &["hip-profiles"],
            ),
            (
                "authentication-rules-post",
                "hip_profiles",
                &["hip-profiles"],
            ),
            ("authentication-rules-post", "from", &["zones"]),
            ("authentication-rules-post", "to", &["zones"]),
            (
                "authentication-rules-post",
                "log_setting",
                &["log-forwarding-profiles"],
            ),
            ("authentication-rules-post", "group_tag", &["tags"]),
            (
                "authentication-rules-post",
                "authentication_enforcement",
                &["authentication-profiles", "authentication-sequences"],
            ),
            (
                "app-override-rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "app-override-rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            ("app-override-rules", "from", &["zones"]),
            ("app-override-rules", "to", &["zones"]),
            (
                "app-override-rules",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            ("app-override-rules", "group_tag", &["tags"]),
            (
                "app-override-rules-post",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "app-override-rules-post",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            ("app-override-rules-post", "from", &["zones"]),
            ("app-override-rules-post", "to", &["zones"]),
            (
                "app-override-rules-post",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            ("app-override-rules-post", "group_tag", &["tags"]),
            ("qos-policy-rules", "schedule", &["schedules"]),
            ("qos-policy-rules-post", "schedule", &["schedules"]),
            (
                "nat-rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "nat-rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            ("nat-rules", "service", &["services", "service-groups"]),
            ("nat-rules", "from", &["zones"]),
            ("nat-rules", "to", &["zones"]),
            (
                "nat-rules",
                "to_interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            (
                "nat-rules",
                "destination_translation.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules",
                "source_translation.dynamic_ip_and_port.interface_address.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            (
                "nat-rules",
                "source_translation.dynamic_ip_and_port.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules",
                "source_translation.dynamic_ip.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules",
                "source_translation.static_ip.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules",
                "source_translation.dynamic_ip.fallback.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules",
                "source_translation.dynamic_ip.fallback.interface_address.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            (
                "nat-rules",
                "dynamic_destination_translation.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules-post",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "nat-rules-post",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            ("nat-rules-post", "service", &["services", "service-groups"]),
            ("nat-rules-post", "from", &["zones"]),
            ("nat-rules-post", "to", &["zones"]),
            (
                "nat-rules-post",
                "to_interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            (
                "nat-rules-post",
                "destination_translation.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules-post",
                "source_translation.dynamic_ip_and_port.interface_address.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            (
                "nat-rules-post",
                "source_translation.dynamic_ip_and_port.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules-post",
                "source_translation.dynamic_ip.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules-post",
                "source_translation.static_ip.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules-post",
                "source_translation.dynamic_ip.fallback.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "nat-rules-post",
                "source_translation.dynamic_ip.fallback.interface_address.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            (
                "nat-rules-post",
                "dynamic_destination_translation.translated_address",
                &["addresses", "address-groups"],
            ),
            (
                "pbf-rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "pbf-rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            ("pbf-rules", "service", &["services", "service-groups"]),
            (
                "pbf-rules",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            ("pbf-rules", "source_user", &["dynamic-user-groups"]),
            ("pbf-rules", "from.zone", &["zones"]),
            (
                "pbf-rules",
                "from.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            ("pbf-rules", "schedule", &["schedules"]),
            (
                "pbf-rules",
                "action.forward.egress_interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            (
                "pbf-rules-post",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "pbf-rules-post",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            ("pbf-rules-post", "service", &["services", "service-groups"]),
            (
                "pbf-rules-post",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            ("pbf-rules-post", "source_user", &["dynamic-user-groups"]),
            ("pbf-rules-post", "from.zone", &["zones"]),
            (
                "pbf-rules-post",
                "from.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            ("pbf-rules-post", "schedule", &["schedules"]),
            (
                "pbf-rules-post",
                "action.forward.egress_interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            (
                "dos-protection-rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "dos-protection-rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "dos-protection-rules",
                "service",
                &["services", "service-groups"],
            ),
            (
                "dos-protection-rules",
                "source_user",
                &["dynamic-user-groups"],
            ),
            ("dos-protection-rules", "from.zone", &["zones"]),
            (
                "dos-protection-rules",
                "from.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            ("dos-protection-rules", "to.zone", &["zones"]),
            (
                "dos-protection-rules",
                "to.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            ("dos-protection-rules", "schedule", &["schedules"]),
            (
                "dos-protection-rules",
                "log_setting",
                &["log-forwarding-profiles"],
            ),
            (
                "dos-protection-rules",
                "protection.aggregate.profile",
                &["dos-protection-profiles"],
            ),
            (
                "dos-protection-rules",
                "protection.classified.profile",
                &["dos-protection-profiles"],
            ),
            ("dos-protection-rules", "from", &["zones"]),
            ("dos-protection-rules", "to", &["zones"]),
            (
                "dos-protection-rules-post",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "dos-protection-rules-post",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "dos-protection-rules-post",
                "service",
                &["services", "service-groups"],
            ),
            (
                "dos-protection-rules-post",
                "source_user",
                &["dynamic-user-groups"],
            ),
            ("dos-protection-rules-post", "from.zone", &["zones"]),
            (
                "dos-protection-rules-post",
                "from.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            ("dos-protection-rules-post", "to.zone", &["zones"]),
            (
                "dos-protection-rules-post",
                "to.interface",
                &[
                    "ethernet-interfaces",
                    "aggregate-interfaces",
                    "layer3-subinterfaces",
                    "vlan-interfaces",
                    "loopback-interfaces",
                    "tunnel-interfaces",
                ],
            ),
            ("dos-protection-rules-post", "schedule", &["schedules"]),
            (
                "dos-protection-rules-post",
                "log_setting",
                &["log-forwarding-profiles"],
            ),
            (
                "dos-protection-rules-post",
                "protection.aggregate.profile",
                &["dos-protection-profiles"],
            ),
            (
                "dos-protection-rules-post",
                "protection.classified.profile",
                &["dos-protection-profiles"],
            ),
            ("dos-protection-rules-post", "from", &["zones"]),
            ("dos-protection-rules-post", "to", &["zones"]),
            (
                "sdwan-rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "sdwan-rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            ("sdwan-rules", "service", &["services", "service-groups"]),
            (
                "sdwan-rules",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            ("sdwan-rules", "source_user", &["dynamic-user-groups"]),
            ("sdwan-rules", "from", &["zones"]),
            ("sdwan-rules", "to", &["zones"]),
            (
                "sdwan-rules",
                "path_quality_profile",
                &["sdwan-path-quality-profiles"],
            ),
            (
                "sdwan-rules",
                "saas_quality_profile",
                &["sdwan-saas-quality-profiles"],
            ),
            (
                "sdwan-rules",
                "error_correction_profile",
                &["sdwan-error-correction-profiles"],
            ),
            (
                "sdwan-rules",
                "action.traffic_distribution_profile",
                &["sdwan-traffic-distribution-profiles"],
            ),
            (
                "sdwan-rules-post",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "sdwan-rules-post",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "sdwan-rules-post",
                "service",
                &["services", "service-groups"],
            ),
            (
                "sdwan-rules-post",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            ("sdwan-rules-post", "source_user", &["dynamic-user-groups"]),
            ("sdwan-rules-post", "from", &["zones"]),
            ("sdwan-rules-post", "to", &["zones"]),
            (
                "sdwan-rules-post",
                "path_quality_profile",
                &["sdwan-path-quality-profiles"],
            ),
            (
                "sdwan-rules-post",
                "saas_quality_profile",
                &["sdwan-saas-quality-profiles"],
            ),
            (
                "sdwan-rules-post",
                "error_correction_profile",
                &["sdwan-error-correction-profiles"],
            ),
            (
                "sdwan-rules-post",
                "action.traffic_distribution_profile",
                &["sdwan-traffic-distribution-profiles"],
            ),
            (
                "network_packet_broker_rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "network_packet_broker_rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "network_packet_broker_rules",
                "service",
                &["services", "service-groups"],
            ),
            (
                "network_packet_broker_rules",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            (
                "network_packet_broker_rules",
                "source_user",
                &["dynamic-user-groups"],
            ),
            (
                "network_packet_broker_rules",
                "source_hip",
                &["hip-profiles"],
            ),
            (
                "network_packet_broker_rules",
                "destination_hip",
                &["hip-profiles"],
            ),
            ("network_packet_broker_rules", "from", &["zones"]),
            ("network_packet_broker_rules", "to", &["zones"]),
            (
                "network_packet_broker_rules",
                "action.packet_broker_profile",
                &["network_packet_broker_profiles"],
            ),
            ("network_packet_broker_rules", "group_tag", &["tags"]),
            (
                "network_packet_broker_rules-post",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "network_packet_broker_rules-post",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "network_packet_broker_rules-post",
                "service",
                &["services", "service-groups"],
            ),
            (
                "network_packet_broker_rules-post",
                "application",
                &["applications", "application-groups", "application-filters"],
            ),
            (
                "network_packet_broker_rules-post",
                "source_user",
                &["dynamic-user-groups"],
            ),
            (
                "network_packet_broker_rules-post",
                "source_hip",
                &["hip-profiles"],
            ),
            (
                "network_packet_broker_rules-post",
                "destination_hip",
                &["hip-profiles"],
            ),
            ("network_packet_broker_rules-post", "from", &["zones"]),
            ("network_packet_broker_rules-post", "to", &["zones"]),
            (
                "network_packet_broker_rules-post",
                "action.packet_broker_profile",
                &["network_packet_broker_profiles"],
            ),
            ("network_packet_broker_rules-post", "group_tag", &["tags"]),
            (
                "authentication-portals",
                "authentication_profile",
                &["authentication-profiles", "authentication-sequences"],
            ),
            (
                "authentication-portals",
                "certificate_profile",
                &["certificate-profiles"],
            ),
            (
                "authentication-portals",
                "tls_service_profile",
                &["tls-service-profiles"],
            ),
            (
                "ssl-decryption-settings",
                "ssl_decrypt.forward_trust_certificate.rsa",
                &["certificates"],
            ),
            (
                "ssl-decryption-settings",
                "ssl_decrypt.forward_trust_certificate.ecdsa",
                &["certificates"],
            ),
            (
                "ssl-decryption-settings",
                "ssl_decrypt.forward_untrust_certificate.rsa",
                &["certificates"],
            ),
            (
                "ssl-decryption-settings",
                "ssl_decrypt.forward_untrust_certificate.ecdsa",
                &["certificates"],
            ),
            (
                "url-admin-override",
                "ssl_tls_service_profile",
                &["tls-service-profiles"],
            ),
            (
                "authentication-settings",
                "authentication.authentication_profile",
                &["authentication-profiles", "authentication-sequences"],
            ),
            (
                "authentication-settings",
                "authentication.certificate_profile",
                &["certificate-profiles"],
            ),
            (
                "general-settings",
                "general.ssl_tls_service_profile",
                &["tls-service-profiles"],
            ),
            (
                "service-route",
                "route.service.source.interface",
                any_interface,
            ),
            (
                "service-route",
                "route.service.source_v6.interface",
                any_interface,
            ),
            (
                "service-route",
                "route.destination.source.interface",
                any_interface,
            ),
            (
                "auto-vpn-clusters",
                "branches.logical_router",
                &["logical-routers"],
            ),
            (
                "auto-vpn-clusters",
                "gateways.logical_router",
                &["logical-routers"],
            ),
            (
                "auto-vpn-clusters",
                "branches.bgp_redistribution_profile",
                &["bgp-redistribution-profiles"],
            ),
            (
                "auto-vpn-clusters",
                "gateways.bgp_redistribution_profile",
                &["bgp-redistribution-profiles"],
            ),
            ("bandwidth-allocations", "qos.profile", &["qos-profiles"]),
            ("remote-networks", "ipsec_tunnel", &["ipsec-tunnels"]),
            (
                "remote-networks",
                "secondary_ipsec_tunnel",
                &["ipsec-tunnels"],
            ),
            (
                "remote-networks",
                "ecmp_tunnels.ipsec_tunnel",
                &["ipsec-tunnels"],
            ),
            ("sites", "members.remote_network", &["remote-networks"]),
            ("sites", "qos.profile", &["qos-profiles"]),
            ("service-connections", "ipsec_tunnel", &["ipsec-tunnels"]),
            (
                "service-connections",
                "secondary_ipsec_tunnel",
                &["ipsec-tunnels"],
            ),
            ("service-connections", "qos.qos_profile", &["qos-profiles"]),
            ("service-connections", "backup_SC", &["service-connections"]),
            (
                "service-connection-groups",
                "target",
                &["service-connections"],
            ),
            (
                "traffic-steering-rules",
                "source",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "traffic-steering-rules",
                "destination",
                &[
                    "addresses",
                    "address-groups",
                    "regions",
                    "external-dynamic-lists",
                ],
            ),
            (
                "traffic-steering-rules",
                "service",
                &["services", "service-groups"],
            ),
            (
                "traffic-steering-rules",
                "category",
                &["url-categories", "external-dynamic-lists"],
            ),
            (
                "traffic-steering-rules",
                "action.forward.target",
                &["service-connection-groups"],
            ),
            (
                "mobile-agent-infrastructure-settings",
                "portal_hostname.custom_domain.ssl_tls_service_profile",
                &["tls-service-profiles"],
            ),
            (
                "mobile-agent-authentication-settings",
                "authentication_profile",
                &["authentication-profiles", "authentication-sequences"],
            ),
            (
                "agent-profiles",
                "authentication_override.cookie_encrypt_decrypt_cert",
                &["certificates"],
            ),
            (
                "agent-profiles",
                "authentication_override.accept_cookie.cookie_encrypt_decrypt_cert",
                &["certificates"],
            ),
            (
                "tunnel-profiles",
                "authentication_override.cookie_encrypt_decrypt_cert",
                &["certificates"],
            ),
            (
                "tunnel-profiles",
                "authentication_override.accept_cookie.cookie_encrypt_decrypt_cert",
                &["certificates"],
            ),
            (
                "forwarding-profiles",
                "type.pac_file.forwarding_rules.user_locations",
                &["forwarding-profile-user-locations"],
            ),
            (
                "forwarding-profiles",
                "type.pac_file.forwarding_rules.destinations",
                &["forwarding-profile-destinations"],
            ),
            (
                "forwarding-profiles",
                "type.pac_file.forwarding_rules.connectivity",
                &["forwarding-profile-regional-and-custom-proxies"],
            ),
            (
                "forwarding-profiles",
                "type.global_protect_proxy.forwarding_rules.user_locations",
                &["forwarding-profile-user-locations"],
            ),
            (
                "forwarding-profiles",
                "type.global_protect_proxy.forwarding_rules.destinations",
                &["forwarding-profile-destinations"],
            ),
            (
                "forwarding-profiles",
                "type.global_protect_proxy.forwarding_rules.connectivity",
                &["forwarding-profile-regional-and-custom-proxies"],
            ),
            (
                "forwarding-profiles",
                "type.ztna_agent.forwarding_rules.user_locations",
                &["forwarding-profile-user-locations"],
            ),
            (
                "forwarding-profiles",
                "type.ztna_agent.forwarding_rules.source_applications",
                &["forwarding-profile-source-applications"],
            ),
            (
                "forwarding-profiles",
                "type.ztna_agent.forwarding_rules.destinations",
                &["forwarding-profile-destinations"],
            ),
            (
                "forwarding-profiles",
                "type.ztna_agent.forwarding_rules.connectivity",
                &["forwarding-profile-regional-and-custom-proxies"],
            ),
            (
                "ha-monitoring-profiles",
                "link_monitoring.link_group.interface",
                ANY_INTERFACE,
            ),
            (
                "ha-templates",
                "ha_interface_profile",
                &["ha-interface-profiles"],
            ),
            ("ha-templates", "ha_group_profile", &["ha-group-profiles"]),
            (
                "ha-templates",
                "ha_monitoring_profile",
                &["ha-monitoring-profiles"],
            ),
        ];
        let actual: Vec<(&str, &str, &[&str])> = all_collections()
            .flat_map(|c| c.refs.iter().map(|r| (c.name, r.field, r.to)))
            .collect();
        assert_eq!(actual.len(), expected.len());
        for (got, want) in actual.iter().zip(expected) {
            assert_eq!(got, want);
        }
    }

    /// The collections that answered `folder=Shared` with the folder-missing
    /// body and `folder=Prisma Access` with 200 on the lab tenant.
    #[test]
    fn the_collections_asked_by_listed_folder_name_are_exactly_these() {
        let expected = [
            "syslog-server-profiles",
            "http-server-profiles",
            "log-forwarding-profiles",
            "config-match-list",
            "globalprotect-match-list",
            "hipmatch-match-list",
            "iptag-match-list",
            "system-match-list",
            "userid-match-list",
            "interface-management-profiles",
            "lldp-profiles",
            "link-tags",
            "ethernet-interfaces",
            "aggregate-interfaces",
            "layer2-subinterfaces",
            "layer3-subinterfaces",
            "vlan-interfaces",
            "loopback-interfaces",
            "tunnel-interfaces",
            "dhcp-interfaces",
            "zones",
            "gre-tunnels",
            "dns-proxies",
            "network_packet_broker_profiles",
            "bgp-auth-profiles",
            "bgp-address-family-profiles",
            "route-community-lists",
            "route-path-access-lists",
            "bgp-route-maps",
            "bgp-route-map-redistributions",
            "bgp-filtering-profiles",
            "bgp-redistribution-profiles",
            "ospf-auth-profiles",
            "logical-routers",
            "virtual-routers",
            "sdwan-path-quality-profiles",
            "sdwan-saas-quality-profiles",
            "sdwan-error-correction-profiles",
            "sdwan-traffic-distribution-profiles",
            "data-objects",
            "data-filtering-profiles",
            "advanced-device-objects",
            "application-tags",
            "saas-tenant-restrictions",
            "nat-rules",
            "nat-rules-post",
            "sdwan-rules",
            "sdwan-rules-post",
            "network_packet_broker_rules",
            "network_packet_broker_rules-post",
            // Item 19 (live, 2026-12-07): `folder=Shared` is answered with
            // the folder-missing body.
            "route-access-lists",
            "route-prefix-lists",
            "ssl-decryption-settings",
            "url-admin-override",
            "authentication-settings",
            "autoscale",
            "content-id-settings",
            "device-redistribution-collector",
            "general-settings",
            "management-interface",
            "motd-banner-settings",
            "service-route",
            "service-settings",
            "session-settings",
            "session-timeouts",
            "tcp-settings",
            "update-schedule",
            "vpn-settings",
            "device-context-segments",
            "device-context-segment-association",
            "ha-interface-profiles",
            "ha-group-profiles",
            "ha-monitoring-profiles",
            "ha-templates",
            "steering-rules",
        ];
        let actual: Vec<&str> = all_collections()
            .filter(|c| c.listed_folder_name)
            .map(|c| c.name)
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 75);
    }

    #[test]
    fn referrers_are_the_collections_that_can_name_a_target() {
        let referrers = |targets: &[&str]| -> Vec<&'static str> {
            let targets: Vec<&Collection> = targets.iter().map(|t| of(t)).collect();
            referrers_of(&targets).iter().map(|c| c.name).collect()
        };
        assert_eq!(referrers(&["anti-spyware-profiles"]), ["profile-groups"]);
        assert_eq!(
            referrers(&["schedules", "hip-profiles"]),
            [
                "security-rules",
                "security-rules-post",
                "decryption-rules",
                "decryption-rules-post",
                "authentication-rules",
                "authentication-rules-post",
                "qos-policy-rules",
                "qos-policy-rules-post",
                "pbf-rules",
                "pbf-rules-post",
                "dos-protection-rules",
                "dos-protection-rules-post",
                "network_packet_broker_rules",
                "network_packet_broker_rules-post",
            ]
        );
        assert_eq!(
            referrers(&["decryption-profiles"]),
            ["decryption-rules", "decryption-rules-post"]
        );
        assert_eq!(referrers(&["security-rules"]), Vec::<&str>::new());
        assert_eq!(
            referrers(&["tags"]).len(),
            default_collections().count(),
            "anything can carry a tag"
        );
        assert!(covers_default(&EXPORT_PATHS.iter().collect::<Vec<_>>()));
        assert!(!covers_default(
            &EXPORT_PATHS.iter().skip(1).collect::<Vec<_>>()
        ));
    }

    #[test]
    fn nothing_is_fetched_ahead_for_one_listing_or_without_a_worker_factory() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut one_job, workers) = client_with_workers(&t, 1);
        let listings = [(of("tags"), "Shared"), (of("zones"), "Shared")];
        one_job.prefetch(&listings[..1]).unwrap();
        assert!(workers.seen.lock().unwrap().is_empty());
        assert!(t.requests().is_empty(), "not even a token request");

        let mut plain = client(&t, 2);
        assert_eq!(plain.jobs, DEFAULT_JOBS);
        plain.prefetch(&listings).unwrap();
        assert!(t.requests().is_empty());

        // One job fetches ahead too, one request after the other.
        one_job.prefetch(&listings).unwrap();
        let seen = workers.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        assert!(
            seen[0].0.contains("/tags?") && seen[1].0.contains("/zones?"),
            "{seen:?}"
        );
    }

    #[test]
    fn a_write_never_takes_a_prefetched_answer() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let (mut c, _) = client_with_workers(&t, 2);
        c.prefetch(&[(of("tags"), "Shared"), (of("regions"), "Shared")])
            .unwrap();
        let stored = json!({"id": "00000000-0000-4000-8000-000000000001", "name": "a"});
        t.respond(201, &stored.to_string());
        c.create(of("tags"), "Shared", &json!({"name": "a"}))
            .unwrap();
        let sent = t.requests();
        assert_eq!(sent.last().unwrap().method, Method::Post);
    }

    #[test]
    fn jobs_are_kept_between_one_and_the_maximum() {
        let t = FakeTransport::default();
        assert_eq!(client(&t, 2).with_jobs(0).jobs, 1);
        assert_eq!(client(&t, 2).with_jobs(5).jobs, 5);
        assert_eq!(client(&t, 2).with_jobs(500).jobs, MAX_JOBS);
    }

    #[test]
    fn the_registry_names_are_unique_file_names() {
        let mut seen = std::collections::BTreeSet::new();
        for c in all_collections() {
            assert!(seen.insert(c.name), "{} is listed twice", c.name);
            assert!(
                c.name
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || "-_".contains(ch)),
                "{}",
                c.name
            );
            assert!(
                c.path.starts_with("/config/") && c.path.contains("/v1/"),
                "{}",
                c.path
            );
            // A mobile-agent collection whose path name another API also
            // uses carries the API in its name.
            let plain = c.name.strip_prefix("mobile-agent-").unwrap_or(c.name);
            assert!(
                c.path.ends_with(plain) || c.rulebase().is_some(),
                "{} at {}",
                c.name,
                c.path
            );
        }
        assert_eq!(
            seen.len(),
            EXPORT_PATHS.len() + SHAPED_PATHS.len() + ON_REQUEST_PATHS.len()
        );
    }

    /// Dependency order: a collection ranks after the ones its objects can
    /// name. `tags` keeps its old place after the first four collections,
    /// and a collection that is read on request ranks last; the import
    /// planner puts those writes in order by the references themselves. A
    /// deferrable reference may point at a later collection, because such
    /// references can form loops that no rank satisfies (a logical router
    /// may name a virtual router, and a virtual router another one). The
    /// member port of an aggregate interface is the one other exception:
    /// the reference was found live after the ranks were in snapshots and
    /// plans, and the planner orders by the reference as it does for tags.
    #[test]
    fn a_collection_comes_after_the_collections_it_refers_to() {
        const OUT_OF_RANK: &[(&str, &str)] = &[("ethernet-interfaces", "aggregate_group")];
        for (rank, c) in all_collections().enumerate() {
            for reference in c.refs {
                assert!(
                    !reference.field.is_empty() && !reference.to.is_empty(),
                    "{}",
                    c.name
                );
                for target in reference.to {
                    let (at, t) = super::collection_named(target)
                        .unwrap_or_else(|| panic!("{} refers to unknown {target}", c.name));
                    let on_request = ON_REQUEST_PATHS.iter().any(|o| o.name == t.name);
                    assert!(
                        at <= rank
                            || on_request
                            || reference.deferrable
                            || OUT_OF_RANK.contains(&(c.name, reference.field)),
                        "{} (rank {rank}) refers to {target} (rank {at})",
                        c.name
                    );
                }
            }
        }
    }

    #[test]
    fn the_rulebases_are_the_last_collections_of_the_default_set() {
        let from = EXPORT_PATHS.iter().position(|c| c.ordered).unwrap();
        assert!(EXPORT_PATHS[from..].iter().all(|c| c.ordered));
        assert_eq!(EXPORT_PATHS[from].name, "security-rules");
        assert_eq!(EXPORT_PATHS[from + 1].name, "security-rules-post");
        assert_eq!(EXPORT_PATHS.len() - from, 20);
        let first: Vec<&str> = EXPORT_PATHS.iter().take(5).map(|c| c.name).collect();
        assert_eq!(
            first,
            [
                "addresses",
                "address-groups",
                "services",
                "service-groups",
                "tags"
            ]
        );
    }

    #[test]
    fn a_security_rule_and_a_profile_group_name_what_they_depend_on() {
        let targets = |name: &str| -> Vec<&'static str> {
            let (_, c) = super::collection_named(name).unwrap();
            let mut all: Vec<&str> = c.refs.iter().flat_map(|r| r.to.iter().copied()).collect();
            all.sort();
            all.dedup();
            all
        };
        for rules in ["security-rules", "security-rules-post"] {
            let named = targets(rules);
            for wanted in [
                "addresses",
                "address-groups",
                "regions",
                "external-dynamic-lists",
                "services",
                "service-groups",
                "applications",
                "application-groups",
                "application-filters",
                "url-categories",
                "hip-profiles",
                "schedules",
                "log-forwarding-profiles",
                "dynamic-user-groups",
                "profile-groups",
                "zones",
            ] {
                assert!(named.contains(&wanted), "{rules} does not name {wanted}");
            }
        }
        assert_eq!(
            targets("profile-groups"),
            [
                "anti-spyware-profiles",
                "data-filtering-profiles",
                "dns-security-profiles",
                "file-blocking-profiles",
                "url-access-profiles",
                "vulnerability-protection-profiles",
                "wildfire-anti-virus-profiles",
            ]
        );
    }

    #[test]
    fn collections_are_selected_by_name_and_default_stands_for_the_usual_set() {
        let names = |sel: &[&str]| -> Vec<&'static str> {
            let sel: Vec<String> = sel.iter().map(|s| s.to_string()).collect();
            select_collections(&sel)
                .unwrap()
                .iter()
                .map(|c| c.name)
                .collect()
        };
        let default: Vec<&str> = default_collections().map(|c| c.name).collect();
        assert_eq!(default.len(), EXPORT_PATHS.len() + SHAPED_PATHS.len() + 1);
        assert_eq!(names(&[]), default);
        assert_eq!(names(&["default"]), default);
        // Since item 68 the applications are part of the default set, and
        // the vulnerability signatures are the one collection on request.
        assert_eq!(default.last(), Some(&"applications"));
        assert!(!default.contains(&"vulnerability-protection-signatures"));
        assert_eq!(names(&["tags", "addresses", "tags"]), ["addresses", "tags"]);
        let everything = names(&["vulnerability-protection-signatures", "default"]);
        assert_eq!(everything.len(), default.len() + 1);
        assert_eq!(
            everything.last(),
            Some(&"vulnerability-protection-signatures")
        );
        assert_eq!(names(&["applications"]), ["applications"]);
    }

    #[test]
    fn an_unknown_collection_name_is_an_error_that_escapes_it() {
        let err = select_collections(&["zone\u{1b}s".to_string()]).unwrap_err();
        assert!(
            err.starts_with("`zone\\u{1b}s` is not a collection"),
            "{err}"
        );
        assert!(
            err.contains("zones") && err.contains("applications"),
            "{err}"
        );
        assert!(!err.contains('\u{1b}'));
    }

    #[test]
    fn a_collection_that_knows_folders_by_their_listed_name_is_asked_with_it() {
        let (_, zones) = super::collection_named("zones").unwrap();
        let (_, tags) = super::collection_named("tags").unwrap();
        assert_eq!(
            zones.folder_query("Shared", Some("Prisma Access")),
            "Prisma Access"
        );
        assert_eq!(zones.folder_query("All", None), "All");
        assert_eq!(tags.folder_query("Shared", Some("Prisma Access")), "Shared");
    }

    /// Seen live on 2026-12-25: a folder lists the 5,630 entries of the
    /// predefined application catalog first and its own applications after
    /// them, and the listing of the snippet `predefined-snippet` gives the
    /// size of the catalog. A folder is read from that offset, so the
    /// catalog is never paged. A listing of another layout is read whole.
    #[test]
    fn a_folder_behind_a_predefined_catalog_is_read_from_where_the_catalog_ends() {
        let (_, apps) = super::collection_named("applications").unwrap();
        assert_eq!(apps.catalog, Some("predefined-snippet"));
        let own = |name: &str| json!({"id": name, "name": name, "folder": "F"});
        let shipped =
            |name: &str| json!({"name": name, "folder": "All", "snippet": "predefined-snippet"});
        let page = |data: Vec<Value>, offset: u64, total: u64| {
            json!({"data": data, "limit": 1000, "offset": offset, "total": total}).to_string()
        };
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.catalog_of(5630);
        let mut c = client(&t, 200);

        // The rest of the listing is the folder's own two applications.
        t.respond_catalog(
            200,
            &page(vec![shipped("last"), own("a"), own("b")], 5629, 5632),
        );
        let listed = c.list_collection(apps, "F").unwrap();
        assert_eq!(listed, [own("a"), own("b")]);
        let asked = t.catalog_requests();
        assert_eq!(asked.len(), 1);
        assert!(
            asked[0]
                .url
                .ends_with("/applications?folder=F&limit=1000&offset=5629"),
            "{}",
            asked[0].url
        );

        // A folder without applications of its own: one request, no item.
        t.respond_catalog(200, &page(vec![shipped("last")], 5629, 5630));
        assert!(c.list_collection(apps, "G").unwrap().is_empty());
        assert_eq!(t.catalog_requests().len(), 2);
        // The size of the catalog was asked once.
        let sizes = t
            .all_requests()
            .iter()
            .filter(|r| r.url.contains("snippet=predefined-snippet"))
            .count();
        assert_eq!(sizes, 1);

        // A catalog entry behind the catalog's size: the layout is not the
        // one seen, so the whole listing is read.
        t.respond_catalog(
            200,
            &page(vec![shipped("w"), shipped("x"), own("a")], 5629, 5632),
        );
        t.respond_catalog(200, &page(vec![own("a"), shipped("x")], 0, 2));
        let listed = c.list_collection(apps, "H").unwrap();
        assert_eq!(listed, [own("a"), shipped("x")]);
        let asked = t.catalog_requests();
        assert!(asked[3].url.ends_with("&offset=0"), "{}", asked[3].url);

        // A listing shorter than the catalog is read whole too.
        t.respond_catalog(200, &page(Vec::new(), 5629, 1));
        t.respond_catalog(200, &page(vec![own("only")], 0, 1));
        assert_eq!(c.list_collection(apps, "I").unwrap(), [own("only")]);

        // More items than the listing says it holds is still an error of
        // the whole read, never a short list.
        t.respond_catalog(
            200,
            &page(vec![shipped("last"), own("a"), own("b")], 5629, 5631),
        );
        t.respond_catalog(200, &page(vec![own("a"), own("b")], 0, 5631));
        assert!(matches!(
            c.list_collection(apps, "J").unwrap_err(),
            ClientError::Pagination { .. }
        ));

        // A refusal of the folder is the refusal it was.
        t.respond_catalog(400, FOLDER_MISSING_PRISMA);
        assert!(matches!(
            c.list_collection(apps, "K").unwrap_err(),
            ClientError::FolderUnavailable { .. }
        ));

        // The signatures have no such snippet and stay on request.
        let (_, signatures) =
            super::collection_named("vulnerability-protection-signatures").unwrap();
        assert_eq!(signatures.catalog, None);
        assert!(default_collections().all(|c| c.name != signatures.name));
    }

    /// The size of the catalog is asked once per run. When a content
    /// update takes entries out of the catalog afterwards, a folder's own
    /// applications start before the offset that was kept, and a read
    /// from that offset holds no catalog entry and ends at the total, so
    /// nothing shows that the first of them were skipped.
    #[test]
    fn rev68_bug_own_applications_are_lost_when_the_catalog_shrank_after_its_size_was_asked() {
        let (_, apps) = super::collection_named("applications").unwrap();
        let own = |name: &str| json!({"id": name, "name": name, "folder": "F"});
        let shipped =
            |name: &str| json!({"name": name, "folder": "All", "snippet": "predefined-snippet"});
        let page = |data: Vec<Value>, offset: u64, total: u64| {
            json!({"data": data, "limit": 1000, "offset": offset, "total": total}).to_string()
        };
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.catalog_of(3);
        let mut c = client(&t, 200);
        // The first folder fixes the size at 3.
        t.respond_catalog(200, &page(Vec::new(), 3, 3));
        assert!(c.list_collection(apps, "E").unwrap().is_empty());
        // The catalog now holds 2 entries, and the folder 3 of its own:
        // [s1, s2, a, b, c]. From offset 3 the server gives b and c.
        t.respond_catalog(200, &page(vec![own("b"), own("c")], 3, 5));
        // What a whole read would give, should the client ask for it.
        t.respond_catalog(
            200,
            &page(
                vec![shipped("s1"), shipped("s2"), own("a"), own("b"), own("c")],
                0,
                5,
            ),
        );
        let listed = c.list_collection(apps, "F").unwrap();
        let names: Vec<&str> = listed
            .iter()
            .filter(|i| i.get("snippet").is_none())
            .filter_map(|i| i["name"].as_str())
            .collect();
        assert_eq!(names, ["a", "b", "c"], "an own application was skipped");
    }

    /// `applications` is read by default since it is read from where the
    /// catalog ends, so the error for an unknown name must not list it
    /// among the collections that are read only when named.
    #[test]
    fn rev68_bug_the_unknown_collection_error_says_applications_is_read_only_when_named() {
        let err = select_collections(&["nope".to_string()]).unwrap_err();
        let (default, on_request) = err.split_once("Read only when named: ").unwrap();
        assert!(
            !on_request.split(", ").any(|n| n == "applications"),
            "{on_request}"
        );
        assert!(default.contains(" applications"), "{default}");
        let all = select_collections(&[]).unwrap();
        assert!(all.iter().any(|c| c.name == "applications"));
    }

    /// Security review of item 68. The size of the catalog comes from
    /// another request (the snippet listing) than the folder listing it is
    /// used on, and nothing ties the two together. When the folder lists
    /// fewer catalog entries than that size (the catalog shrank after the
    /// size was asked, which is cached for the run, or this folder shows
    /// fewer catalog entries than the snippet does), the offset lands
    /// among the folder's own applications. The tail then holds no catalog
    /// entry and ends at the total, so it passes every check, and the own
    /// applications before the offset are lost without a word. An import
    /// would read that as "the tenant has none of them", and a snapshot
    /// exported this way plans deletes of them later.
    #[test]
    fn rev68_sec_a_catalog_smaller_than_its_size_never_loses_own_applications() {
        let (_, apps) = super::collection_named("applications").unwrap();
        let own = |name: &str| json!({"id": name, "name": name, "folder": "F"});
        let shipped =
            |name: &str| json!({"name": name, "folder": "All", "snippet": "predefined-snippet"});
        let page = |data: Vec<Value>, offset: u64, total: u64| {
            json!({"data": data, "limit": 1000, "offset": offset, "total": total}).to_string()
        };
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        // The snippet said 3 entries; the folder lists 2 and then a, b, c.
        t.catalog_of(3);
        let mut c = client(&t, 200);
        t.respond_catalog(200, &page(vec![own("b"), own("c")], 3, 5));
        t.respond_catalog(
            200,
            &page(
                vec![shipped("s1"), shipped("s2"), own("a"), own("b"), own("c")],
                0,
                5,
            ),
        );
        // An error is fine, and so is the whole listing; a short list that
        // lacks `a` is not.
        if let Ok(listed) = c.list_collection(apps, "F") {
            assert!(
                listed.iter().any(|i| i["name"] == "a"),
                "the folder's application `a` is lost without an error: {listed:?}"
            );
        }
    }

    /// Security review of item 68. A catalog size of 2^64-1 (a hostile or
    /// broken answer) becomes `usize::MAX`, and `start + items.len()` then
    /// overflows as soon as the folder listing plays along with the same
    /// total: a panic in a build with overflow checks, and a wrap to
    /// offset 0 in a release build.
    #[test]
    fn rev68_sec_a_huge_catalog_size_does_not_overflow_the_offset() {
        let (_, apps) = super::collection_named("applications").unwrap();
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.catalog_of(usize::MAX);
        let mut c = client(&t, 200);
        let huge = u64::MAX;
        let body = format!(
            "{{\"data\": [{{\"id\": \"a\", \"name\": \"a\", \"folder\": \"F\"}}], \
             \"limit\": 1000, \"offset\": {huge}, \"total\": {huge}}}"
        );
        t.respond_catalog(200, &body);
        t.respond_catalog(
            200,
            &json!({"data": [{"id": "a", "name": "a", "folder": "F"}],
                    "limit": 1000, "offset": 0, "total": 1})
            .to_string(),
        );
        let listed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.list_collection(apps, "F")
        }));
        assert!(listed.is_ok(), "the offset arithmetic panicked");
    }

    /// Control: a catalog that grew after its size was asked puts catalog
    /// entries behind the offset, and the whole listing is read.
    #[test]
    fn rev68_sec_ok_a_catalog_that_grew_is_read_whole() {
        let (_, apps) = super::collection_named("applications").unwrap();
        let own = |name: &str| json!({"id": name, "name": name, "folder": "F"});
        let shipped =
            |name: &str| json!({"name": name, "folder": "All", "snippet": "predefined-snippet"});
        let page = |data: Vec<Value>, offset: u64, total: u64| {
            json!({"data": data, "limit": 1000, "offset": offset, "total": total}).to_string()
        };
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.catalog_of(2);
        let mut c = client(&t, 200);
        t.respond_catalog(200, &page(vec![shipped("s3"), own("a")], 2, 4));
        let whole = vec![shipped("s1"), shipped("s2"), shipped("s3"), own("a")];
        t.respond_catalog(200, &page(whole.clone(), 0, 4));
        assert_eq!(c.list_collection(apps, "F").unwrap(), whole);
        assert_eq!(t.catalog_requests().len(), 2);
    }

    /// Control: the tail keeps the paging checks of a full listing. A
    /// total that changes between the pages of the tail, an id seen twice,
    /// a missing total, and a server that ignores the offset all end in
    /// the full read, which fails here, and never in a short list. The
    /// fallback is one more listing and no loop.
    #[test]
    fn rev68_sec_ok_the_tail_keeps_the_paging_checks_and_falls_back_once() {
        let (_, apps) = super::collection_named("applications").unwrap();
        let own = |name: &str| json!({"id": name, "name": name, "folder": "F"});
        let page = |data: Vec<Value>, offset: u64, total: u64| {
            json!({"data": data, "limit": 2, "offset": offset, "total": total}).to_string()
        };
        let refusal = json!({"data": [], "limit": 2, "offset": 7, "total": 9}).to_string();
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.catalog_of(11);
        let mut c = client(&t, 200);
        let mut asked = 0;
        let mut run = |c: &mut ScmClient, tail: Vec<String>| {
            for body in &tail {
                t.respond_catalog(200, body);
            }
            // The full read gets an answer it must refuse (a wrong offset).
            t.respond_catalog(200, &refusal);
            let err = c.list_collection(apps, "F").unwrap_err();
            assert!(matches!(err, ClientError::Pagination { .. }), "{err}");
            asked += tail.len() + 1;
            assert_eq!(t.catalog_requests().len(), asked);
        };
        // The total changes on the second page of the tail.
        run(
            &mut c,
            vec![
                page(vec![own("a"), own("b")], 10, 14),
                page(vec![own("c"), own("d")], 12, 15),
            ],
        );
        // An id twice.
        run(
            &mut c,
            vec![
                page(vec![own("a"), own("b")], 10, 14),
                page(vec![own("b"), own("c")], 12, 14),
            ],
        );
        // No total.
        run(&mut c, vec![json!({"data": (vec![own("a")])}).to_string()]);
        // The offset is ignored and not echoed: more items than the total.
        run(
            &mut c,
            vec![json!({"data": (vec![own("a"), own("b")]), "total": 11}).to_string()],
        );
        // An empty page before the total is reached.
        run(&mut c, vec![page(Vec::new(), 10, 12)]);
    }

    /// Control: a size request without a total, or one the API refuses, is
    /// an error of the listing and never an empty list. The request holds
    /// the snippet and a page of one and nothing of the folder.
    #[test]
    fn rev68_sec_ok_the_size_request_is_fixed_and_cached_per_client() {
        let (_, apps) = super::collection_named("applications").unwrap();
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.catalog_of(7);
        let mut c = client(&t, 200);
        t.respond_catalog(
            200,
            &json!({"data": [], "limit": 1000, "offset": 7, "total": 7}).to_string(),
        );
        assert!(c.list_collection(apps, "Secret Folder").unwrap().is_empty());
        t.respond_catalog(
            200,
            &json!({"data": [], "limit": 1000, "offset": 7, "total": 7}).to_string(),
        );
        assert!(c.list_collection(apps, "Other").unwrap().is_empty());
        let sizes: Vec<String> = t
            .all_requests()
            .iter()
            .filter(|r| r.url.contains("snippet="))
            .map(|r| r.url.clone())
            .collect();
        assert_eq!(sizes.len(), 1, "{sizes:?}");
        assert!(
            sizes[0].ends_with("/applications?snippet=predefined-snippet&limit=1&offset=0"),
            "{sizes:?}"
        );
        // Another client asks for itself: nothing is shared between two
        // tenants of one run.
        let t2 = FakeTransport::default();
        t2.respond(200, &token_body("tok-2", 900));
        let mut c2 = client(&t2, 200);
        t2.respond_catalog(
            200,
            &json!({"data": [{"id": "x", "name": "x", "folder": "F"}],
                    "limit": 1000, "offset": 0, "total": 1})
            .to_string(),
        );
        assert_eq!(c2.list_collection(apps, "F").unwrap().len(), 1);
        assert!(t2.catalog_requests()[0].url.ends_with("&offset=0"));
    }

    #[test]
    fn a_collection_with_its_own_page_size_is_listed_with_it() {
        let (_, apps) = super::collection_named("applications").unwrap();
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond_catalog(200, &api_fixture("applications.json"))
            .respond(200, &api_fixture("tags.json"));
        let mut c = client(&t, 200);
        assert_eq!(c.list_collection(apps, "Shared").unwrap().len(), 3);
        let (_, tags) = super::collection_named("tags").unwrap();
        c.list_collection(tags, "Shared").unwrap();
        let urls: Vec<String> = t
            .catalog_requests()
            .iter()
            .chain(&t.requests()[1..])
            .map(|r| r.url.clone())
            .collect();
        assert!(
            urls[0].ends_with("/applications?folder=Shared&limit=1000&offset=0"),
            "{urls:?}"
        );
        assert!(
            urls[1].ends_with("/tags?folder=Shared&limit=200&offset=0"),
            "{urls:?}"
        );
    }

    #[test]
    fn the_predefined_catalog_is_left_out_of_exactly_these() {
        let dropping: Vec<&str> = all_collections()
            .filter(|c| c.drop_predefined)
            .map(|c| c.name)
            .collect();
        assert_eq!(
            dropping,
            [
                "regions",
                "applications",
                "vulnerability-protection-signatures"
            ]
        );
    }

    #[test]
    fn the_collections_import_never_writes_are_exactly_these() {
        let never: Vec<&str> = all_collections()
            .filter(|c| matches!(c.writes, Writes::Never(_)))
            .map(|c| c.name)
            .collect();
        // Since 2026-12-24 every collection is written in some way.
        assert_eq!(never, Vec::<&str>::new());
    }

    #[test]
    fn a_400_that_refuses_the_folder_is_folder_unavailable() {
        for body in [
            FOLDER_MISSING,
            FOLDER_PATTERN,
            FOLDER_MISSING_PRISMA,
            FOLDER_ONE_OF,
        ] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(400, body);
            let err = client(&t, 200)
                .list_all("/config/objects/v1/tags", "example-unused", &[])
                .unwrap_err();
            assert!(
                matches!(err, ClientError::FolderUnavailable { .. }),
                "{err:?}"
            );
            let text = err.to_string();
            assert!(
                text.starts_with("GET /config/objects/v1/tags: HTTP 400: the API does not list"),
                "{text}"
            );
            assert!(text.contains("_errors"), "{text}");
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            assert_eq!(t.requests().len(), 2, "sent once, not repeated");
        }
    }

    const SNIPPET_MISSING: &str = include_str!("../tests/fixtures/api/error-snippet-missing.json");

    #[test]
    fn list_snippet_asks_with_the_snippet_parameter_and_no_folder() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &api_fixture("security-rules-snippet.json"));
        let items = client(&t, 200)
            .list_snippet(of("security-rules").path, "example snippet", PRE)
            .unwrap();
        assert_eq!(
            names(&items),
            ["example-snippet-allow", "example-snippet-web"]
        );
        assert!(items.iter().all(|i| i.get("folder").is_none()));
        assert_eq!(
            t.requests()[1].url,
            "https://api.strata.paloaltonetworks.com/config/security/v1/security-rules\
             ?snippet=example%20snippet&position=pre&limit=200&offset=0"
        );
    }

    /// The move request of every rulebase that has one: the collection's
    /// own path, the id, and the rulebase the collection holds.
    #[test]
    fn move_rule_posts_to_the_path_of_the_rulebase() {
        let movable: Vec<&Collection> = EXPORT_PATHS.iter().filter(|c| c.movable).collect();
        let paths: std::collections::BTreeSet<&str> = movable.iter().map(|c| c.path).collect();
        assert_eq!(
            paths.into_iter().collect::<Vec<_>>(),
            [
                "/config/identity/v1/authentication-rules",
                "/config/network/v1/qos-policy-rules",
                "/config/security/v1/app-override-rules",
                "/config/security/v1/decryption-rules",
                "/config/security/v1/security-rules",
            ]
        );
        for c in movable {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(200, "{}");
            client(&t, 200)
                .move_rule(c, ID, &MoveTo::After(OTHER_ID.to_string()))
                .unwrap();
            let req = &t.requests()[1];
            assert_eq!(req.method, Method::Post, "{}", c.name);
            assert_eq!(req.url, format!("{API}{}/{ID}:move", c.path), "{}", c.name);
            let rulebase = c.rulebase().unwrap().as_str();
            assert_eq!(
                String::from_utf8(req.body.clone()).unwrap(),
                format!(
                    r#"{{"destination":"after","destination_rule":"{OTHER_ID}","rulebase":"{rulebase}"}}"#
                ),
                "{}",
                c.name
            );
            assert!(!req.retry_safe, "{}", c.name);
        }
    }

    /// NAT, PBF, DoS protection, SD-WAN, and packet broker rules have no
    /// working move request (HTTP 500 or 404 live), so none is ever sent.
    #[test]
    fn move_rule_refuses_a_rulebase_without_a_move_request_and_any_other_collection() {
        let fixed = all_collections().filter(|c| !c.movable);
        for c in fixed {
            let t = FakeTransport::default();
            let err = client(&t, 200).move_rule(c, ID, &MoveTo::Top).unwrap_err();
            assert!(matches!(err, ClientError::BadArgument(_)), "{}", c.name);
            assert_eq!(
                err.to_string(),
                format!("request not sent: {} has no move request", c.name),
                "{}",
                c.name
            );
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            assert!(t.requests().is_empty(), "{}: nothing was sent", c.name);
        }
    }

    /// Two rulebases answer a folder they do not serve with HTTP 200 and
    /// one item that holds a count. That is no rule and no empty rulebase.
    #[test]
    fn a_listing_that_holds_only_a_count_is_folder_unavailable() {
        let count_only = api_fixture("rules-count-only.json");
        for name in ["sdwan-rules", "network_packet_broker_rules-post"] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(200, &count_only);
            let err = client(&t, 200)
                .list_collection(of(name), "Remote Networks")
                .unwrap_err();
            assert!(
                matches!(err, ClientError::FolderUnavailable { .. }),
                "{name}: {err:?}"
            );
            assert!(
                err.to_string().contains("HTTP 200: the API does not list")
                    && err
                        .to_string()
                        .ends_with("Server said: a count and no rules"),
                "{err}"
            );
            assert_eq!(t.requests().len(), 2, "sent once");
        }
        assert!(is_count_only(&[json!({"count": 0})]));
        assert!(is_count_only(&[json!({"count": 12})]));
        for other in [
            vec![],
            vec![json!({"count": "0"})],
            vec![json!({"count": 0, "name": "count"})],
            vec![json!({"name": "count"})],
            vec![json!({"count": 0}), json!({"count": 0})],
        ] {
            assert!(!is_count_only(&other), "{other:?}");
        }
    }

    /// A count in place of a snippet's rules is no rule. It makes the
    /// snippet unavailable, as it makes a folder's rulebase unavailable.
    #[test]
    fn a_snippet_listing_that_holds_only_a_count_is_snippet_unavailable() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &api_fixture("rules-count-only.json"));
        let err = client(&t, 200)
            .list_snippet(of("sdwan-rules").path, "example-snippet", PRE)
            .unwrap_err();
        assert!(
            matches!(err, ClientError::SnippetUnavailable { status: 200, .. }),
            "{err:?}"
        );
        assert!(
            err.to_string().contains("HTTP 200: the API does not list")
                && err
                    .to_string()
                    .ends_with("Server said: a count and no rules"),
            "{err}"
        );
    }

    #[test]
    fn the_prisma_form_of_the_snippet_refusal_is_snippet_unavailable() {
        let body = api_fixture("error-snippet-missing-prisma.json");
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, &body);
        let err = client(&t, 200)
            .list_snippet(of("sdwan-rules").path, "example-missing", PRE)
            .unwrap_err();
        assert!(
            matches!(err, ClientError::SnippetUnavailable { .. }),
            "{err:?}"
        );
        // The same code with a folder sentence is no snippet refusal.
        let folder = api_fixture("error-folder-missing-prisma.json");
        assert!(is_snippet_refusal(body.as_bytes()));
        assert!(!is_snippet_refusal(folder.as_bytes()));
        assert!(is_folder_refusal(folder.as_bytes()));
        assert!(!is_folder_refusal(body.as_bytes()));
    }

    /// The fixtures of the item 18 rulebases: every reference field of the
    /// registry that a fixture holds names an `example-` object or a
    /// literal, and each pre fixture ends with a snippet marker.
    #[test]
    fn the_rulebase_fixtures_hold_a_rule_and_a_marker() {
        for c in EXPORT_PATHS.iter().filter(|c| c.ordered) {
            if c.path == SECURITY_RULES {
                continue;
            }
            let fixture = json::parse(&fixture_for(c.name)).unwrap();
            let items = fixture["data"].as_array().unwrap();
            let post = c.rulebase() == Some(Rulebase::Post);
            assert_eq!(items.len(), if post { 1 } else { 2 }, "{}", c.name);
            assert!(items[0].get("folder").is_some(), "{}", c.name);
            if !post {
                let marker = items[1].as_object().unwrap();
                assert_eq!(marker["name"], "example-snippet", "{}", c.name);
                assert!(marker.len() <= 5, "{}: a marker has no content", c.name);
            }
        }
    }

    #[test]
    fn a_400_that_refuses_the_snippet_is_snippet_unavailable() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, SNIPPET_MISSING);
        let err = client(&t, 200)
            .list_snippet(of("security-rules").path, "example-unused", PRE)
            .unwrap_err();
        assert!(
            matches!(err, ClientError::SnippetUnavailable { .. }),
            "{err:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains("for the snippet") && text.contains("_errors"),
            "{text}"
        );
        assert_eq!(t.requests().len(), 2, "sent once, not repeated");
    }

    #[test]
    fn only_the_known_snippet_refusal_on_a_snippet_request_is_snippet_unavailable() {
        let folder_request = |body: &str| {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(400, body);
            client(&t, 200).list_all(PATH, "Shared", &[]).unwrap_err()
        };
        let snippet_request = |status: u16, body: &str| {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(status, body);
            client(&t, 200)
                .list_snippet(of("security-rules").path, "x", PRE)
                .unwrap_err()
        };
        let plain = |e: ClientError| matches!(e, ClientError::Status { .. });
        assert!(plain(folder_request(SNIPPET_MISSING)));
        assert!(plain(snippet_request(400, FOLDER_MISSING)));
        assert!(plain(snippet_request(404, SNIPPET_MISSING)));
        assert!(plain(snippet_request(
            400,
            &SNIPPET_MISSING.replace("API_I00013", "API_I00099")
        )));
        assert!(plain(snippet_request(400, "not json")));
        assert!(plain(snippet_request(
            400,
            &SNIPPET_MISSING.replace("doesn't exist. Please create it", "is locked. Unlock it")
        )));
        assert!(plain(snippet_request(
            400,
            &SNIPPET_MISSING.replace("Snippet example-unused", "Folder example-unused")
        )));
    }

    #[test]
    fn a_folder_refusal_of_a_write_stays_an_ordinary_status_error() {
        for body in [FOLDER_MISSING, FOLDER_PATTERN] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(400, body);
            let err = client(&t, 200)
                .send(
                    Method::Post,
                    "/config/objects/v1/tags",
                    &[("folder", "example-unused")],
                    Some(&json!({"name": "t"})),
                )
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ClientError::Status {
                        method: Method::Post,
                        status: 400,
                        ..
                    }
                ),
                "{err:?}"
            );
        }
    }

    #[test]
    fn other_400_bodies_and_other_statuses_stay_ordinary_errors() {
        let cases = [
            (400, "not json".to_string()),
            (400, "{}".to_string()),
            (400, r#"{"_errors": "x"}"#.to_string()),
            (400, r#"{"_errors": [{"code": "API_I00013"}]}"#.to_string()),
            (
                400,
                r#"{"_errors": [{"code": "API_I00013", "details": {"message": "Object x doesn't exist"}}]}"#
                    .to_string(),
            ),
            (
                400,
                r#"{"_errors": [{"code": "API_I00013", "details": {"message": "Folder x is locked"}}]}"#
                    .to_string(),
            ),
            (
                400,
                r#"{"_errors": [{"code": "API_I00035", "details": ["\"limit\" must be a number"]}]}"#
                    .to_string(),
            ),
            (
                400,
                r#"{"_errors": [{"code": "API_I00035", "details": {"message": "Folder x doesn't exist"}}]}"#
                    .to_string(),
            ),
            (
                400,
                FOLDER_MISSING.replace("API_I00013", "API_I00099"),
            ),
            (404, FOLDER_MISSING.to_string()),
            (403, FOLDER_PATTERN.to_string()),
            (500, FOLDER_MISSING.to_string()),
        ];
        for (status, body) in cases {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(status, &body);
            let err = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
                .list_all("/config/objects/v1/tags", "x", &[])
                .unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: s, .. } if s == status),
                "{status} {body}: {err:?}"
            );
        }
    }

    #[test]
    fn a_folder_refusal_body_on_a_request_without_a_folder_is_an_ordinary_error() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, FOLDER_MISSING);
        let err = client(&t, 200).list_folders().unwrap_err();
        assert!(
            matches!(err, ClientError::Status { status: 400, .. }),
            "{err:?}"
        );

        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, FOLDER_MISSING);
        let err = client(&t, 200)
            .create(&EXPORT_PATHS[0], "x", &json!({"name": "a"}))
            .unwrap_err();
        assert!(
            matches!(err, ClientError::Status { status: 400, .. }),
            "{err:?}"
        );
    }

    mod tenant_api {
        use super::*;
        use crate::scope::AIRS;

        const ID: &str = "00000000-0000-0000-0000-0000000000a1";

        fn topics() -> &'static TenantCollection {
            AIRS.collection("topics").unwrap()
        }

        fn profiles() -> &'static TenantCollection {
            AIRS.collection("profiles").unwrap()
        }

        fn tenant_client(t: &FakeTransport, page_size: usize) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            let mut c = client(t, 200);
            c.tenant_page_size = Some(page_size);
            c
        }

        /// One page of topics as the live API shapes it: `next_offset`
        /// points behind the page while items remain and is 0 at the end.
        fn page(skip: usize, names: &[&str], total: usize) -> String {
            let items: Vec<Value> = names
                .iter()
                .map(
                    |n| json!({"topic_name": (*n), "topic_id": (format!("id-{n}")), "revision": 1}),
                )
                .collect();
            let end = skip + names.len();
            let next = if end < total { end } else { 0 };
            json!({
                "custom_topics": items,
                "next_offset": next,
                "pagination": {"limit": 2, "skip": skip, "total_items": total}
            })
            .to_string()
        }

        fn names(items: &[Value]) -> Vec<&str> {
            items
                .iter()
                .map(|v| v["topic_name"].as_str().unwrap())
                .collect()
        }

        fn pagination_error(err: ClientError) -> String {
            match err {
                ClientError::Pagination { path, msg } => {
                    assert_eq!(path, "/aisec/v1/mgmt/topics");
                    msg
                }
                other => panic!("{other:?}"),
            }
        }

        #[test]
        fn a_listing_goes_to_the_api_host_with_the_token_offset_and_limit() {
            let t = FakeTransport::default();
            t.respond_tenant(200, &page(0, &["a"], 1));
            let items = tenant_client(&t, 2).list_tenant(&AIRS, topics()).unwrap();
            assert_eq!(names(&items), ["a"]);
            let reqs = t.tenant_requests();
            assert_eq!(reqs.len(), 1);
            assert_eq!(reqs[0].method, Method::Get);
            assert_eq!(
                reqs[0].url,
                "https://api.sase.paloaltonetworks.com/aisec/v1/mgmt/topics?offset=0&limit=2"
            );
            assert_eq!(reqs[0].header_value("authorization"), Some("Bearer tok-1"));
            assert!(reqs[0].retry_safe);
        }

        #[test]
        fn a_listing_follows_pages_until_total_items_arrived() {
            let t = FakeTransport::default();
            t.respond_tenant(200, &page(0, &["a", "b"], 3))
                .respond_tenant(200, &page(2, &["c"], 3));
            let items = tenant_client(&t, 2).list_tenant(&AIRS, topics()).unwrap();
            assert_eq!(names(&items), ["a", "b", "c"]);
            let urls: Vec<String> = t.tenant_requests().iter().map(|r| r.url.clone()).collect();
            assert!(urls[1].ends_with("?offset=2&limit=2"), "{urls:?}");
        }

        #[test]
        fn the_fixtures_list_in_full() {
            let t = FakeTransport::default();
            t.respond_tenant(200, &api_fixture("airs-topics.json"))
                .respond_tenant(200, &api_fixture("airs-profiles.json"));
            let mut c = tenant_client(&t, 100);
            assert_eq!(c.list_tenant(&AIRS, topics()).unwrap().len(), 1);
            let listed = c.list_tenant(&AIRS, profiles()).unwrap();
            assert_eq!(listed.len(), 2);
            assert_eq!(profiles().current(listed).unwrap().len(), 1);
        }

        #[test]
        fn an_empty_listing_is_empty() {
            let t = FakeTransport::default();
            t.respond_tenant(200, &page(0, &[], 0));
            let items = tenant_client(&t, 2).list_tenant(&AIRS, topics()).unwrap();
            assert!(items.is_empty());
        }

        #[test]
        fn a_listing_without_total_items_is_an_error() {
            let t = FakeTransport::default();
            t.respond_tenant(200, r#"{"custom_topics": [], "next_offset": 0}"#);
            let err = tenant_client(&t, 2)
                .list_tenant(&AIRS, topics())
                .unwrap_err();
            assert_eq!(
                pagination_error(err),
                "the response has no pagination.total_items"
            );
        }

        #[test]
        fn a_listing_that_does_not_add_up_is_an_error_and_never_a_short_list() {
            let shifted = json!({"custom_topics": [{"topic_name": "c", "topic_id": "id-c"}],
                "pagination": {"limit": 2, "skip": 0, "total_items": 3}})
            .to_string();
            let early_next = json!({"custom_topics": [{"topic_name": "a", "topic_id": "id-a"}],
                "next_offset": 5, "pagination": {"limit": 2, "skip": 0, "total_items": 3}})
            .to_string();
            let late_next = json!({"custom_topics": [{"topic_name": "a", "topic_id": "id-a"}],
                "next_offset": 1, "pagination": {"limit": 2, "skip": 0, "total_items": 1}})
            .to_string();
            let cases: Vec<(Vec<String>, &str)> = vec![
                (
                    vec![page(0, &["a", "b"], 3), page(2, &[], 3)],
                    "server returned an empty page after 2 of 3 items",
                ),
                (
                    vec![page(0, &["a", "b"], 3), shifted],
                    "requested offset 2 but the response says skip 0",
                ),
                (
                    vec![page(0, &["a", "b"], 4), page(2, &["c"], 5)],
                    "total_items changed from 4 to 5 during the listing; the collection changed \
                     while it was being read, so retry",
                ),
                (
                    vec![page(0, &["a", "b"], 4), page(2, &["b", "c"], 4)],
                    "an item id appeared more than once by offset 2; the collection changed \
                     while it was being read, so retry",
                ),
                (
                    vec![page(0, &["a", "b", "c"], 2)],
                    "3 items arrived, but the response says total_items 2",
                ),
                (
                    vec![early_next],
                    "1 of 3 items arrived, but the response says next_offset 5",
                ),
                (
                    vec![late_next],
                    "all 1 items arrived, but the response says next_offset 1",
                ),
            ];
            for (pages, want) in cases {
                let t = FakeTransport::default();
                for p in &pages {
                    t.respond_tenant(200, p);
                }
                let err = tenant_client(&t, 2)
                    .list_tenant(&AIRS, topics())
                    .unwrap_err();
                assert_eq!(pagination_error(err), want);
            }
        }

        #[test]
        fn a_page_that_repeats_the_previous_one_is_an_error() {
            let same = json!({"custom_topics": [{"topic_name": "a"}],
                "pagination": {"limit": 1, "total_items": 3}})
            .to_string();
            let t = FakeTransport::default();
            t.respond_tenant(200, &same).respond_tenant(200, &same);
            let err = tenant_client(&t, 1)
                .list_tenant(&AIRS, topics())
                .unwrap_err();
            assert!(pagination_error(err).starts_with("page at offset 1 repeats the previous page"));
        }

        #[test]
        fn a_listing_stops_after_max_pages() {
            let t = FakeTransport::default();
            for i in 0..3 {
                let name = format!("n{i}");
                t.respond_tenant(200, &page(i, &[name.as_str()], 100));
            }
            let mut c = tenant_client(&t, 1);
            c.max_pages = 3;
            let err = c.list_tenant(&AIRS, topics()).unwrap_err();
            assert_eq!(
                pagination_error(err),
                "stopped after 3 pages and 3 items without reaching the end"
            );
        }

        #[test]
        fn a_listing_without_the_item_array_or_with_a_non_object_item_is_invalid() {
            for (body, want) in [
                (
                    r#"{"ai_profiles": [], "pagination": {"total_items": 0}}"#,
                    "response has no \"custom_topics\" array",
                ),
                (
                    r#"{"custom_topics": [{"topic_name": "a"}, 7], "pagination": {"total_items": 2}}"#,
                    "item 1 in \"custom_topics\" is not an object",
                ),
            ] {
                let t = FakeTransport::default();
                t.respond_tenant(200, body);
                let err = tenant_client(&t, 2)
                    .list_tenant(&AIRS, topics())
                    .unwrap_err();
                match err {
                    ClientError::InvalidJson { method, path, msg } => {
                        assert_eq!(method, Method::Get);
                        assert_eq!(path, "/aisec/v1/mgmt/topics");
                        assert_eq!(msg, want);
                    }
                    other => panic!("{other:?}"),
                }
            }
        }

        #[test]
        fn a_403_or_404_on_a_listing_means_the_api_is_not_available() {
            let denied = api_fixture("airs-error-access-denied.json");
            for status in [403, 404] {
                let t = FakeTransport::default();
                t.respond_tenant(status, &denied);
                let err = tenant_client(&t, 2)
                    .list_tenant(&AIRS, topics())
                    .unwrap_err();
                match &err {
                    ClientError::TenantApiUnavailable {
                        path,
                        status: s,
                        body,
                    } => {
                        assert_eq!(path, "/aisec/v1/mgmt/topics");
                        assert_eq!(*s, status);
                        assert!(body.contains("AUTHZ_DENIED"), "{body}");
                    }
                    other => panic!("{other:?}"),
                }
                assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
                assert!(err.to_string().starts_with(&format!(
                    "GET /aisec/v1/mgmt/topics: HTTP {status}: the API does not serve this \
                     collection for the tenant"
                )));
            }
        }

        /// Once a page was read the API is there, so a refusal of a later
        /// page is a failure and not a tenant without the product.
        #[test]
        fn a_403_or_404_on_a_later_page_is_an_error_and_not_unavailable() {
            for status in [403, 404] {
                let t = FakeTransport::default();
                t.respond_tenant(200, &page(0, &["a", "b"], 3))
                    .respond_tenant(status, "\"no\"");
                let err = tenant_client(&t, 2)
                    .list_tenant(&AIRS, topics())
                    .unwrap_err();
                assert!(
                    matches!(err, ClientError::Status { status: s, .. } if s == status),
                    "{err:?}"
                );
            }
        }

        #[test]
        fn any_other_failed_listing_is_an_ordinary_error() {
            for status in [400, 429, 500] {
                let t = FakeTransport::default();
                t.respond_tenant(status, "\"no\"");
                let err = tenant_client(&t, 2)
                    .list_tenant(&AIRS, topics())
                    .unwrap_err();
                assert!(
                    matches!(err, ClientError::Status { status: s, .. } if s == status),
                    "{err:?}"
                );
            }
        }

        #[test]
        fn a_403_on_a_write_stays_an_ordinary_error() {
            let t = FakeTransport::default();
            t.respond_tenant(403, "\"no\"");
            let err = tenant_client(&t, 2)
                .tenant_create(&AIRS, topics(), &json!({"topic_name": "a"}))
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ClientError::Status {
                        status: 403,
                        method: Method::Post,
                        ..
                    }
                ),
                "{err:?}"
            );
        }

        #[test]
        fn a_listing_refreshes_the_token_once_after_a_401() {
            let t = FakeTransport::default();
            t.respond_tenant(401, "\"expired\"")
                .respond_tenant(200, &page(0, &["a"], 1));
            let mut c = tenant_client(&t, 2);
            t.respond(200, &token_body("tok-2", 900));
            assert_eq!(c.list_tenant(&AIRS, topics()).unwrap().len(), 1);
            let reqs = t.tenant_requests();
            assert_eq!(reqs[1].header_value("authorization"), Some("Bearer tok-2"));
        }

        /// A tenant-level value that only looks like the plain form of a
        /// secret (no write check guards these bodies) is ordinary content
        /// and goes out as it is.
        #[test]
        fn rev58_bug_a_tenant_level_value_that_begins_like_a_plain_secret_is_sent_unchanged() {
            let t = FakeTransport::default();
            t.respond_tenant(
                200,
                &json!({"topic_name": "a", "topic_id": ID, "revision": 1}).to_string(),
            );
            let body = json!({"topic_name": "a", "description": "scmx1-6869", "examples": ["e"]});
            tenant_client(&t, 2)
                .tenant_create(&AIRS, topics(), &body)
                .unwrap();
            let reqs = t.tenant_requests();
            assert_eq!(
                String::from_utf8(reqs[0].body.clone()).unwrap(),
                body.to_string()
            );
        }

        #[test]
        fn create_posts_the_body_as_given_and_returns_the_stored_object() {
            let t = FakeTransport::default();
            t.respond_tenant(
                200,
                &json!({"topic_name": "a", "topic_id": ID, "revision": 1}).to_string(),
            );
            let body = json!({"topic_name": "a", "description": "d", "examples": ["e"]});
            let stored = tenant_client(&t, 2)
                .tenant_create(&AIRS, topics(), &body)
                .unwrap()
                .unwrap();
            assert_eq!(stored["topic_id"], ID);
            let reqs = t.tenant_requests();
            assert_eq!(reqs.len(), 1);
            assert_eq!(reqs[0].method, Method::Post);
            assert_eq!(
                reqs[0].url,
                "https://api.sase.paloaltonetworks.com/aisec/v1/mgmt/topic"
            );
            assert_eq!(reqs[0].body, body.to_string().into_bytes());
            assert_eq!(
                reqs[0].header_value("content-type"),
                Some("application/json")
            );
            assert!(!reqs[0].retry_safe);
        }

        #[test]
        fn update_puts_to_the_uuid_path_and_delete_goes_to_the_plain_path() {
            let t = FakeTransport::default();
            t.respond_tenant(
                200,
                &json!({"profile_name": "p", "profile_id": ID, "revision": 2}).to_string(),
            )
            .respond_tenant(200, "\"successfully deleted profileId: x\"");
            let mut c = tenant_client(&t, 2);
            let body = json!({"profile_name": "p", "policy": {}});
            c.tenant_update(&AIRS, profiles(), ID, "p", &body).unwrap();
            c.tenant_delete(&AIRS, profiles(), ID, "p").unwrap();
            let reqs = t.tenant_requests();
            assert_eq!(reqs[0].method, Method::Put);
            assert_eq!(
                reqs[0].url,
                format!("https://api.sase.paloaltonetworks.com/aisec/v1/mgmt/profile/uuid/{ID}")
            );
            assert_eq!(reqs[0].body, body.to_string().into_bytes());
            assert_eq!(reqs[1].method, Method::Delete);
            assert_eq!(
                reqs[1].url,
                format!("https://api.sase.paloaltonetworks.com/aisec/v1/mgmt/profile/{ID}")
            );
            assert!(reqs[1].body.is_empty());
            assert!(reqs.iter().all(|r| !r.retry_safe));
        }

        #[test]
        fn an_id_that_is_not_a_uuid_or_a_body_that_is_no_object_sends_nothing() {
            let t = FakeTransport::default();
            let mut c = client(&t, 2);
            let body = json!({"profile_name": "p"});
            for err in [
                c.tenant_update(&AIRS, profiles(), "x/../y", "p", &body)
                    .unwrap_err(),
                c.tenant_delete(&AIRS, profiles(), "", "p").unwrap_err(),
                c.tenant_create(&AIRS, profiles(), &json!([1])).unwrap_err(),
                c.tenant_update(&AIRS, profiles(), ID, "p", &json!("p"))
                    .unwrap_err(),
            ] {
                assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
            }
            assert!(t.all_requests().is_empty());
        }

        #[test]
        fn a_write_is_sent_once_after_a_5xx_or_a_network_error_and_its_outcome_is_unknown() {
            let t = FakeTransport::default();
            t.respond_tenant(503, "\"busy\"").fail_tenant("reset");
            let mut c = tenant_client(&t, 2);
            let body = json!({"topic_name": "a"});
            let e = c.tenant_create(&AIRS, topics(), &body).unwrap_err();
            assert_eq!(e.write_outcome(), WriteOutcome::Unknown);
            let e = c.tenant_delete(&AIRS, topics(), ID, "a").unwrap_err();
            assert_eq!(e.write_outcome(), WriteOutcome::Unknown);
            assert!(e
                .to_string()
                .starts_with(&format!("DELETE /aisec/v1/mgmt/topic/{ID}: ")));
            assert_eq!(t.tenant_requests().len(), 2);
        }

        #[test]
        fn a_409_names_the_method_and_path_and_was_not_applied() {
            let t = FakeTransport::default();
            t.respond_tenant(409, "\"Custom topic already exists with name a\"");
            let e = tenant_client(&t, 2)
                .tenant_create(&AIRS, topics(), &json!({"topic_name": "a"}))
                .unwrap_err();
            assert_eq!(e.write_outcome(), WriteOutcome::NotApplied);
            assert_eq!(
                e.to_string(),
                "POST /aisec/v1/mgmt/topic: HTTP 409: \"Custom topic already exists with name a\""
            );
        }

        #[test]
        fn a_2xx_answer_to_a_create_that_is_no_object_counts_as_applied() {
            let t = FakeTransport::default();
            t.respond_tenant(200, "\"ok\"");
            let e = tenant_client(&t, 2)
                .tenant_create(&AIRS, topics(), &json!({"topic_name": "a"}))
                .unwrap_err();
            assert_eq!(e.write_outcome(), WriteOutcome::Applied);
        }
    }

    /// Roadmap item 19: bare and object answers, objects without a name,
    /// collections bound to one folder, and writes that name their object
    /// in another way.
    mod other_shapes {
        use super::*;

        const REFUSAL: &str =
            include_str!("../tests/fixtures/api/error-folder-missing-prisma.json");

        fn shaped_client(t: &FakeTransport) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            client(t, 200)
        }

        fn invalid(result: Result<Vec<Value>, ClientError>) -> String {
            match result.unwrap_err() {
                ClientError::InvalidJson { msg, .. } => msg,
                other => panic!("{other:?}"),
            }
        }

        /// Every shaped collection, with what its entry declares. A changed
        /// entry fails here.
        #[test]
        fn the_shapes_of_the_registry_are_exactly_these() {
            use Address::{Id, Name, Whole};
            use Answer::{Bare, Object, Paged};
            use FolderIn::{Body, Nowhere, Query};
            let single = Identity::Single;
            let name = Identity::Name;
            let mu: &[&str] = &["Mobile Users"];
            let rn: &[&str] = &["Remote Networks"];
            let sc: &[&str] = &["Service Connections"];
            let pa: &[&str] = &["Shared"];
            let all: &[&str] = &["All"];
            let any: &[&str] = &[];
            type Shape = (
                &'static str,
                Answer,
                Identity,
                Address,
                FolderIn,
                &'static [&'static str],
                bool,
            );
            let expected: &[Shape] = &[
                ("route-access-lists", Bare, name, Id, Body, any, false),
                ("route-prefix-lists", Bare, name, Id, Body, any, false),
                (
                    "authentication-portals",
                    Paged,
                    single,
                    Id,
                    Body,
                    any,
                    false,
                ),
                (
                    "anti-spyware-signatures",
                    Paged,
                    Identity::Field("threat_id"),
                    Id,
                    Body,
                    any,
                    false,
                ),
                (
                    "ssl-decryption-settings",
                    Paged,
                    single,
                    Address::Folder,
                    Body,
                    any,
                    false,
                ),
                ("url-admin-override", Paged, single, Id, Body, any, false),
                (
                    "authentication-settings",
                    Bare,
                    single,
                    Id,
                    Body,
                    any,
                    false,
                ),
                ("autoscale", Bare, single, Address::Folder, Body, any, false),
                ("content-id-settings", Bare, single, Id, Body, any, false),
                (
                    "device-redistribution-collector",
                    Bare,
                    single,
                    Id,
                    Body,
                    any,
                    false,
                ),
                ("general-settings", Bare, single, Id, Body, any, false),
                ("management-interface", Bare, single, Id, Body, any, false),
                ("motd-banner-settings", Bare, single, Id, Body, any, false),
                ("service-route", Bare, single, Id, Body, any, false),
                ("service-settings", Bare, single, Id, Body, any, false),
                ("session-settings", Bare, single, Id, Body, any, false),
                ("session-timeouts", Bare, single, Id, Body, any, false),
                ("tcp-settings", Bare, single, Id, Body, any, false),
                ("update-schedule", Bare, single, Id, Body, any, false),
                ("vpn-settings", Bare, single, Id, Body, any, false),
                ("device-context-segments", Paged, name, Id, Body, any, false),
                (
                    "device-context-segment-association",
                    Paged,
                    name,
                    Id,
                    Body,
                    any,
                    false,
                ),
                ("auto-vpn-clusters", Paged, name, Id, Nowhere, all, false),
                (
                    "auto-vpn-settings",
                    Object,
                    single,
                    Whole,
                    Nowhere,
                    all,
                    false,
                ),
                (
                    "shared-infrastructure-settings",
                    Object,
                    single,
                    Whole,
                    Nowhere,
                    pa,
                    false,
                ),
                ("internal-dns-servers", Paged, name, Id, Nowhere, pa, false),
                (
                    "bandwidth-allocations",
                    Paged,
                    name,
                    Name,
                    Nowhere,
                    rn,
                    false,
                ),
                ("remote-networks", Paged, name, Id, Body, rn, false),
                ("sites", Paged, name, Id, Nowhere, rn, false),
                ("service-connections", Paged, name, Id, Nowhere, sc, false),
                (
                    "service-connection-groups",
                    Paged,
                    name,
                    Id,
                    Nowhere,
                    sc,
                    false,
                ),
                ("traffic-steering-rules", Paged, name, Id, Query, sc, true),
                ("bgp-routing", Object, single, Whole, Nowhere, sc, false),
                (
                    "mobile-agent-infrastructure-settings",
                    Bare,
                    name,
                    Name,
                    Query,
                    mu,
                    false,
                ),
                (
                    "mobile-agent-locations",
                    Object,
                    single,
                    Whole,
                    Query,
                    mu,
                    false,
                ),
                (
                    "mobile-agent-global-settings",
                    Object,
                    single,
                    Whole,
                    Nowhere,
                    mu,
                    false,
                ),
                (
                    "mobile-agent-authentication-settings",
                    Paged,
                    name,
                    Name,
                    Query,
                    mu,
                    true,
                ),
                ("agent-profiles", Paged, name, Name, Query, mu, true),
                ("tunnel-profiles", Paged, name, Name, Query, mu, true),
                (
                    "forwarding-profile-destinations",
                    Paged,
                    name,
                    Id,
                    Query,
                    mu,
                    false,
                ),
                (
                    "forwarding-profile-source-applications",
                    Paged,
                    name,
                    Id,
                    Query,
                    mu,
                    false,
                ),
                (
                    "forwarding-profile-user-locations",
                    Paged,
                    name,
                    Id,
                    Query,
                    mu,
                    false,
                ),
                (
                    "forwarding-profile-regional-and-custom-proxies",
                    Paged,
                    name,
                    Id,
                    Query,
                    mu,
                    false,
                ),
                ("forwarding-profiles", Paged, name, Id, Query, mu, false),
                ("ha-interface-profiles", Paged, name, Id, Body, any, false),
                ("ha-group-profiles", Paged, name, Id, Body, any, false),
                ("ha-monitoring-profiles", Paged, name, Id, Body, any, false),
                ("ha-templates", Paged, name, Id, Body, any, false),
                ("steering-rules", Paged, name, Id, Body, any, false),
            ];
            let actual: Vec<_> = SHAPED_PATHS
                .iter()
                .map(|c| {
                    (
                        c.name,
                        c.answer,
                        c.identity,
                        c.address,
                        c.folder_in,
                        c.bound_to,
                        c.ordered,
                    )
                })
                .collect();
            assert_eq!(actual.len(), expected.len());
            for (got, want) in actual.iter().zip(expected) {
                assert_eq!(got, want);
            }
            // Everything else has the standard shape, but for the custom
            // vulnerability signatures, which have no name.
            for c in EXPORT_PATHS.iter().chain(ON_REQUEST_PATHS) {
                let identity = match c.name {
                    "vulnerability-protection-signatures" => Identity::Field("threat_id"),
                    _ => Identity::Name,
                };
                // The SaaS tenant restrictions are updated by name (seen
                // live) and kept their rank among the standard ones.
                let address = match c.delete_by_id {
                    true => Name,
                    false => Id,
                };
                let shape = (c.answer, c.identity, c.address, c.folder_in, c.bound_to);
                assert_eq!(shape, (Paged, identity, address, Body, any), "{}", c.name);
            }
            // A shaped collection is no rulebase and has no move request.
            assert!(SHAPED_PATHS
                .iter()
                .all(|c| c.rulebase().is_none() && !c.movable && c.query.is_empty()));
        }

        /// Only a backup pair may form a loop that a plan tolerates, and no
        /// collection that is asked by its listed folder name takes the
        /// folder in the query, which the planner relies on.
        #[test]
        fn the_peer_references_and_the_folder_places_are_as_the_planner_expects() {
            let peers: Vec<(&str, &str)> = all_collections()
                .flat_map(|c| c.refs.iter().filter(|r| r.peer).map(|r| (c.name, r.field)))
                .collect();
            assert_eq!(peers, [("service-connections", "backup_SC")]);
            for c in all_collections().filter(|c| c.listed_folder_name) {
                assert_eq!(c.folder_in, FolderIn::Body, "{}", c.name);
            }
            let in_order: Vec<&str> = all_collections()
                .filter(|c| c.keeps_creation_order())
                .map(|c| c.name)
                .collect();
            assert_eq!(in_order.len(), 14, "{in_order:?}");
            assert!(in_order.contains(&"nat-rules") && in_order.contains(&"agent-profiles"));
            assert!(!in_order.contains(&"security-rules") && !in_order.contains(&"tags"));
        }

        /// The words the registry table of CLAUDE.md uses for a shape.
        fn shape_words(c: &Collection) -> String {
            let mut words: Vec<String> = Vec::new();
            match c.answer {
                Answer::Paged => {}
                Answer::Bare => words.push("bare list".to_string()),
                Answer::Object => words.push("one object".to_string()),
            }
            match c.identity {
                Identity::Name => {}
                Identity::Field(field) => words.push(format!("keyed by `{field}`")),
                Identity::Single => words.push("no name".to_string()),
            }
            match c.address {
                Address::Id => {}
                Address::Name if c.delete_by_id => {
                    words.push("updated by name; deleted by id".to_string())
                }
                Address::Name => words.push("written by name".to_string()),
                Address::Whole => words.push("replaced whole".to_string()),
                Address::Folder => words.push("written by folder".to_string()),
            }
            if c.server_named {
                words.push("named by the server".to_string());
            }
            if !c.unsent_when_empty.is_empty() {
                let keys: Vec<String> = c
                    .unsent_when_empty
                    .iter()
                    .map(|k| format!("`{k}`"))
                    .collect();
                words.push(format!("{} left out when empty", keys.join(", ")));
            }
            match c.folder_in {
                FolderIn::Body => {}
                FolderIn::Query => words.push("folder in the query".to_string()),
                FolderIn::Nowhere => words.push("no folder in a write".to_string()),
            }
            if c.ordered && c.rulebase().is_none() {
                words.push("ordered".to_string());
            }
            if !c.bound_to.is_empty() {
                let folders: Vec<String> = c.bound_to.iter().map(|f| format!("`{f}`")).collect();
                words.push(format!("only in {}", folders.join(", ")));
            }
            match words.is_empty() {
                true => "standard".to_string(),
                false => words.join("; "),
            }
        }

        /// The registry table of CLAUDE.md says for every collection
        /// whether import writes it, which fields are secrets, which fields
        /// are references, and how its shape differs. `tests/docs.rs`
        /// checks the other columns from the source text.
        #[test]
        fn the_registry_table_in_claude_md_states_writes_secrets_references_and_shapes() {
            // CLAUDE.md is the maintainer's notebook and is not in the
            // repository, so a clone has none and skips this check.
            let path = format!("{}/CLAUDE.md", env!("CARGO_MANIFEST_DIR"));
            let Ok(text) = std::fs::read_to_string(&path) else {
                return;
            };
            let listed = |fields: Vec<&str>| match fields.is_empty() {
                true => "-".to_string(),
                false => {
                    let quoted: Vec<String> = fields.iter().map(|f| format!("`{f}`")).collect();
                    quoted.join(", ")
                }
            };
            let mut rows = 0;
            for line in text.lines() {
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                if cells.len() < 11 || cells[1].parse::<usize>().is_err() {
                    continue;
                }
                let name = cells[2].trim_matches('`');
                let (rank, c) = super::super::collection_named(name)
                    .unwrap_or_else(|| panic!("{name} is no collection"));
                assert_eq!(cells[1], (rank + 1).to_string(), "{name}: rank");
                let written = match c.writes {
                    Writes::Allowed => "yes",
                    Writes::Never(_) => "no",
                };
                assert_eq!(cells[4], written, "{name}: written by import");
                assert_eq!(cells[7], listed(c.secrets.to_vec()), "{name}: secrets");
                let refs = c.refs.iter().map(|r| r.field).collect();
                assert_eq!(cells[8], listed(refs), "{name}: references");
                assert_eq!(cells[9], shape_words(c), "{name}: shape");
                rows += 1;
            }
            assert_eq!(rows, all_collections().count());
        }

        #[test]
        fn an_object_is_identified_by_what_its_collection_declares() {
            let rule = json!({"name": "n", "threat_id": "15001"});
            assert_eq!(of("addresses").key_of(&rule), Some("n".to_string()));
            let signatures = of("anti-spyware-signatures");
            assert_eq!(signatures.key_of(&rule), Some("15001".to_string()));
            assert_eq!(
                signatures.key_of(&json!({"threat_id": 15001})),
                Some("15001".to_string())
            );
            assert_eq!(signatures.key_of(&json!({"name": "n"})), None);
            assert_eq!(signatures.key_of(&json!({"threat_id": ["x"]})), None);
            let settings = of("general-settings");
            assert_eq!(settings.key_of(&json!({})), Some("settings".to_string()));
            assert_eq!(settings.key_of(&rule), Some(SINGLE_NAME.to_string()));
        }

        #[test]
        fn a_bound_collection_is_served_in_its_folders_only() {
            let networks = of("remote-networks");
            assert!(networks.serves("Remote Networks"));
            assert!(!networks.serves("remote networks"));
            assert!(!networks.serves("Shared"));
            assert!(of("addresses").serves("anything"));
            let asked = |folder: &str| asked_in(folder).len();
            assert_eq!(asked("x"), default_collections().count() - 22);
            assert_eq!(asked("Mobile Users"), asked("x") + 11);
            assert_eq!(asked("Service Connections"), asked("x") + 4);
            assert_eq!(asked("Remote Networks"), asked("x") + 3);
            assert_eq!(asked("Shared"), asked("x") + 2);
            assert_eq!(asked("All"), asked("x") + 2);
        }

        /// A device setting answers HTTP 500 when `limit` and `offset` are
        /// sent, so a bare listing is one request without them.
        #[test]
        fn a_bare_listing_is_one_request_without_paging_parameters() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            t.respond_shaped(200, &fixture_for("service-settings"));
            let items = c
                .list_collection(of("service-settings"), "Prisma Access")
                .unwrap();
            assert_eq!(items.len(), 2);
            assert_eq!(items[1]["folder"], "example-branch");
            let sent = t.shaped_requests();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].method, Method::Get);
            assert_eq!(
                sent[0].url,
                format!("{API}/config/device/v1/service-settings?folder=Prisma%20Access")
            );
            assert!(sent[0].retry_safe);
        }

        #[test]
        fn a_bare_listing_must_be_an_array_of_objects() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let list = of("general-settings");
            t.respond_shaped(200, r#"{"data": [], "total": 0}"#);
            assert_eq!(
                invalid(c.list_collection(list, "All")),
                "the response is not an array"
            );
            t.respond_shaped(200, r#"[{"id": "a"}, 7]"#);
            assert_eq!(
                invalid(c.list_collection(list, "All")),
                "item 1 of the list is not an object"
            );
            t.respond_shaped(200, "[]");
            assert!(c.list_collection(list, "All").unwrap().is_empty());
        }

        #[test]
        fn an_object_answer_is_the_one_item_and_an_empty_object_is_none() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let routing = of("bgp-routing");
            t.respond_shaped(200, &fixture_for("bgp-routing"));
            let items = c.list_collection(routing, "Service Connections").unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["backbone_routing"], "no-asymmetric-routing");
            assert_eq!(
                t.shaped_requests()[0].url,
                format!("{API}/config/deployment/v1/bgp-routing?folder=Service%20Connections")
            );
            t.respond_shaped(200, "{}");
            assert!(c
                .list_collection(routing, "Service Connections")
                .unwrap()
                .is_empty());
            t.respond_shaped(200, "[]");
            assert_eq!(
                invalid(c.list_collection(routing, "Service Connections")),
                "the response is not an object"
            );
        }

        /// A refusal is recognized for every answer shape, and nothing else
        /// counts as one: an HTTP 500 stays an error.
        #[test]
        fn a_refused_folder_is_unavailable_in_every_shape_and_a_500_is_an_error() {
            for name in ["general-settings", "bgp-routing", "agent-profiles"] {
                let t = FakeTransport::default();
                let mut c = shaped_client(&t);
                t.respond_shaped(400, REFUSAL);
                let err = c.list_collection(of(name), "Colo Connect").unwrap_err();
                assert!(
                    matches!(err, ClientError::FolderUnavailable { .. }),
                    "{name}: {err:?}"
                );
                t.respond_shaped(500, "");
                let err = c.list_collection(of(name), "All").unwrap_err();
                assert!(
                    matches!(err, ClientError::Status { status: 500, .. }),
                    "{name}: {err:?}"
                );
            }
        }

        #[test]
        fn a_create_carries_the_folder_where_the_collection_takes_it() {
            let object = json!({"id": ID, "name": "a", "folder": "Mobile Users", "x": 1});
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            t.respond_shaped(201, r#"{"id": "1", "name": "a"}"#);
            c.create(of("forwarding-profiles"), "Mobile Users", &object)
                .unwrap();
            let sent = &t.shaped_requests()[0];
            assert_eq!(sent.method, Method::Post);
            assert_eq!(
                sent.url,
                format!("{API}/config/mobile-agent/v1/forwarding-profiles?folder=Mobile%20Users")
            );
            assert_eq!(body_text(sent), r#"{"name":"a","x":1}"#);
            assert!(!sent.retry_safe);

            let connection = json!({"name": "a", "region": "r"});
            t.respond_shaped(201, r#"{"id": "1", "name": "a"}"#);
            c.create(
                of("service-connections"),
                "Service Connections",
                &connection,
            )
            .unwrap();
            let sent = &t.shaped_requests()[1];
            assert_eq!(
                sent.url,
                format!("{API}/config/deployment/v1/service-connections")
            );
            assert_eq!(body_text(sent), r#"{"name":"a","region":"r"}"#);

            t.respond_shaped(201, r#"{"id": "1", "name": "a"}"#);
            c.create(of("remote-networks"), "Remote Networks", &connection)
                .unwrap();
            let sent = &t.shaped_requests()[2];
            assert_eq!(
                sent.url,
                format!("{API}/config/deployment/v1/remote-networks")
            );
            assert_eq!(
                body_text(sent),
                r#"{"folder":"Remote Networks","name":"a","region":"r"}"#
            );
        }

        #[test]
        fn an_update_by_id_of_a_setting_puts_to_the_id_path() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let setting = json!({"folder": "All", "general": {"domain": "example.com"}});
            t.respond_shaped(200, r#"{"id": "1"}"#);
            c.update(of("general-settings"), ID, "All", &setting)
                .unwrap();
            t.respond_shaped(200, "{}");
            c.delete(of("general-settings"), ID).unwrap();
            let sent = t.shaped_requests();
            assert_eq!(sent[0].method, Method::Put);
            assert_eq!(
                sent[0].url,
                format!("{API}/config/device/v1/general-settings/{ID}")
            );
            assert_eq!(
                body_text(&sent[0]),
                r#"{"folder":"All","general":{"domain":"example.com"}}"#
            );
            assert_eq!(sent[1].method, Method::Delete);
            assert_eq!(
                sent[1].url,
                format!("{API}/config/device/v1/general-settings/{ID}")
            );
        }

        #[test]
        fn an_update_and_a_delete_by_name_go_to_the_collection_path() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let profile = json!({"name": "a b", "folder": "Mobile Users", "os": ["any"]});
            t.respond_shaped(200, r#"{"name": "a b"}"#);
            c.update_named(of("tunnel-profiles"), "Mobile Users", &profile)
                .unwrap();
            t.respond_shaped(200, "{}");
            c.delete_named(of("tunnel-profiles"), "Mobile Users", "a b")
                .unwrap();
            let sent = t.shaped_requests();
            assert_eq!(sent[0].method, Method::Put);
            assert_eq!(
                sent[0].url,
                format!("{API}/config/mobile-agent/v1/tunnel-profiles?folder=Mobile%20Users")
            );
            assert_eq!(body_text(&sent[0]), r#"{"name":"a b","os":["any"]}"#);
            assert!(!sent[0].retry_safe);
            assert_eq!(sent[1].method, Method::Delete);
            assert_eq!(
                sent[1].url,
                format!(
                    "{API}/config/mobile-agent/v1/tunnel-profiles?name=a%20b&folder=Mobile%20Users"
                )
            );
            assert!(sent[1].body.is_empty());
            assert!(!sent[1].retry_safe);
        }

        /// Seen live on 2026-12-14: the create of a tunnel profile answers
        /// HTTP 201 with an array that holds the stored object.
        #[test]
        fn a_write_by_name_takes_an_answer_that_is_a_list_of_the_one_object() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let profile = json!({"name": "a", "folder": "Mobile Users", "os": ["any"]});
            t.respond_shaped(
                201,
                r#"[{"name": "a", "folder": "Mobile Users", "os": ["any"]}]"#,
            );
            let stored = c
                .create(of("tunnel-profiles"), "Mobile Users", &profile)
                .unwrap();
            assert_eq!(stored["name"].as_str(), Some("a"));
            t.respond_shaped(200, r#"[{"name": "a", "folder": "Mobile Users"}]"#);
            let stored = c
                .update_named(of("tunnel-profiles"), "Mobile Users", &profile)
                .unwrap();
            assert_eq!(stored["folder"].as_str(), Some("Mobile Users"));
            for body in [
                "[]",
                r#"[{"name": "a"}, {"name": "b"}]"#,
                r#"["a"]"#,
                r#""a""#,
            ] {
                t.respond_shaped(201, body);
                let err = c
                    .create(of("tunnel-profiles"), "Mobile Users", &profile)
                    .unwrap_err();
                assert_eq!(err.write_outcome(), WriteOutcome::Applied, "{body}");
            }
            t.respond(201, r#"[{"id": "1", "name": "a"}]"#);
            let err = c
                .create(
                    of("addresses"),
                    "Shared",
                    &json!({"name": "a", "folder": "Shared"}),
                )
                .unwrap_err();
            assert_eq!(err.write_outcome(), WriteOutcome::Applied);
        }

        /// A write by name names its object only by the name, so a stored
        /// object with another name means the server did something else
        /// than was asked. The write may have been applied, and the run
        /// stops as for an answer that cannot be read.
        #[test]
        fn a_write_by_name_whose_answer_has_another_name_counts_as_unread() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let profile = json!({"name": "a", "folder": "Mobile Users", "os": ["any"]});
            for body in [
                r#"[{"name": "UserAuth_1", "folder": "Mobile Users"}]"#,
                r#"{"name": "b", "folder": "Mobile Users"}"#,
            ] {
                t.respond_shaped(201, body);
                let err = c
                    .create(of("tunnel-profiles"), "Mobile Users", &profile)
                    .unwrap_err();
                assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
                assert_eq!(err.write_outcome(), WriteOutcome::Applied, "{body}");
                assert!(err.to_string().contains("another name"), "{err}");
                t.respond_shaped(200, body);
                let err = c
                    .update_named(of("tunnel-profiles"), "Mobile Users", &profile)
                    .unwrap_err();
                assert_eq!(err.write_outcome(), WriteOutcome::Applied, "{body}");
            }
            // A stored object without a name, or with the name sent, is
            // taken as it is.
            for body in [r#"[{"folder": "Mobile Users"}]"#, r#"{"name": "a"}"#] {
                t.respond_shaped(201, body);
                c.create(of("tunnel-profiles"), "Mobile Users", &profile)
                    .unwrap();
            }
            // A write by id says which object it means by the id, and a
            // name in its answer is not looked at.
            t.respond(201, r#"{"id": "1", "name": "other"}"#);
            c.create(
                of("addresses"),
                "Shared",
                &json!({"name": "a", "folder": "Shared"}),
            )
            .unwrap();
        }

        /// Seen live on 2026-12-14: the server stores a new authentication
        /// setting under a name of its own, so the client sends no create.
        #[test]
        fn a_create_in_a_collection_the_server_names_is_refused_before_anything_is_sent() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let named: Vec<&str> = all_collections()
                .filter(|c| c.server_named)
                .map(|c| c.name)
                .collect();
            assert_eq!(named, ["mobile-agent-authentication-settings"]);
            let entry = json!({"name": "a", "folder": "Mobile Users", "os": "Any"});
            let err = c.create(of(named[0]), "Mobile Users", &entry).unwrap_err();
            assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            assert!(t.all_requests().is_empty());
        }

        #[test]
        fn an_entry_the_server_named_is_still_updated_and_deleted_by_its_name() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let settings = of("mobile-agent-authentication-settings");
            assert!(settings.server_named);
            let entry = json!({"name": "UserAuth_1", "folder": "Mobile Users", "os": "Any",
                               "authentication_profile": "local"});
            t.respond_shaped(
                200,
                r#"[{"name": "UserAuth_1", "folder": "Mobile Users", "os": "Any"}]"#,
            );
            let stored = c.update_named(settings, "Mobile Users", &entry).unwrap();
            assert_eq!(stored["name"].as_str(), Some("UserAuth_1"));
            t.respond_shaped(200, "{}");
            c.delete_named(settings, "Mobile Users", "UserAuth_1")
                .unwrap();
            let sent = t.shaped_requests();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0].method, Method::Put);
            assert_eq!(
                sent[0].url,
                format!(
                    "{API}/config/mobile-agent/v1/authentication-settings?folder=Mobile%20Users"
                )
            );
            assert_eq!(
                body_text(&sent[0]),
                r#"{"authentication_profile":"local","name":"UserAuth_1","os":"Any"}"#
            );
            assert_eq!(sent[1].method, Method::Delete);
            assert_eq!(
                sent[1].url,
                format!(
                    "{API}/config/mobile-agent/v1/authentication-settings?name=UserAuth_1&folder=Mobile%20Users"
                )
            );
            // The other collections that are written by name keep their create.
            for name in ["tunnel-profiles", "agent-profiles"] {
                assert!(!of(name).server_named, "{name}");
            }
        }

        #[test]
        fn the_strip_keys_of_the_shaped_collections_are_the_documented_ones() {
            let with: Vec<(&str, &[&str])> = SHAPED_PATHS
                .iter()
                .chain(ON_REQUEST_PATHS)
                .filter(|c| !c.strip.is_empty())
                .map(|c| (c.name, c.strip))
                .collect();
            let expected: [(&str, &[&str]); 10] = [
                ("ssl-decryption-settings", &["ssl_decrypt.ssl_exclude_cert"]),
                ("device-context-segments", &["location", "type"]),
                ("device-context-segment-association", &["location", "type"]),
                ("remote-networks", &["details"]),
                ("sites", &["members.id"]),
                ("ha-interface-profiles", &["location", "type"]),
                ("ha-group-profiles", &["location", "type"]),
                ("ha-monitoring-profiles", &["location", "type"]),
                ("ha-templates", &["location", "type"]),
                ("steering-rules", &["location", "type"]),
            ];
            assert_eq!(with, expected);
            let path = format!("{}/CLAUDE.md", env!("CARGO_MANIFEST_DIR"));
            let Ok(text) = std::fs::read_to_string(&path) else {
                return;
            };
            let text = text.replace('\n', " ");
            assert!(text
                .contains("`details` in `remote-networks`, and the path `members.id` in `sites`"));
            // The one field that is left out when empty is named where the shape
            // fields are explained, because the registry table has no column for it.
            assert!(text.contains("`unsent_when_empty` that holds an empty array (`outbound_routes_for_services` of `bgp-routing`)"));
        }

        #[test]
        fn a_replace_puts_the_whole_object_to_the_collection_path() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let routing = json!({"folder": "Service Connections", "accept_route_over_SC": true});
            t.respond_shaped(200, "{}");
            c.replace(of("bgp-routing"), "Service Connections", &routing)
                .unwrap();
            let sent = &t.shaped_requests()[0];
            assert_eq!(sent.method, Method::Put);
            assert_eq!(sent.url, format!("{API}/config/deployment/v1/bgp-routing"));
            assert_eq!(body_text(sent), r#"{"accept_route_over_SC":true}"#);
            assert!(!sent.retry_safe);
        }

        /// Seen live on 2026-12-14: the listing of the BGP routing settings
        /// holds `outbound_routes_for_services: []`, and a PUT with that
        /// empty list is refused with HTTP 400 (`is invalid`), while a PUT
        /// without the key is accepted and stores the empty list.
        #[test]
        fn a_replace_leaves_out_a_list_the_api_refuses_when_it_is_empty() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let listed = json!({"folder": "Service Connections", "accept_route_over_SC": true,
                                "outbound_routes_for_services": []});
            t.respond_shaped(200, "{}");
            c.replace(of("bgp-routing"), "Service Connections", &listed)
                .unwrap();
            let filled = json!({"accept_route_over_SC": true,
                                "outbound_routes_for_services": ["192.0.2.0/24"]});
            t.respond_shaped(200, "{}");
            c.replace(of("bgp-routing"), "Service Connections", &filled)
                .unwrap();
            let sent = t.shaped_requests();
            assert_eq!(body_text(&sent[0]), r#"{"accept_route_over_SC":true}"#);
            assert_eq!(
                body_text(&sent[1]),
                r#"{"accept_route_over_SC":true,"outbound_routes_for_services":["192.0.2.0/24"]}"#
            );
            let with: Vec<&str> = all_collections()
                .filter(|c| !c.unsent_when_empty.is_empty())
                .map(|c| c.name)
                .collect();
            assert_eq!(with, ["bgp-routing"]);
        }

        /// A bandwidth allocation is written by its name and names no
        /// folder anywhere: the `PUT` and the `POST` go to the bare path.
        #[test]
        fn rev60_mut_a_bandwidth_allocation_is_written_by_name_without_a_folder() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let bandwidth = of("bandwidth-allocations");
            let allocation = json!({
                "name": "region",
                "allocated_bandwidth": 100,
                "spn_name_list": ["spn"]
            });
            t.respond_shaped(200, r#"{"name": "region"}"#);
            c.update_named(bandwidth, "Remote Networks", &allocation)
                .unwrap();
            t.respond_shaped(201, r#"{"name": "region"}"#);
            c.create(bandwidth, "Remote Networks", &allocation).unwrap();
            let sent = t.shaped_requests();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0].method, Method::Put);
            assert_eq!(sent[1].method, Method::Post);
            for request in &sent {
                assert_eq!(
                    request.url,
                    format!("{API}/config/deployment/v1/bandwidth-allocations")
                );
                assert_eq!(
                    body_text(request),
                    r#"{"allocated_bandwidth":100,"name":"region","spn_name_list":["spn"]}"#
                );
                assert!(!request.retry_safe);
            }
        }

        /// A SaaS tenant restriction is created with a `POST`, updated by
        /// its name with the folder in the body, and deleted by its id
        /// (seen live on 2026-12-24).
        #[test]
        fn a_saas_tenant_restriction_is_updated_by_name_and_deleted_by_id() {
            let t = FakeTransport::default();
            let mut c = client(&t, 200);
            let saas = of("saas-tenant-restrictions");
            let object = json!({"name": "r", "domains": ["example.com"], "id": ID});
            t.respond(200, &token_body("tok-1", 900))
                .respond(201, r#"{"name": "r"}"#)
                .respond(200, r#"{"name": "r"}"#)
                .respond(200, "");
            c.create(saas, "Mid", &object).unwrap();
            c.update_named(saas, "Mid", &object).unwrap();
            c.delete(saas, ID).unwrap();
            let sent = &t.requests()[1..];
            let path = format!("{API}/config/security/v1/saas-tenant-restrictions");
            let seen: Vec<(Method, &str)> =
                sent.iter().map(|r| (r.method, r.url.as_str())).collect();
            assert_eq!(
                seen,
                [
                    (Method::Post, path.as_str()),
                    (Method::Put, path.as_str()),
                    (Method::Delete, format!("{path}/{ID}").as_str()),
                ]
            );
            for request in &sent[..2] {
                assert_eq!(
                    body_text(request),
                    r#"{"domains":["example.com"],"folder":"Mid","name":"r"}"#
                );
                assert!(!request.retry_safe);
            }
        }

        /// A create that answered 2xx was applied, whatever its body: the
        /// report must not say that the tenant has no settings now.
        #[test]
        fn rev72_bug_an_unread_answer_to_the_second_create_is_no_loss() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let settings = json!({"mode": {"transparent": {}}});
            t.respond_shaped(200, "").respond_shaped(201, "");
            let err = c
                .update(of("url-admin-override"), ID, "Mid", &settings)
                .unwrap_err();
            assert_eq!(err.write_outcome(), WriteOutcome::Applied, "{err}");
            assert!(!err.to_string().contains("has none now"), "{err}");
        }

        /// The URL admin override settings are created and deleted by id
        /// and have no update, and the shared infrastructure settings send
        /// only the keys the request takes, the connector blocks under
        /// their hyphenated names (seen live on 2026-12-24).
        #[test]
        fn the_override_settings_are_made_again_and_the_infrastructure_sends_its_own_keys() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let uao = of("url-admin-override");
            let settings = json!({"mode": {"transparent": {}}});
            t.respond_shaped(201, r#"{"id": "x"}"#);
            c.create(uao, "Mid", &settings).unwrap();
            // An update is a delete and a create.
            t.respond_shaped(200, "")
                .respond_shaped(201, r#"{"id": "y"}"#);
            c.update(uao, ID, "Mid", &settings).unwrap();
            t.respond_shaped(200, "").respond_shaped(400, "no");
            let err = c.update(uao, ID, "Mid", &settings).unwrap_err();
            assert_eq!(err.write_outcome(), WriteOutcome::Unknown);
            assert!(err.to_string().contains("the tenant has none now"), "{err}");
            let infra = of("shared-infrastructure-settings");
            let listed = json!({
                "folder": "Shared",
                "infrastructure_subnet": "192.0.2.0/24",
                "infra_bgp_as": "65000",
                "connector_connector_blocks": ["198.51.100.0/24"],
                "connector_application_blocks": [],
                "loopback_ips": ["192.0.2.1"],
                "tunnel_monitor_ip_address": "192.0.2.2",
                "api_key": (crate::snapshot::SECRET_PLACEHOLDER),
                "egress_ip_notification_url": (crate::snapshot::SECRET_PLACEHOLDER)
            });
            t.respond_shaped(200, "{}");
            c.replace(infra, "Shared", &listed).unwrap();
            let mut sent = t.shaped_requests();
            assert_eq!(sent.len(), 6);
            sent.drain(2..5);
            assert_eq!(sent[0].method, Method::Post);
            assert_eq!(
                body_text(&sent[0]),
                r#"{"folder":"Mid","mode":{"transparent":{}}}"#
            );
            assert_eq!(sent[1].method, Method::Delete);
            assert!(sent[1].url.ends_with(&format!("/url-admin-override/{ID}")));
            assert_eq!(sent[2].method, Method::Put);
            assert_eq!(
                sent[2].url,
                format!("{API}/config/deployment/v1/shared-infrastructure-settings")
            );
            assert_eq!(
                body_text(&sent[2]),
                r#"{"connector-application-blocks":[],"connector-connector-blocks":["198.51.100.0/24"],"infra_bgp_as":"65000","infrastructure_subnet":"192.0.2.0/24"}"#
            );
        }

        /// Security review of item 63: `replace` drops the keys a write
        /// does not send before the body is checked, and `folder` is one
        /// of them, so the check that an object's own folder names the
        /// target no longer runs for the shared infrastructure settings.
        /// The settings object of the routing settings is still refused.
        #[test]
        fn rev63_sec_infrastructure_settings_of_another_folder_are_not_sent() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let elsewhere = json!({"folder": "Mobile Users", "accept_route_over_SC": true});
            let control = c.replace(of("bgp-routing"), "Service Connections", &elsewhere);
            assert!(control.is_err(), "the control was sent");
            let settings = json!({
                "folder": "Mobile Users",
                "infrastructure_subnet": "192.0.2.0/24",
                "infra_bgp_as": "65000"
            });
            t.respond_shaped(200, "{}");
            let sent = c.replace(of("shared-infrastructure-settings"), "Shared", &settings);
            assert!(
                sent.is_err(),
                "settings that name another folder were sent: {:?}",
                t.shaped_requests()
                    .iter()
                    .map(body_text)
                    .collect::<Vec<_>>()
            );
            assert!(t.shaped_requests().is_empty());
        }

        /// The mobile user infrastructure settings are updated by name
        /// with the folder in the query and not in the body.
        #[test]
        fn rev60_mut_the_infrastructure_settings_are_put_by_name_with_the_folder_in_the_query() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let entry = json!({
                "id": ID,
                "name": "portal",
                "folder": "Mobile Users",
                "dns_servers": []
            });
            t.respond_shaped(200, r#"{"name": "portal"}"#);
            c.update_named(
                of("mobile-agent-infrastructure-settings"),
                "Mobile Users",
                &entry,
            )
            .unwrap();
            let sent = t.shaped_requests();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].method, Method::Put);
            assert_eq!(
                sent[0].url,
                format!(
                    "{API}/config/mobile-agent/v1/infrastructure-settings?folder=Mobile%20Users"
                )
            );
            assert_eq!(body_text(&sent[0]), r#"{"dns_servers":[],"name":"portal"}"#);
            assert!(!sent[0].retry_safe);
        }

        /// The mobile user locations are one object that is replaced with
        /// the folder in the query; the routing settings take none.
        #[test]
        fn rev60_mut_the_locations_are_replaced_with_the_folder_in_the_query() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let locations = json!({"region": [{"name": "americas", "locations": ["a"]}]});
            t.respond_shaped(200, "{}");
            c.replace(of("mobile-agent-locations"), "Mobile Users", &locations)
                .unwrap();
            let sent = t.shaped_requests();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].method, Method::Put);
            assert_eq!(
                sent[0].url,
                format!("{API}/config/mobile-agent/v1/locations?folder=Mobile%20Users")
            );
            assert_eq!(
                body_text(&sent[0]),
                r#"{"region":[{"locations":["a"],"name":"americas"}]}"#
            );
            assert!(!sent[0].retry_safe);
        }

        /// rev60 security review: since item 60 `replace` puts its `folder`
        /// argument into the query, and `update_named` reaches the
        /// infrastructure settings. Neither checks the folder against the
        /// folders the collection is bound to, so the client would send
        /// the write for any folder name it is handed.
        #[test]
        fn rev60_sec_a_write_with_the_folder_in_the_query_is_refused_outside_the_bound_folder() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            t.respond_shaped(200, "{}");
            let replaced = c.replace(
                of("mobile-agent-locations"),
                "Remote Networks",
                &json!({"region": ["us-east-1"]}),
            );
            t.respond_shaped(200, r#"{"name": "portal.example"}"#);
            let updated = c.update_named(
                of("mobile-agent-infrastructure-settings"),
                "Remote Networks",
                &json!({"name": "portal.example", "dns_servers": []}),
            );
            let sent: Vec<String> = t
                .all_requests()
                .iter()
                .map(|r| format!("{:?} {}", r.method, r.url))
                .collect();
            assert!(sent.is_empty(), "{sent:?}");
            assert!(replaced.is_err() && updated.is_err());
        }

        /// rev60 security review: `no_delete` is checked by `delete_named`
        /// alone. A collection that is addressed by id and marked
        /// `no_delete` would still be deleted by `delete`.
        #[test]
        fn rev60_sec_a_delete_by_id_of_a_collection_that_is_never_deleted_is_refused() {
            static KEPT: Collection =
                collection("kept", "/config/objects/v1/addresses").no_delete("it is kept");
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            t.respond(200, "{}");
            let result = c.delete(&KEPT, "00000000-0000-4000-8000-0000000000a1");
            let sent: Vec<String> = t
                .all_requests()
                .iter()
                .map(|r| format!("{:?} {}", r.method, r.url))
                .collect();
            assert!(sent.is_empty(), "{sent:?}");
            assert_eq!(
                result.unwrap_err().to_string(),
                "request not sent: kept has no delete request"
            );
        }

        #[test]
        fn only_an_empty_array_at_the_named_key_is_left_out_of_a_write() {
            let routing = of("bgp-routing");
            let cases = [
                (json!({"outbound_routes_for_services": []}), "{}"),
                (
                    json!({"outbound_routes_for_services": null}),
                    r#"{"outbound_routes_for_services":null}"#,
                ),
                (
                    json!({"outbound_routes_for_services": {}}),
                    r#"{"outbound_routes_for_services":{}}"#,
                ),
                (
                    json!({"outbound_routes_for_services": ""}),
                    r#"{"outbound_routes_for_services":""}"#,
                ),
                (
                    json!({"outbound_routes_for_services": [[]]}),
                    r#"{"outbound_routes_for_services":[[]]}"#,
                ),
                (
                    json!({"accept_route_over_SC": false}),
                    r#"{"accept_route_over_SC":false}"#,
                ),
                (
                    json!({"other_list": [], "outbound_routes_for_services": []}),
                    r#"{"other_list":[]}"#,
                ),
                (
                    json!({"routing_preference": {"outbound_routes_for_services": []}}),
                    r#"{"routing_preference":{"outbound_routes_for_services":[]}}"#,
                ),
            ];
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            for (object, _) in &cases {
                t.respond_shaped(200, "{}");
                c.replace(routing, "Service Connections", object).unwrap();
            }
            let sent = t.shaped_requests();
            for ((object, want), request) in cases.iter().zip(&sent) {
                assert_eq!(body_text(request), *want, "{object:?}");
            }
            // A value that is no object is left as it is and is no panic.
            let mut text = json!("x");
            routing.drop_refused_empties(&mut text);
            assert_eq!(text, json!("x"));
            // A collection without the field sends its empty lists.
            let mut group = json!({"name": "g", "static": [], "outbound_routes_for_services": []});
            of("address-groups").drop_refused_empties(&mut group);
            assert_eq!(
                group,
                json!({"name": "g", "static": [], "outbound_routes_for_services": []})
            );
        }

        /// A count in place of the settings object says the folder is not
        /// served, as it does in a rule listing, and a paged list is no
        /// settings object at all.
        #[test]
        fn an_object_answer_that_is_a_count_or_a_paged_list_is_not_stored() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let routing = of("bgp-routing");
            t.respond_shaped(200, r#"{"count": 0}"#);
            let err = c
                .list_collection(routing, "Service Connections")
                .unwrap_err();
            assert!(
                matches!(err, ClientError::FolderUnavailable { status: 200, .. }),
                "{err:?}"
            );
            for envelope in [
                r#"{"data": [], "limit": 200, "offset": 0, "total": 0}"#,
                r#"{"data": [{"accept_route_over_SC": true}], "total": 1}"#,
                r#"{"data": [], "offset": 0}"#,
            ] {
                t.respond_shaped(200, envelope);
                assert_eq!(
                    invalid(c.list_collection(routing, "Service Connections")),
                    "the response is a paged list and not one object",
                    "{envelope}"
                );
            }
            // A settings object may hold a count or a `data` key of its own.
            for kept in [
                r#"{"count": 2, "enabled": true}"#,
                r#"{"count": "two"}"#,
                r#"{"data": {"x": 1}, "total": 1}"#,
                r#"{"data": []}"#,
            ] {
                t.respond_shaped(200, kept);
                let items = c.list_collection(routing, "Service Connections").unwrap();
                assert_eq!(items.len(), 1, "{kept}");
            }
        }

        /// An update or a delete by id names the object in the path alone,
        /// also where a create carries the folder in the query (the spec
        /// lists only the id for both).
        #[test]
        fn a_write_by_id_carries_no_folder_where_a_create_has_it_in_the_query() {
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let profile = json!({"id": ID, "name": "a", "folder": "Mobile Users", "x": 1});
            t.respond_shaped(200, r#"{"id": "1", "name": "a"}"#);
            c.update(of("forwarding-profiles"), ID, "Mobile Users", &profile)
                .unwrap();
            t.respond_shaped(200, "{}");
            c.delete(of("forwarding-profiles"), ID).unwrap();
            let sent = t.shaped_requests();
            let url = format!("{API}/config/mobile-agent/v1/forwarding-profiles/{ID}");
            assert_eq!(sent[0].method, Method::Put);
            assert_eq!(sent[0].url, url);
            assert_eq!(body_text(&sent[0]), r#"{"name":"a","x":1}"#);
            assert_eq!(sent[1].method, Method::Delete);
            assert_eq!(sent[1].url, url);
            assert!(sent[1].body.is_empty());
        }

        /// A request that names its object by name needs a name that is
        /// more than whitespace, and a folder.
        #[test]
        fn a_write_by_name_needs_a_name_and_a_folder() {
            let t = FakeTransport::default();
            let mut c = client(&t, 200);
            let profiles = of("tunnel-profiles");
            let no_name = "request not sent: the object name is empty";
            for name in ["", " ", "\t\n"] {
                let err = c.delete_named(profiles, "Mobile Users", name).unwrap_err();
                assert_eq!(err.to_string(), no_name);
                let object = json!({"name": name, "os": ["any"]});
                let err = c
                    .update_named(profiles, "Mobile Users", &object)
                    .unwrap_err();
                assert_eq!(err.to_string(), no_name);
                let err = c.create(profiles, "Mobile Users", &object).unwrap_err();
                assert_eq!(err.to_string(), no_name);
            }
            let err = c
                .create(profiles, "Mobile Users", &json!({"os": ["any"]}))
                .unwrap_err();
            assert_eq!(err.to_string(), no_name);
            let err = c.delete_named(profiles, "", "a").unwrap_err();
            assert_eq!(
                err.to_string(),
                "request not sent: the folder name is empty"
            );
            // A collection that is never written is refused whatever its
            // address.
            let never = Collection {
                writes: Writes::Never("it is a test"),
                ..mobile_agent("things", "/config/mobile-agent/v1/things").by_name()
            };
            let err = c.delete_named(&never, "Mobile Users", "a").unwrap_err();
            assert_eq!(
                err.to_string(),
                "request not sent: things is a collection scmuggler never writes"
            );
            assert!(t.all_requests().is_empty(), "not even a token request");
        }

        /// The client sends no request the API does not have for a
        /// collection, and none to a collection that is never written.
        #[test]
        fn a_request_the_collection_does_not_have_is_refused_before_anything_is_sent() {
            let t = FakeTransport::default();
            let mut c = client(&t, 200);
            let o = json!({"name": "a"});
            let refused: Vec<(Result<(), ClientError>, &str)> = vec![
                (
                    c.create(of("bgp-routing"), "Service Connections", &o)
                        .map(|_| ()),
                    "bgp-routing has no create request",
                ),
                (
                    c.delete(of("bgp-routing"), ID),
                    "bgp-routing has no delete by id request",
                ),
                (
                    c.update(of("bgp-routing"), ID, "Service Connections", &o)
                        .map(|_| ()),
                    "bgp-routing has no update by id request",
                ),
                (
                    c.update(of("tunnel-profiles"), ID, "Mobile Users", &o)
                        .map(|_| ()),
                    "tunnel-profiles has no update by id request",
                ),
                (
                    c.delete(of("agent-profiles"), ID),
                    "agent-profiles has no delete by id request",
                ),
                (
                    c.update_named(of("addresses"), "Shared", &o).map(|_| ()),
                    "addresses has no update by name request",
                ),
                (
                    c.delete_named(of("addresses"), "Shared", "a"),
                    "addresses has no delete by name request",
                ),
                (
                    c.replace(of("addresses"), "Shared", &o).map(|_| ()),
                    "addresses has no replace request",
                ),
                (
                    c.replace(of("agent-profiles"), "Mobile Users", &o)
                        .map(|_| ()),
                    "agent-profiles has no replace request",
                ),
                (
                    c.update_named(of("tunnel-profiles"), "Mobile Users", &json!({"os": []}))
                        .map(|_| ()),
                    "the object name is empty",
                ),
                (
                    c.delete_named(of("agent-profiles"), "Mobile Users", ""),
                    "the object name is empty",
                ),
            ];
            for (result, why) in refused {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    format!("request not sent: {why}")
                );
            }
            // What is only updated has no create and no delete.
            let infra = of("mobile-agent-infrastructure-settings");
            let err = c.create(infra, "Mobile Users", &o).unwrap_err();
            assert!(err.to_string().ends_with("has no create request"), "{err}");
            let err = c.delete_named(infra, "Mobile Users", "a").unwrap_err();
            assert!(err.to_string().ends_with("has no delete request"), "{err}");
            assert!(t.all_requests().is_empty(), "not even a token request");
        }

        #[test]
        fn a_write_with_a_secret_is_refused_in_every_shape() {
            let t = FakeTransport::default();
            let mut c = client(&t, 200);
            let network = json!({"name": "a", "protocol": {"bgp": {"secret": "typed by hand"}}});
            let profile = json!({"name": "a", "agent_ui": {"passcode": null}});
            let hook = json!({"egress_ip_notification_url": {"url": "typed by hand"}});
            for refused in [
                c.create(of("remote-networks"), "Remote Networks", &network)
                    .map(|_| ()),
                c.update(of("remote-networks"), ID, "Remote Networks", &network)
                    .map(|_| ()),
                c.create(of("agent-profiles"), "Mobile Users", &profile)
                    .map(|_| ()),
                Err(ClientError::BadArgument(
                    write_refusal(
                        &Collection {
                            writes: Writes::Allowed,
                            ..collection("things", "")
                                .secrets(of("shared-infrastructure-settings").secrets)
                        },
                        "Shared",
                        &hook,
                    )
                    .expect("refused"),
                )),
            ] {
                let text = refused.unwrap_err().to_string();
                assert!(text.contains("secret field"), "{text}");
                assert!(!text.contains("typed by hand"), "{text}");
            }
            assert!(t.all_requests().is_empty());
        }

        /// None of the three requests is repeated, by the client or by the
        /// retry layer, and a 5xx leaves the outcome unknown.
        #[test]
        fn a_write_by_name_or_of_the_whole_object_is_sent_once() {
            let profile = json!({"name": "a", "os": ["any"]});
            let routing = json!({"accept_route_over_SC": true});
            type Send<'a> = &'a dyn Fn(&mut ScmClient) -> Result<(), ClientError>;
            let sends: [Send; 3] = [
                &|c| {
                    c.update_named(of("tunnel-profiles"), "Mobile Users", &profile)
                        .map(|_| ())
                },
                &|c| c.delete_named(of("tunnel-profiles"), "Mobile Users", "a"),
                &|c| {
                    c.replace(of("bgp-routing"), "Service Connections", &routing)
                        .map(|_| ())
                },
            ];
            for send in sends {
                let t = FakeTransport::default();
                t.respond(200, &token_body("tok-1", 900));
                t.respond_shaped(503, "busy");
                let retrying = crate::retry::RetryTransport::new(t.clone());
                let mut c = ScmClient::new(Box::new(retrying), authenticator(&FakeClock::new()));
                let err = send(&mut c).unwrap_err();
                assert_eq!(err.write_outcome(), WriteOutcome::Unknown, "{err}");
                assert_eq!(t.shaped_requests().len(), 1, "sent once");

                let t = FakeTransport::default();
                t.respond(200, &token_body("tok-1", 900));
                t.fail_shaped("connection reset");
                let retrying = crate::retry::RetryTransport::new(t.clone());
                let mut c = ScmClient::new(Box::new(retrying), authenticator(&FakeClock::new()));
                let err = send(&mut c).unwrap_err();
                assert_eq!(err.write_outcome(), WriteOutcome::Unknown, "{err}");
                assert_eq!(t.shaped_requests().len(), 1, "sent once");
            }
        }

        /// What the two requests refuse, before anything is sent, a token
        /// request included: a collection of another address, one that is
        /// never written, an empty folder name, and a stored secret in a
        /// run that works without them.
        #[test]
        fn rev61_mut_a_write_by_folder_is_refused_before_anything_is_sent() {
            let t = FakeTransport::default();
            let mut c = client(&t, 200);
            let o = json!({"x": 1});
            let stored = format!("-AQ=={}", "A".repeat(40));
            let secret = json!({"azure_advanced_metrics": {"instrumentation_key": stored}});
            let refused = [
                (
                    c.put_in_folder(of("addresses"), "Shared", &o),
                    "addresses has no update by folder request",
                ),
                (
                    c.put_in_folder(of("bgp-routing"), "Service Connections", &o),
                    "bgp-routing has no update by folder request",
                ),
                (
                    c.put_in_folder(of("saas-tenant-restrictions"), "Shared", &o),
                    "saas-tenant-restrictions has no update by folder request",
                ),
                (
                    c.delete_in_folder(of("url-admin-override"), "Shared"),
                    "url-admin-override has no delete by folder request",
                ),
                (
                    c.delete_in_folder(of("addresses"), "Shared"),
                    "addresses has no delete by folder request",
                ),
                (
                    c.delete_in_folder(of("agent-profiles"), "Mobile Users"),
                    "agent-profiles has no delete by folder request",
                ),
                (
                    c.delete_in_folder(of("saas-tenant-restrictions"), "Shared"),
                    "saas-tenant-restrictions has no delete by folder request",
                ),
                (
                    c.delete_in_folder(of("autoscale"), ""),
                    "the folder name is empty",
                ),
                (
                    c.delete_in_folder(of("ssl-decryption-settings"), " \t"),
                    "the folder name is empty",
                ),
                (
                    c.put_in_folder(of("autoscale"), "Mid", &secret),
                    "the object has a stored secret, which is sent only for a snapshot that \
                     holds secrets",
                ),
            ];
            for (result, why) in refused {
                let err = result.unwrap_err();
                assert_eq!(err.to_string(), format!("request not sent: {why}"));
                assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            }
            assert!(t.all_requests().is_empty(), "not even a token request");
        }

        /// The settings a folder names: the `PUT` goes to the collection
        /// path with the folder in the body and no query, and the `DELETE`
        /// to the same path with the folder in the query and no body.
        #[test]
        fn an_agent_profile_is_sent_without_what_the_api_lists_and_refuses() {
            // Seen live on 2026-12-25: a `PUT` of a listed agent profile
            // is refused for `os: [any]` and for every app setting but
            // `connect-method` and `tunnel-mtu`; a body without them is
            // taken, and the other app settings are then the server's
            // defaults. So a create leaves them out and no update is sent.
            let profiles = of("agent-profiles");
            let mut body = json!({
                "name": "p", "os": ["any"], "source_user": ["any"],
                "gp_app_config": {"config": [
                    {"name": "connect-method", "value": ["user-logon"]},
                    {"name": "uninstall", "value": ["allowed"]},
                    {"name": "tunnel-mtu", "value": ["1400"]},
                ]},
            });
            profiles.drop_refused_empties(&mut body);
            assert_eq!(
                body,
                json!({
                    "name": "p", "source_user": ["any"],
                    "gp_app_config": {"config": [
                        {"name": "connect-method", "value": ["user-logon"]},
                        {"name": "tunnel-mtu", "value": ["1400"]},
                    ]},
                })
            );
            // Another value of `os` is sent.
            let mut named = json!({"name": "p", "os": ["Windows"]});
            profiles.drop_refused_empties(&mut named);
            assert_eq!(named["os"], json!(["Windows"]));
            let mut two = json!({"name": "p", "os": ["any", "Mac"]});
            profiles.drop_refused_empties(&mut two);
            assert_eq!(two["os"], json!(["any", "Mac"]));
            // No other collection has either rule.
            let with: Vec<&str> = all_collections()
                .filter(|c| !c.unsent_words.is_empty() || c.sent_entries.is_some())
                .map(|c| c.name)
                .collect();
            assert_eq!(with, ["agent-profiles"]);
            // An update is refused before anything is sent.
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let err = c
                .update_named(profiles, "Mobile Users", &json!({"name": "p"}))
                .unwrap_err();
            assert!(matches!(err, ClientError::BadArgument(_)), "{err}");
            assert!(t.shaped_requests().is_empty());
        }

        #[test]
        fn settings_a_folder_only_seems_to_hold_are_created_when_the_put_finds_none() {
            // Seen live on 2026-12-25: a tenant lists decryption settings
            // for `Prisma Access` with that folder's name although nobody
            // made them, and the `PUT` then answers HTTP 404 `No object to
            // edit`. The settings are created with a `POST` of that body.
            let t = FakeTransport::default();
            let mut c = shaped_client(&t);
            let settings = json!({"id": ID, "x": 1});
            t.respond_shaped(
                404,
                r#"{"_errors":[{"code":"PRISMA_ACCESS_API_I00013","message":"No object to edit"}]}"#,
            );
            t.respond_shaped(201, r#"{"folder": "Prisma Access", "x": 1}"#);
            c.put_in_folder(of("ssl-decryption-settings"), "Prisma Access", &settings)
                .unwrap();
            let sent = t.shaped_requests();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0].method, Method::Put);
            assert_eq!(sent[1].method, Method::Post);
            assert_eq!(sent[1].url, sent[0].url);
            assert_eq!(body_text(&sent[1]), body_text(&sent[0]));
            assert!(!sent[1].retry_safe);
            // Any other refusal is the refusal it was, and nothing follows.
            t.respond_shaped(400, "{}");
            assert!(matches!(
                c.put_in_folder(of("ssl-decryption-settings"), "Prisma Access", &settings),
                Err(ClientError::Status { status: 400, .. })
            ));
            assert_eq!(t.shaped_requests().len(), 3);
            // A refused create after the 404 is reported as that create.
            t.respond_shaped(404, "{}");
            t.respond_shaped(400, "{}");
            let err = c
                .put_in_folder(of("ssl-decryption-settings"), "Prisma Access", &settings)
                .unwrap_err();
            assert!(err.to_string().starts_with("POST "), "{err}");
        }

        #[test]
        fn rev61_mut_the_settings_of_a_folder_are_put_and_deleted_by_the_folder() {
            for (name, path) in [
                (
                    "ssl-decryption-settings",
                    "/config/security/v1/ssl-decryption-settings",
                ),
                ("autoscale", "/config/device/v1/autoscale"),
            ] {
                let t = FakeTransport::default();
                let mut c = shaped_client(&t);
                let settings = json!({"id": ID, "x": 1});
                t.respond_shaped(200, r#"{"status": "ok"}"#);
                c.put_in_folder(of(name), "Prisma Access", &settings)
                    .unwrap();
                t.respond_shaped(200, "{}");
                c.delete_in_folder(of(name), "Prisma Access").unwrap();
                let sent = t.shaped_requests();
                assert_eq!(sent.len(), 2, "{name}");
                assert_eq!(sent[0].method, Method::Put);
                assert_eq!(sent[0].url, format!("{API}{path}"));
                assert_eq!(body_text(&sent[0]), r#"{"folder":"Prisma Access","x":1}"#);
                assert!(!sent[0].retry_safe && !sent[1].retry_safe, "{name}");
                assert_eq!(sent[1].method, Method::Delete);
                assert_eq!(sent[1].url, format!("{API}{path}?folder=Prisma%20Access"));
                assert!(sent[1].body.is_empty());
            }
        }
    }

    mod item_20 {
        use super::*;
        use crate::scope;

        const UUID_A: &str = "00000000-0000-4000-8000-0000000000a1";
        const UUID_B: &str = "00000000-0000-4000-8000-0000000000b2";

        /// The listings of a snippet go through the prefetch workers like
        /// the listings of a folder, with `snippet` in place of `folder`.
        #[test]
        fn the_listings_of_a_snippet_are_fetched_ahead_and_used_once() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            let (mut c, workers) = client_with_workers(&t, 2);
            let listings = [
                (of("tags"), Container::Snippet("example snippet")),
                (of("security-rules"), Container::Snippet("example snippet")),
                (of("update-schedule"), Container::Snippet("example snippet")),
            ];
            c.prefetch_in(&listings).unwrap();
            let mut urls: Vec<String> = workers
                .seen
                .lock()
                .unwrap()
                .iter()
                .map(|(u, _)| u.clone())
                .collect();
            urls.sort();
            assert_eq!(
                urls,
                [
                    format!("{API}/config/device/v1/update-schedule?snippet=example%20snippet"),
                    format!(
                        "{API}/config/objects/v1/tags?snippet=example%20snippet&limit=2&offset=0"
                    ),
                    format!(
                        "{API}/config/security/v1/security-rules?snippet=example%20snippet&\
                         position=pre&limit=2&offset=0"
                    ),
                ]
            );
            t.respond_snippet("tags", 200, &page_with_total(&["later"], 3));
            let tags = c
                .list_in(of("tags"), Container::Snippet("example snippet"))
                .unwrap();
            assert_eq!(names(&tags), ["ahead-1", "ahead-2", "later"]);
            assert_eq!(
                t.requests().len() + t.snippet_requests().len(),
                2,
                "the token and page two"
            );
        }

        /// Mutation review of item 51: once a stop was asked for, the reads
        /// by id of a listing are not handed to the worker threads: no
        /// worker transport is made and no token is asked for, and the
        /// first read in order is refused.
        #[test]
        fn rev51_mut_no_worker_is_started_for_details_once_a_stop_was_asked_for() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use std::sync::Arc;
            let folders = scope::SETUP.collection(scope::SETUP_FOLDERS).unwrap();
            let t = FakeTransport::default();
            let made = Arc::new(AtomicUsize::new(0));
            let counter = made.clone();
            let stop = crate::interrupt::Interrupt::new();
            let mut c = client(&t, 200)
                .with_workers(
                    Box::new(move || {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Ok(Box::new(Workers::default()) as Box<dyn Transport>)
                    }),
                    2,
                )
                .with_interrupt(stop.clone());
            stop.request();
            let mut items = vec![
                json!({"id": UUID_A, "name": "A", "parent": ""}),
                json!({"id": UUID_B, "name": "B", "parent": "A"}),
            ];
            let err = c
                .tenant_details(&scope::SETUP, folders, &mut items)
                .unwrap_err();
            assert!(matches!(err, ClientError::Interrupted { .. }), "{err:?}");
            assert_eq!(made.load(Ordering::SeqCst), 0);
            assert!(t.all_requests().is_empty());
        }

        #[test]
        fn a_bare_list_of_a_snippet_is_asked_without_paging() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond_snippet(
                "update-schedule",
                200,
                r#"[{"snippet": "s", "update_schedule": {}}]"#,
            );
            let items = client(&t, 200)
                .list_in(of("update-schedule"), Container::Snippet("s"))
                .unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(
                t.snippet_requests()[0].url,
                format!("{API}/config/device/v1/update-schedule?snippet=s")
            );
        }

        /// A count in place of a snippet's objects, and the refusal body,
        /// say that the snippet is not available, whatever the collection.
        #[test]
        fn a_snippet_the_api_does_not_know_is_unavailable_for_an_object_collection_too() {
            let missing = api_fixture("error-snippet-missing.json");
            let count = api_fixture("rules-count-only.json");
            for (status, body) in [(400, missing), (200, count)] {
                let t = FakeTransport::default();
                t.respond(200, &token_body("tok-1", 900));
                t.respond_snippet("tags", status, &body);
                let err = client(&t, 200)
                    .list_in(of("tags"), Container::Snippet("example-unused"))
                    .unwrap_err();
                assert!(
                    matches!(err, ClientError::SnippetUnavailable { status: s, .. } if s == status),
                    "{err:?}"
                );
            }
        }

        #[test]
        fn create_and_update_in_a_snippet_carry_the_snippet_in_the_body() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(201, r#"{"id": "x", "name": "t"}"#);
            t.respond(201, r#"{"id": "x", "name": "r"}"#);
            t.respond(200, r#"{"id": "x", "name": "t"}"#);
            let mut c = client(&t, 200);
            let tag = json!({"id": "old", "name": "t", "snippet": "mine", "color": "Red"});
            c.create_in(of("tags"), Container::Snippet("mine"), &tag)
                .unwrap();
            let rule = json!({"name": "r", "action": "allow"});
            c.create_in(of("security-rules"), Container::Snippet("mine"), &rule)
                .unwrap();
            c.update_in(of("tags"), UUID_A, Container::Snippet("mine"), &tag)
                .unwrap();
            let requests = t.requests();
            let sent: Vec<(Method, String, &str)> = requests[1..]
                .iter()
                .map(|r| (r.method, r.url.replace(API, ""), body_text(r)))
                .collect();
            assert_eq!(
                sent,
                [
                    (
                        Method::Post,
                        "/config/objects/v1/tags".to_string(),
                        r#"{"color":"Red","name":"t","snippet":"mine"}"#
                    ),
                    (
                        Method::Post,
                        "/config/security/v1/security-rules?position=pre".to_string(),
                        r#"{"action":"allow","name":"r","snippet":"mine"}"#
                    ),
                    (
                        Method::Put,
                        format!("/config/objects/v1/tags/{UUID_A}"),
                        r#"{"color":"Red","name":"t","snippet":"mine"}"#
                    ),
                ]
            );
            assert!(t.requests()[1..].iter().all(|r| !r.retry_safe));
        }

        /// What cannot be written into a snippet is refused before a token
        /// is asked for.
        #[test]
        fn a_write_into_a_snippet_that_the_registry_forbids_sends_nothing() {
            let t = FakeTransport::default();
            let mut c = client(&t, 200);
            let cases: [(&str, Value, &str); 7] = [
                (
                    "tags",
                    json!({"name": "t", "folder": "Shared"}),
                    "defined in a folder",
                ),
                (
                    "tags",
                    json!({"name": "t", "device": "d"}),
                    "defined in a folder",
                ),
                (
                    "tags",
                    json!({"name": "t", "snippet": "other"}),
                    "does not name the target snippet",
                ),
                (
                    "tags",
                    json!({"name": "t", "snippet": 7}),
                    "does not name the target snippet",
                ),
                (
                    "remote-networks",
                    json!({"name": "n"}),
                    "no write request for a snippet",
                ),
                (
                    "security-rules-post",
                    json!({"name": "r"}),
                    "no write request for a snippet",
                ),
                (
                    "saas-tenant-restrictions",
                    json!({"name": "c"}),
                    "no write request for a snippet",
                ),
            ];
            for (collection, object, needle) in cases {
                let c_ = of(collection);
                let err = c
                    .create_in(c_, Container::Snippet("mine"), &object)
                    .unwrap_err();
                assert!(
                    matches!(&err, ClientError::BadArgument(m) if m.contains(needle)),
                    "{collection}: {err}"
                );
                assert!(write_refusal_in(c_, Container::Snippet("mine"), &object).is_some());
            }
            let secret = json!({"name": "p", "bind_password": "x"});
            let ldap = of("ldap-server-profiles");
            assert!(c
                .create_in(ldap, Container::Snippet("mine"), &secret)
                .is_err());
            assert!(c
                .create_in(of("tags"), Container::Snippet(""), &json!({"name": "t"}))
                .is_err());
            assert!(t.all_requests().is_empty());
        }

        #[test]
        fn the_collections_a_snippet_holds_are_the_unbound_ones_and_the_pre_rulebases() {
            for c in all_collections() {
                let expected = c.bound_to.is_empty()
                    && c.rulebase() != Some(Rulebase::Post)
                    && !ON_REQUEST_PATHS.iter().any(|o| o.name == c.name);
                assert_eq!(c.in_snippets(), expected, "{}", c.name);
                // A write into a snippet puts the snippet in the body.
                if c.in_snippets() {
                    assert_eq!(c.folder_in, FolderIn::Body, "{}", c.name);
                    assert_ne!(c.answer, Answer::Object, "{}", c.name);
                }
            }
            let held = snippet_collections(&default_collections().collect::<Vec<_>>());
            assert_eq!(held.len(), 128);
            assert_eq!(held.iter().filter(|c| c.ordered).count(), 10);
        }

        /// The setup API pages like a config collection, with the checks of
        /// `list_all`.
        #[test]
        fn a_setup_listing_is_paged_by_total_and_fails_on_a_short_one() {
            let snippets = scope::SETUP.collection(scope::SETUP_SNIPPETS).unwrap();
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond_setup(200, &page_with_total(&["a", "b"], 3));
            t.respond_setup(200, &page_with_total(&["c"], 3));
            let mut c = client(&t, 200);
            c.tenant_page_size = Some(2);
            let items = c.list_tenant(&scope::SETUP, snippets).unwrap();
            assert_eq!(names(&items), ["a", "b", "c"]);
            let urls: Vec<String> = t.setup_requests().into_iter().map(|r| r.url).collect();
            assert_eq!(
                urls,
                [
                    format!("{API}/config/setup/v1/snippets?limit=2&offset=0"),
                    format!("{API}/config/setup/v1/snippets?limit=2&offset=2"),
                ]
            );

            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond_setup(200, &page_with_total(&["a"], 3));
            t.respond_setup(200, &page_with_total(&[], 3));
            let err = client(&t, 200)
                .list_tenant(&scope::SETUP, snippets)
                .unwrap_err();
            assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");

            // A 403 is a failure here, not a product the tenant lacks.
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond_setup(403, "{}");
            let err = client(&t, 200)
                .list_tenant(&scope::SETUP, snippets)
                .unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: 403, .. }),
                "{err:?}"
            );
        }

        #[test]
        fn the_details_of_a_folder_add_what_the_listing_left_out() {
            let folders = scope::SETUP.collection(scope::SETUP_FOLDERS).unwrap();
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond_setup(
                200,
                &json!({"id": UUID_A, "name": "from-detail", "description": "d", "labels": []})
                    .to_string(),
            );
            let mut items = vec![
                json!({"id": UUID_A, "name": "A", "parent": ""}),
                json!({"id": "not a uuid", "name": "B", "parent": "A"}),
                json!({"name": "C", "parent": "A"}),
            ];
            client(&t, 200)
                .tenant_details(&scope::SETUP, folders, &mut items)
                .unwrap();
            assert_eq!(
                items[0],
                json!({"id": UUID_A, "name": "A", "parent": "", "description": "d", "labels": []}),
                "a field the listing gave is kept"
            );
            assert_eq!(items[1].get("description"), None);
            let urls: Vec<String> = t.setup_requests().into_iter().map(|r| r.url).collect();
            assert_eq!(urls, [format!("{API}/config/setup/v1/folders/{UUID_A}")]);
        }

        /// The answer by id also describes the devices of a folder. Only
        /// the fields the registry names are taken from it.
        #[test]
        fn the_details_of_a_folder_take_only_the_allowlisted_keys() {
            let folders = scope::SETUP.collection(scope::SETUP_FOLDERS).unwrap();
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond_setup(
                200,
                &json!({"id": UUID_A, "name": "A", "description": "d", "labels": ["l"],
                        "snippets": ["s"], "children": ["000000000000001"],
                        "serial_number": "000000000000001", "model": "m",
                        "devices": ["000000000000001"],
                        "last_update": "2026-12-13T00:00:00Z"})
                .to_string(),
            );
            let mut items =
                vec![json!({"id": UUID_A, "name": "A", "parent": "P", "type": "container"})];
            client(&t, 200)
                .tenant_details(&scope::SETUP, folders, &mut items)
                .unwrap();
            assert_eq!(
                items[0],
                json!({"id": UUID_A, "name": "A", "parent": "P", "type": "container",
                       "description": "d", "labels": ["l"], "snippets": ["s"]})
            );
            assert_eq!(
                folders.canonicalize(items),
                [
                    json!({"name": "A", "parent": "P", "type": "container", "description": "d",
                        "labels": ["l"], "snippets": ["s"]})
                ]
            );
        }

        /// No folder, snippet, or label is ever deleted. The client refuses
        /// the request itself, before a token is asked for.
        #[test]
        fn a_delete_in_the_setup_api_is_refused_before_anything_is_sent() {
            for c in scope::SETUP.collections {
                assert!(!c.deletes && c.delete_path.is_empty(), "{}", c.name);
                let t = FakeTransport::default();
                let err = client(&t, 200)
                    .tenant_delete(&scope::SETUP, c, UUID_A, "a")
                    .unwrap_err();
                assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
                assert!(t.all_requests().is_empty(), "{}", c.name);
            }
        }

        /// The snippets that hold the predefined objects are never written
        /// to, whatever the planner asks.
        #[test]
        fn a_write_into_a_predefined_snippet_is_refused_before_anything_is_sent() {
            let tag = json!({"name": "t", "color": "Red"});
            for snippet in ["predefined-snippet", "predefined"] {
                let to = Container::Snippet(snippet);
                assert_eq!(
                    write_refusal_in(of("tags"), to, &tag).as_deref(),
                    Some("the snippet holds predefined objects, which are never written")
                );
                let t = FakeTransport::default();
                let mut c = client(&t, 200);
                let created = c.create_in(of("tags"), to, &tag).unwrap_err();
                let updated = c.update_in(of("tags"), UUID_A, to, &tag).unwrap_err();
                for err in [created, updated] {
                    assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                }
                assert!(t.all_requests().is_empty(), "{snippet}");
            }
            assert_eq!(
                write_refusal_in(of("tags"), Container::Snippet("mine"), &tag),
                None
            );
        }

        #[test]
        fn setup_writes_go_to_the_collection_path_and_are_sent_once() {
            let folders = scope::SETUP.collection(scope::SETUP_FOLDERS).unwrap();
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond_setup(201, r#"{"id": "x"}"#);
            t.respond_setup(200, r#"{"id": "x"}"#);
            t.respond_setup(503, "busy");
            let mut c = client(&t, 200);
            let body = json!({"name": "New", "parent": "All"});
            c.tenant_create(&scope::SETUP, folders, &body).unwrap();
            c.tenant_update(&scope::SETUP, folders, UUID_B, "b", &body)
                .unwrap();
            let err = c.tenant_create(&scope::SETUP, folders, &body).unwrap_err();
            assert_eq!(err.write_outcome(), WriteOutcome::Unknown);
            let sent: Vec<(Method, String)> = t
                .setup_requests()
                .iter()
                .map(|r| (r.method, r.url.replace(API, "")))
                .collect();
            assert_eq!(
                sent,
                [
                    (Method::Post, "/config/setup/v1/folders".to_string()),
                    (Method::Put, format!("/config/setup/v1/folders/{UUID_B}")),
                    (Method::Post, "/config/setup/v1/folders".to_string()),
                ]
            );
            assert!(t.setup_requests().iter().all(|r| !r.retry_safe));
            assert!(c
                .tenant_update(&scope::SETUP, folders, "no-uuid", "b", &body)
                .is_err());
        }

        #[test]
        fn a_setup_listing_asks_for_200_items_and_leaves_the_page_size_as_it_was() {
            let labels = scope::SETUP.collection("labels").unwrap();
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &page(&[]));
            let mut c = client(&t, 7);
            c.list_tenant(&scope::SETUP, labels).unwrap();
            c.list_all("/config/objects/v1/tags", "Shared", &[])
                .unwrap();
            let urls: Vec<String> = t.all_requests().into_iter().map(|r| r.url).collect();
            assert_eq!(
                urls[1..],
                [
                    format!("{API}/config/setup/v1/labels?limit=200&offset=0"),
                    format!("{API}/config/objects/v1/tags?folder=Shared&limit=7&offset=0"),
                ]
            );
        }

        /// The setup fixtures through the client: the listings page like
        /// any config listing, the lock rules read the snippet types, and
        /// the answer by id of a folder gives up only its config keys.
        #[test]
        fn the_setup_fixtures_are_listed_and_the_folder_detail_keeps_only_config() {
            let labels = scope::SETUP.collection("labels").unwrap();
            let snippets = scope::SETUP.collection(scope::SETUP_SNIPPETS).unwrap();
            let folders = scope::SETUP.collection(scope::SETUP_FOLDERS).unwrap();
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond_setup(200, &api_fixture("setup-labels.json"));
            t.respond_setup(200, &api_fixture("setup-snippets.json"));
            t.respond_setup(200, &api_fixture("setup-folder.json"));
            let mut c = client(&t, 200);
            let listed = c.list_tenant(&scope::SETUP, labels).unwrap();
            assert_eq!(
                labels.canonicalize(listed),
                [json!({"name": "example-label", "description": "An example label"})]
            );
            let listed = c.list_tenant(&scope::SETUP, snippets).unwrap();
            let locks: Vec<(&str, bool)> = listed
                .iter()
                .map(|v| (snippets.name_of(v).unwrap(), snippets.is_locked(v)))
                .collect();
            assert_eq!(
                locks,
                [
                    ("example-snippet", false),
                    ("example-predefined", true),
                    ("example-readonly", true),
                    ("predefined-snippet", true),
                ]
            );
            let mut branch: Vec<Value> = json::parse(&api_fixture("folders.json")).unwrap()["data"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["name"] == "example-branch")
                .cloned()
                .collect();
            c.tenant_details(&scope::SETUP, folders, &mut branch)
                .unwrap();
            assert_eq!(
                folders.canonicalize(branch),
                [
                    json!({"name": "example-branch", "parent": "example-firewalls",
                        "type": "container", "description": "An example branch folder",
                        "labels": ["example-label"], "snippets": ["example-snippet"]})
                ]
            );
        }
    }

    /// The product APIs of item 26: their list shapes, the statuses that
    /// mean a tenant does not have the product, and the write requests.
    mod item_26 {
        use super::*;
        use crate::scope::{fixtures, DLP, IAM, IOT, LOG_FORWARDING, POSTURE};

        fn of(api: &'static TenantApi, name: &str) -> &'static TenantCollection {
            api.collection(name).unwrap()
        }

        fn product_client(t: &FakeTransport, page_size: usize) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            let mut c = client(t, 200).with_region(Some("americas".to_string()));
            c.tenant_page_size = Some(page_size);
            c
        }

        fn urls(t: &FakeTransport, api: &str) -> Vec<String> {
            t.api_requests(api)
                .iter()
                .map(|r| format!("{} {}", r.method, r.url))
                .collect()
        }

        fn body_of(r: &Request) -> Value {
            crate::json::parse_bytes(&r.body).unwrap()
        }

        fn spring(ids: &[&str], page: usize, total: usize) -> String {
            let items: Vec<Value> = ids
                .iter()
                .map(|id| json!({"id": (*id), "name": (format!("n{id}")), "type": "custom"}))
                .collect();
            json!({"content": items, "number": page, "total_elements": total}).to_string()
        }

        #[test]
        fn every_fixture_lists_through_its_paging() {
            let t = FakeTransport::default();
            fixtures::queue_all(&t);
            let mut c = product_client(&t, 100);
            for (name, found, body) in fixtures::listings() {
                let api = scope::api(name).unwrap();
                let coll = api.collection(found).unwrap();
                let parent = coll.within.map(|_| "7");
                let items = c.list_tenant_in(api, coll, parent).unwrap();
                let empty = body.contains("\"data\": []");
                assert!(empty || !items.is_empty(), "{}/{}", api.name, coll.name);
            }
        }

        #[test]
        fn a_spring_page_is_read_page_by_page_until_the_total() {
            let t = FakeTransport::default();
            t.respond_api("dlp", 200, &spring(&["1", "2"], 0, 3))
                .respond_api("dlp", 200, &spring(&["3"], 1, 3));
            let items = product_client(&t, 2)
                .list_tenant(&DLP, of(&DLP, "data-patterns"))
                .unwrap();
            assert_eq!(items.len(), 3);
            assert_eq!(
                urls(&t, "dlp"),
                [
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/data-patterns?page=0&size=2&sort=id%2Casc",
                    "GET https://api.dlp.paloaltonetworks.com/v2/api/data-patterns?page=1&size=2&sort=id%2Casc",
                ]
            );
            let t = FakeTransport::default();
            t.respond_api("dlp", 200, &spring(&["1"], 0, 1));
            product_client(&t, 2)
                .list_tenant(&DLP, of(&DLP, "dictionaries"))
                .unwrap();
            assert_eq!(
                urls(&t, "dlp"),
                ["GET https://api.dlp.paloaltonetworks.com/v2/api/dictionaries?keywords=true&page=0&size=2&sort=id%2Casc"]
            );
        }

        #[test]
        fn a_spring_listing_that_does_not_add_up_is_an_error() {
            let cases: [(&[String], &str); 5] = [
                (
                    &[spring(&["1", "2"], 0, 3), spring(&["3"], 1, 4)],
                    "total_elements changed from 3 to 4",
                ),
                (
                    &[spring(&["1", "2"], 0, 3), spring(&[], 1, 3)],
                    "empty page after 2 of 3 items",
                ),
                (
                    &[spring(&["1", "2"], 0, 3), spring(&["3"], 0, 3)],
                    "requested page 1 but the response says page 0",
                ),
                (
                    &[spring(&["1", "2"], 0, 3), spring(&["2"], 1, 3)],
                    "an item id appeared more than once",
                ),
                (
                    &[json!({"content": [], "number": 0}).to_string()],
                    "the response has no total_elements",
                ),
            ];
            for (pages, expected) in cases {
                let t = FakeTransport::default();
                for p in pages {
                    t.respond_api("dlp", 200, p);
                }
                let err = product_client(&t, 2)
                    .list_tenant(&DLP, of(&DLP, "data-patterns"))
                    .unwrap_err();
                assert!(err.to_string().contains(expected), "{err}");
            }
        }

        #[test]
        fn a_single_listing_checks_its_count_and_a_full_answer_may_be_cut_off() {
            let t = FakeTransport::default();
            t.respond_api("iam", 200, r#"{"count": 2, "items": [{"name": "a"}]}"#);
            let err = product_client(&t, 2)
                .list_tenant(&IAM, of(&IAM, "custom-roles"))
                .unwrap_err();
            assert!(
                err.to_string().contains("holds 1 items and says 2"),
                "{err}"
            );

            let t = FakeTransport::default();
            let two = r#"{"profiles": [{"destination": {"displayName": "a"}, "profileId": "x"},
                {"destination": {"displayName": "b"}, "profileId": "y"}]}"#;
            t.respond_api("log-forwarding", 200, two);
            let err = product_client(&t, 2)
                .list_tenant(&LOG_FORWARDING, of(&LOG_FORWARDING, "syslog-profiles"))
                .unwrap_err();
            assert!(err.to_string().contains("so it may be cut off"), "{err}");
            assert_eq!(
                urls(&t, "log-forwarding"),
                ["GET https://api.sase.paloaltonetworks.com/logging-service/logforwarding/v1/syslog-profiles?resultSize=2"]
            );

            let t = FakeTransport::default();
            t.respond_api("log-forwarding", 200, "[]")
                .respond_api("log-forwarding", 200, r#"{"profiles": []}"#)
                .respond_api("log-forwarding", 200, r#"{"other": []}"#);
            let mut c = product_client(&t, 2);
            for name in ["syslog-profiles", "https-profiles"] {
                let c2 = of(&LOG_FORWARDING, name);
                assert!(c.list_tenant(&LOG_FORWARDING, c2).unwrap().is_empty());
            }
            let err = c
                .list_tenant(&LOG_FORWARDING, of(&LOG_FORWARDING, "email-profiles"))
                .unwrap_err();
            assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
        }

        #[test]
        fn an_offset_listing_pages_until_a_short_page() {
            let t = FakeTransport::default();
            let page = |names: &[&str]| {
                let items: Vec<Value> = names.iter().map(|n| json!({"prefix": (*n)})).collect();
                json!({"subnets": items, "total": 3}).to_string()
            };
            t.respond_api("iot", 200, &page(&["a", "b"]))
                .respond_api("iot", 200, &page(&["c"]));
            let items = product_client(&t, 2)
                .list_tenant(&IOT, of(&IOT, "subnets"))
                .unwrap();
            assert_eq!(items.len(), 3);
            assert_eq!(
                urls(&t, "iot"),
                [
                    "GET https://api.strata.paloaltonetworks.com/iot/pub/v1/subnet?flat=true&offset=0&pagelength=2",
                    "GET https://api.strata.paloaltonetworks.com/iot/pub/v1/subnet?flat=true&offset=2&pagelength=2",
                ]
            );
            let t = FakeTransport::default();
            t.respond_api("iot", 200, &page(&["a", "b"])).respond_api(
                "iot",
                200,
                &page(&["a", "b"]),
            );
            let err = product_client(&t, 2)
                .list_tenant(&IOT, of(&IOT, "subnets"))
                .unwrap_err();
            assert!(
                err.to_string().contains("repeats the previous page"),
                "{err}"
            );
        }

        /// A product the tenant does not have answers 403 or 404 on the
        /// first page. Any other status is a failure with the server's
        /// status, also the 424 ZTNA, the 503 TLS Protect Cloud, and the
        /// 400 Prisma SD-WAN gave the lab tenant (item 26): nothing in a
        /// spec says they mean a missing license.
        #[test]
        fn only_403_and_404_on_the_first_page_mean_the_product_is_absent() {
            for api in &scope::TENANT_APIS[2..scope::ITEM_27] {
                let first = &api.collections[0];
                for status in [403, 404] {
                    let t = FakeTransport::default();
                    t.respond_api(api.name, status, "\"no\"");
                    let err = product_client(&t, 2).list_tenant(api, first).unwrap_err();
                    assert!(
                        matches!(err, ClientError::TenantApiUnavailable { status: s, .. } if s == status),
                        "{}: {err:?}",
                        api.name
                    );
                }
                for status in [400, 424, 500, 503] {
                    let t = FakeTransport::default();
                    t.respond_api(api.name, status, "\"no\"");
                    let err = product_client(&t, 2).list_tenant(api, first).unwrap_err();
                    assert!(
                        matches!(err, ClientError::Status { status: s, .. } if s == status),
                        "{}: {err:?}",
                        api.name
                    );
                }
            }
        }

        #[test]
        fn a_403_on_a_later_page_of_posture_checks_is_a_failure() {
            let t = FakeTransport::default();
            let page = json!({"data": [{"id": "a", "name": "a"}, {"id": "b", "name": "b"}],
                              "limit": 2, "offset": 0, "total": 3})
            .to_string();
            t.respond_api("posture", 200, &page)
                .respond_api("posture", 403, "\"no\"");
            let err = product_client(&t, 2)
                .list_tenant(&POSTURE, of(&POSTURE, "checks"))
                .unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: 403, .. }),
                "{err:?}"
            );
            assert_eq!(
                urls(&t, "posture")[0],
                "GET https://api.strata.paloaltonetworks.com/posture/checks/v1/all-checks?limit=2&offset=0"
            );
        }

        #[test]
        fn device_security_writes_send_arrays_and_name_objects_by_name() {
            let t = FakeTransport::default();
            for _ in 0..7 {
                t.respond_api("iot", 200, r#"{"message": "OK"}"#);
            }
            let mut c = product_client(&t, 2);
            let site = json!({"external_id": "s 1", "description": "d", "group": null});
            assert_eq!(
                c.tenant_create(&IOT, of(&IOT, "sites"), &site).unwrap(),
                None
            );
            c.tenant_update(&IOT, of(&IOT, "sites"), "", "s 1", &site)
                .unwrap();
            c.tenant_delete(&IOT, of(&IOT, "sites"), "", "s 1").unwrap();
            let group = json!({"parent": "r"});
            c.tenant_update(&IOT, of(&IOT, "groups"), "", "g", &group)
                .unwrap();
            c.tenant_delete(&IOT, of(&IOT, "groups"), "", "g").unwrap();
            c.tenant_delete(&IOT, of(&IOT, "network-segments"), "seg1", "n")
                .unwrap();
            c.tenant_delete(&IOT, of(&IOT, "subnets"), "", "192.0.2.0/24")
                .unwrap();
            let sent: Vec<(String, String, Value)> = t
                .api_requests("iot")
                .iter()
                .map(|r| {
                    let body = match r.body.is_empty() {
                        true => Value::Null,
                        false => body_of(r),
                    };
                    let url = r.url.replace("https://api.strata.paloaltonetworks.com", "");
                    (r.method.to_string(), url, body)
                })
                .collect();
            assert_eq!(
                sent,
                [
                    (
                        "POST".to_string(),
                        "/iot/pub/v1/site".to_string(),
                        Value::Array(vec![site.clone()])
                    ),
                    (
                        "PUT".to_string(),
                        "/iot/pub/v1/site".to_string(),
                        Value::Array(vec![site])
                    ),
                    (
                        "DELETE".to_string(),
                        "/iot/pub/v1/site?external_id=s%201".to_string(),
                        Value::Null
                    ),
                    (
                        "PUT".to_string(),
                        "/iot/pub/v1/organization/group".to_string(),
                        json!({"group": "g", "parent": "r"})
                    ),
                    (
                        "DELETE".to_string(),
                        "/iot/pub/v1/organization/group".to_string(),
                        json!({"group": "g"})
                    ),
                    (
                        "DELETE".to_string(),
                        "/iot/pub/v1/networkSegment".to_string(),
                        json!({"segmentIdsList": ["seg1"]})
                    ),
                    (
                        "DELETE".to_string(),
                        "/iot/pub/v1/subnet".to_string(),
                        json!({"subnetPrefixList": ["192.0.2.0/24"]})
                    ),
                ]
            );
            assert!(t.api_requests("iot").iter().all(|r| !r.retry_safe));
        }

        /// A custom role is updated by its name and never deleted. A name
        /// of `.` or `..` would collapse the path to another resource, so it
        /// is refused before anything is sent.
        #[test]
        fn a_custom_role_is_updated_by_its_name_and_never_deleted() {
            let t = FakeTransport::default();
            t.respond_api("iam", 202, r#"{"name": "r a", "description": "d"}"#);
            let mut c = product_client(&t, 2);
            let roles = of(&IAM, "custom-roles");
            let body = json!({"description": "d"});
            let stored = c.tenant_update(&IAM, roles, "", "r a", &body).unwrap();
            assert_eq!(stored, Some(json!({"name": "r a", "description": "d"})));
            assert_eq!(
                urls(&t, "iam"),
                ["PUT https://api.sase.paloaltonetworks.com/iam/v1/custom_roles/r%20a"]
            );
            let mut errors = vec![c.tenant_delete(&IAM, roles, "", "r a").unwrap_err()];
            for name in [".", "..", " .. ", " "] {
                errors.push(c.tenant_update(&IAM, roles, "", name, &body).unwrap_err());
            }
            for err in errors {
                assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
            }
            assert_eq!(t.api_requests("iam").len(), 1);
        }

        const PROFILE: &str = "00000000-0000-0000-0000-0000000000e4";

        #[test]
        fn a_log_forwarding_update_sends_the_etag_of_the_object_read_by_id() {
            let t = FakeTransport::default();
            t.respond_api_with("log-forwarding", 200, &[("ETag", "tag-1")], "{}")
                .respond_api("log-forwarding", 200, "");
            let mut c = product_client(&t, 2);
            let email = of(&LOG_FORWARDING, "email-profiles");
            let body = json!({"destination": {"displayName": "e"}, "logtypes": []});
            let stored = c
                .tenant_update(&LOG_FORWARDING, email, PROFILE, "e", &body)
                .unwrap();
            assert_eq!(stored, None);
            let reqs = t.api_requests("log-forwarding");
            let base = "https://api.sase.paloaltonetworks.com/logging-service/logforwarding/v1";
            assert_eq!(reqs[0].method, Method::Get);
            assert_eq!(reqs[0].url, format!("{base}/email-profiles/{PROFILE}"));
            assert_eq!(reqs[1].method, Method::Put);
            assert_eq!(reqs[1].url, format!("{base}/email-profiles/{PROFILE}"));
            assert_eq!(reqs[1].header_value("etag"), Some("tag-1"));
            assert_eq!(body_of(&reqs[1]), body);
            assert!(!reqs[1].retry_safe);

            // Without an etag nothing is written.
            let t = FakeTransport::default();
            t.respond_api("log-forwarding", 200, "{}");
            let err = product_client(&t, 2)
                .tenant_update(&LOG_FORWARDING, email, PROFILE, "e", &body)
                .unwrap_err();
            assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            assert_eq!(t.api_requests("log-forwarding").len(), 1);
        }

        /// Mutation review of item 51: an update that reads its object
        /// first (for the etag) is not sent when that read is refused
        /// because of a stop, and the error says that nothing was applied.
        #[test]
        fn rev51_mut_an_update_whose_read_is_interrupted_is_not_sent() {
            let t = FakeTransport::default();
            let stop = crate::interrupt::Interrupt::new();
            let mut c = product_client(&t, 2).with_interrupt(stop.clone());
            let email = of(&LOG_FORWARDING, "email-profiles");
            let body = json!({"destination": {"displayName": "e"}, "logtypes": []});
            stop.request();
            let err = c
                .tenant_update(&LOG_FORWARDING, email, PROFILE, "e", &body)
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "GET /logging-service/logforwarding/v1/email-profiles/{PROFILE}: request \
                     not sent: the run was interrupted (Ctrl-C)"
                )
            );
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            assert!(t.all_requests().is_empty(), "no read, no token, and no PUT");
        }

        #[test]
        fn a_log_forwarding_create_answers_the_new_id() {
            let email = of(&LOG_FORWARDING, "email-profiles");
            let body = json!({"destination": {"displayName": "e"}, "logtypes": []});
            for answer in [format!("\"{PROFILE}\""), PROFILE.to_string()] {
                let t = FakeTransport::default();
                t.respond_api("log-forwarding", 201, &answer);
                let stored = product_client(&t, 2)
                    .tenant_create(&LOG_FORWARDING, email, &body)
                    .unwrap();
                assert_eq!(stored, Some(json!({"profileId": PROFILE})));
            }
            let t = FakeTransport::default();
            t.respond_api("log-forwarding", 201, "{\"ok\": true}");
            let err = product_client(&t, 2)
                .tenant_create(&LOG_FORWARDING, email, &body)
                .unwrap_err();
            assert_eq!(err.write_outcome(), WriteOutcome::Applied);
        }

        #[test]
        fn dlp_and_posture_writes_go_to_the_id_path_and_ocr_names_its_service_in_the_body() {
            let t = FakeTransport::default();
            t.respond_api("dlp", 200, r#"{"id": "1001", "name": "p"}"#)
                .respond_api("dlp", 204, "")
                .respond_api("dlp", 204, "")
                .respond_api("posture", 200, r#"{"id": "c1", "name": "c"}"#);
            let mut c = product_client(&t, 2);
            let patterns = of(&DLP, "data-patterns");
            c.tenant_update(&DLP, patterns, "1001", "p", &json!({"name": "p"}))
                .unwrap();
            c.tenant_delete(&DLP, patterns, "1001", "p").unwrap();
            let ocr = of(&DLP, "ocr");
            assert_eq!(
                c.tenant_update(&DLP, ocr, "", "ngfw", &json!({"ocr_enablement": "ENABLED"}))
                    .unwrap(),
                None
            );
            c.tenant_update(
                &POSTURE,
                of(&POSTURE, "checks"),
                "c1",
                "c",
                &json!({"name": "c"}),
            )
            .unwrap();
            assert_eq!(
                urls(&t, "dlp"),
                [
                    "PUT https://api.dlp.paloaltonetworks.com/v2/api/data-patterns/1001",
                    "DELETE https://api.dlp.paloaltonetworks.com/v2/api/data-patterns/1001",
                    "PUT https://api.dlp.paloaltonetworks.com/v2/api/ocr",
                ]
            );
            assert_eq!(
                body_of(&t.api_requests("dlp")[2]),
                json!({"ocr_enablement": "ENABLED", "target_service_name": "ngfw"})
            );
            assert_eq!(
                urls(&t, "posture"),
                ["PUT https://api.strata.paloaltonetworks.com/posture/checks/v1/all-checks/c1"]
            );
        }

        #[test]
        fn a_product_write_is_sent_once_and_a_lost_answer_is_an_unknown_outcome() {
            let t = FakeTransport::default();
            t.fail_api("iot", "reset")
                .respond_api("iot", 502, "\"bad gateway\"");
            let mut c = product_client(&t, 2);
            let site = json!({"external_id": "s"});
            let e = c.tenant_create(&IOT, of(&IOT, "sites"), &site).unwrap_err();
            assert_eq!(e.write_outcome(), WriteOutcome::Unknown);
            let e = c
                .tenant_delete(&IOT, of(&IOT, "sites"), "", "s")
                .unwrap_err();
            assert_eq!(e.write_outcome(), WriteOutcome::Unknown);
            assert_eq!(t.api_requests("iot").len(), 2);
        }

        /// A write a collection never takes, a body with a value at a secret
        /// path, and an id of the wrong shape are refused before anything
        /// is sent, a token request included.
        #[test]
        fn writes_a_collection_never_takes_send_nothing() {
            let t = FakeTransport::default();
            let mut c = client(&t, 2);
            let any = json!({"name": "x"});
            let secret = json!({"destination": {"displayName": "s", "profileToken": "t"}});
            let errors = [
                c.tenant_create(&DLP, of(&DLP, "ocr"), &any),
                c.tenant_create(&DLP, of(&DLP, "edm-datasets"), &any),
                c.tenant_create(&DLP, of(&DLP, "ocr"), &any),
                c.tenant_update(&DLP, of(&DLP, "edm-datasets"), "s1", "x", &any),
                c.tenant_update(&IOT, of(&IOT, "filters"), "a1", "x", &any),
                c.tenant_create(
                    &LOG_FORWARDING,
                    of(&LOG_FORWARDING, "syslog-profiles"),
                    &secret,
                ),
                c.tenant_update(&DLP, of(&DLP, "peripherals"), "1/2", "x", &any),
            ]
            .map(|r| r.map(|_| ()).unwrap_err());
            let deletes = [
                c.tenant_delete(&DLP, of(&DLP, "data-profiles"), "1", "x"),
                c.tenant_delete(&DLP, of(&DLP, "edm-datasets"), "1", "x"),
                c.tenant_delete(&DLP, of(&DLP, "ocr"), "", "ngfw"),
                c.tenant_delete(&IOT, of(&IOT, "network-segments"), "", "x"),
            ]
            .map(Result::unwrap_err);
            for err in errors.iter().chain(&deletes) {
                assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
            }
            assert_eq!(
                errors[0].to_string(),
                "request not sent: scmuggler never creates an OCR setting of tenant dlp"
            );
            assert!(t.all_requests().is_empty());
        }

        #[test]
        fn review_an_offset_listing_that_falls_short_of_its_total_is_an_error() {
            let t = FakeTransport::default();
            let page = |names: &[&str], total: u64| {
                let items: Vec<Value> = names.iter().map(|n| json!({"prefix": (*n)})).collect();
                json!({"subnets": items, "total": total}).to_string()
            };
            // A subnet is removed between the two pages, so "c" moves to
            // offset 1 and is never seen; the second page says total 3.
            t.respond_api("iot", 200, &page(&["a", "b"], 4))
                .respond_api("iot", 200, &page(&["d"], 3));
            let got = product_client(&t, 2).list_tenant(&IOT, of(&IOT, "subnets"));
            assert!(got.is_err(), "a partial listing was returned: {got:?}");
        }

        /// A 403 or 404 after the first page of a Spring or offset listing
        /// is a failure: the API answered before, so the product is there.
        #[test]
        fn a_403_on_a_later_spring_or_offset_page_is_a_failure() {
            let t = FakeTransport::default();
            t.respond_api("dlp", 200, &spring(&["1", "2"], 0, 3))
                .respond_api("dlp", 403, "\"no\"");
            let err = product_client(&t, 2)
                .list_tenant(&DLP, of(&DLP, "data-patterns"))
                .unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: 403, .. }),
                "{err:?}"
            );
            let t = FakeTransport::default();
            t.respond_api(
                "iot",
                200,
                r#"{"subnets": [{"prefix": "a"}, {"prefix": "b"}]}"#,
            )
            .respond_api("iot", 404, "\"no\"");
            let err = product_client(&t, 2)
                .list_tenant(&IOT, of(&IOT, "subnets"))
                .unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: 404, .. }),
                "{err:?}"
            );
        }

        /// The spec's Spring page says `totalElements`; the live answer
        /// says `total_elements`. Both are read, and a page that brings
        /// more items than the total is an error.
        #[test]
        fn a_spring_page_with_the_spec_key_is_read_and_too_many_items_fail() {
            let t = FakeTransport::default();
            let camel = r#"{"content": [{"id": "1", "name": "a", "type": "custom"}],
                "number": 0, "totalElements": 1}"#;
            t.respond_api("dlp", 200, camel);
            let items = product_client(&t, 2)
                .list_tenant(&DLP, of(&DLP, "data-patterns"))
                .unwrap();
            assert_eq!(items.len(), 1);

            let t = FakeTransport::default();
            t.respond_api("dlp", 200, &spring(&["1", "2"], 0, 1));
            let err = product_client(&t, 2)
                .list_tenant(&DLP, of(&DLP, "data-patterns"))
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("2 items arrived, but the response says total_elements 1"),
                "{err}"
            );
        }

        /// Network segments are paged until a short page, also past the
        /// second one, and a segment id seen on two pages is an error.
        #[test]
        fn segment_paging_goes_on_until_a_short_page_and_refuses_a_repeated_id() {
            let page = |ids: &[&str]| {
                let items: Vec<Value> = ids
                    .iter()
                    .map(|id| json!({"segmentId": (*id), "name": (format!("n{id}"))}))
                    .collect();
                json!({"networkSegments": items}).to_string()
            };
            let t = FakeTransport::default();
            t.respond_api("iot", 200, &page(&["1", "2"]))
                .respond_api("iot", 200, &page(&["3", "4"]))
                .respond_api("iot", 200, &page(&["5"]));
            let items = product_client(&t, 2)
                .list_tenant(&IOT, of(&IOT, "network-segments"))
                .unwrap();
            assert_eq!(items.len(), 5);
            assert_eq!(t.api_requests("iot").len(), 3);
            assert!(urls(&t, "iot")[2].ends_with("networkSegment?offset=4&pagelength=2"));

            let t = FakeTransport::default();
            t.respond_api("iot", 200, &page(&["1", "2"]))
                .respond_api("iot", 200, &page(&["2"]));
            let err = product_client(&t, 2)
                .list_tenant(&IOT, of(&IOT, "network-segments"))
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("an item id appeared more than once"),
                "{err}"
            );
        }

        /// The `total` of a Device Security listing must equal the number
        /// of items, and an item that is no object fails any listing.
        #[test]
        fn a_device_security_total_that_differs_and_an_item_that_is_no_object_fail() {
            let t = FakeTransport::default();
            t.respond_api(
                "iot",
                200,
                r#"{"list": [{"external_id": "s"}], "total": 2}"#,
            );
            let err = product_client(&t, 2)
                .list_tenant(&IOT, of(&IOT, "sites"))
                .unwrap_err();
            assert!(
                err.to_string().contains("holds 1 items and says 2"),
                "{err}"
            );
            let cases: [(&TenantApi, &str, &str, &str); 3] = [
                (&IOT, "sites", "iot", r#"{"list": [1], "total": 1}"#),
                (
                    &DLP,
                    "data-patterns",
                    "dlp",
                    r#"{"content": ["x"], "number": 0, "total_elements": 1}"#,
                ),
                (&IOT, "subnets", "iot", r#"{"subnets": [null]}"#),
            ];
            for (api, name, product, body) in cases {
                let t = FakeTransport::default();
                t.respond_api(product, 200, body);
                let err = product_client(&t, 2)
                    .list_tenant(api, of(api, name))
                    .unwrap_err();
                assert!(
                    matches!(&err, ClientError::InvalidJson { msg, .. } if msg == "item 0 is not an object"),
                    "{name}: {err:?}"
                );
            }
        }

        /// A network segment is created with an array of the one segment,
        /// which names its site by name.
        #[test]
        fn a_network_segment_create_sends_an_array() {
            let t = FakeTransport::default();
            t.respond_api("iot", 200, r#"{"message": "OK"}"#);
            let segment = json!({"name": "n", "description": "d", "site": "s"});
            let stored = product_client(&t, 2)
                .tenant_create(&IOT, of(&IOT, "network-segments"), &segment)
                .unwrap();
            assert_eq!(stored, None);
            let reqs = t.api_requests("iot");
            assert_eq!(
                reqs[0].url,
                "https://api.strata.paloaltonetworks.com/iot/pub/v1/networkSegment"
            );
            assert_eq!(body_of(&reqs[0]), Value::Array(vec![segment]));
        }

        /// The id a log forwarding create answers becomes a path segment
        /// later, so one that does not have the collection's id shape is
        /// not taken: the write was applied and its answer not read.
        #[test]
        fn a_create_answer_that_is_no_usable_id_is_not_taken() {
            let email = of(&LOG_FORWARDING, "email-profiles");
            let body = json!({"destination": {"displayName": "e"}, "logtypes": []});
            for answer in ["\"../x\"", "not a uuid", "\"\""] {
                let t = FakeTransport::default();
                t.respond_api("log-forwarding", 201, answer);
                let err = product_client(&t, 2)
                    .tenant_create(&LOG_FORWARDING, email, &body)
                    .unwrap_err();
                assert_eq!(err.write_outcome(), WriteOutcome::Applied, "{answer}");
            }
        }

        /// The live DLP API caps `size` at 50 and says so in `size`; the
        /// listing follows that size, and a size that changes or a short
        /// page before the end is an error.
        #[test]
        fn a_smaller_page_size_the_server_echoes_is_followed() {
            let page = |ids: &[&str], number: usize, total: usize, size: usize| {
                let items: Vec<Value> = ids
                    .iter()
                    .map(|id| json!({"id": (*id), "name": (format!("n{id}")), "type": "custom"}))
                    .collect();
                json!({"content": items, "number": number, "total_elements": total, "size": size})
                    .to_string()
            };
            let t = FakeTransport::default();
            t.respond_api("dlp", 200, &page(&["1", "2"], 0, 3, 2))
                .respond_api("dlp", 200, &page(&["3"], 1, 3, 2));
            let items = product_client(&t, 100)
                .list_tenant(&DLP, of(&DLP, "data-patterns"))
                .unwrap();
            assert_eq!(items.len(), 3);
            assert!(urls(&t, "dlp")[1].ends_with("?page=1&size=100&sort=id%2Casc"));
            let cases = [
                (
                    [page(&["1", "2"], 0, 5, 2), page(&["3", "4", "5"], 1, 5, 3)],
                    "the page size changed from 2 to 3",
                ),
                (
                    [page(&["1"], 0, 3, 2), page(&["2", "3"], 1, 3, 2)],
                    "page 0 holds 1 items before the end, but the response says size 2",
                ),
                (
                    [page(&["1", "2", "3"], 0, 4, 2), page(&["4"], 1, 4, 2)],
                    "page 0 holds 3 items, but the response says size 2",
                ),
            ];
            for (pages, expected) in cases {
                let t = FakeTransport::default();
                for p in &pages {
                    t.respond_api("dlp", 200, p);
                }
                let err = product_client(&t, 100)
                    .list_tenant(&DLP, of(&DLP, "data-patterns"))
                    .unwrap_err();
                assert!(err.to_string().contains(expected), "{err}");
            }
        }

        /// The live sites answer has no `total`, which is accepted, and an
        /// offset listing without `total` pages until a short page.
        #[test]
        fn a_listing_without_a_total_is_taken_as_it_is() {
            let t = FakeTransport::default();
            t.respond_api(
                "iot",
                200,
                r#"{"api": "site", "ver": "v4.0", "list": [{"external_id": "s", "siteid": "1"}]}"#,
            )
            .respond_api("iot", 200, r#"{"subnets": [{"prefix": "a"}]}"#);
            let mut c = product_client(&t, 2);
            assert_eq!(c.list_tenant(&IOT, of(&IOT, "sites")).unwrap().len(), 1);
            assert_eq!(c.list_tenant(&IOT, of(&IOT, "subnets")).unwrap().len(), 1);
        }

        /// An offset listing whose numeric `total` is not reached at the end
        /// is an error, also on one page.
        #[test]
        fn an_offset_listing_that_ends_below_its_total_is_an_error() {
            let t = FakeTransport::default();
            t.respond_api("iot", 200, r#"{"subnets": [{"prefix": "a"}], "total": 2}"#);
            let err = product_client(&t, 2)
                .list_tenant(&IOT, of(&IOT, "subnets"))
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("1 items arrived, but the response says total 2"),
                "{err}"
            );
        }

        /// The detail of an item is read from the host of its API.
        #[test]
        fn the_details_of_a_tenant_listing_are_read_from_its_own_host() {
            static OTHER: TenantApi = TenantApi {
                name: "other",
                title: "other",
                base_url: "https://other.example.com",
                prefix: "/config/setup/v1",
                absent_when: &[],
                unseen: false,
                asked_once: false,
                licensed_by: &[],
                refusal_hint: "",
                region_header: None,
                session_path: None,
                paging: Paging::OffsetWithTotal,
                page_size: 2,
                effect: scope::Effect::Unknown,
                collections: &[],
            };
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(200, r#"{"description": "d"}"#);
            let folders = scope::SETUP.collection(scope::SETUP_FOLDERS).unwrap();
            let id = "00000000-0000-4000-8000-000000000001";
            let mut items = vec![json!({"id": id, "name": "f"})];
            client(&t, 2)
                .tenant_details(&OTHER, folders, &mut items)
                .unwrap();
            let last = t.all_requests().pop().unwrap();
            assert_eq!(
                last.url,
                format!("https://other.example.com/config/setup/v1/folders/{id}")
            );
            assert_eq!(items[0]["description"], "d");
        }
    }

    /// The product APIs of item 27, which no tenant was seen to answer:
    /// what a failure on a first page means, the region header, and the
    /// answers of their writes.
    mod item_27 {
        use super::*;
        use crate::scope::{ADNS, COMPLIANCE, SAA};

        fn of(api: &'static TenantApi, name: &str) -> &'static TenantCollection {
            api.collection(name).unwrap()
        }

        fn fresh(t: &FakeTransport, page_size: usize) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            let mut c = client(t, 200);
            c.tenant_page_size = Some(page_size);
            c
        }

        fn with_region(t: &FakeTransport, page_size: usize) -> ScmClient {
            fresh(t, page_size).with_region(Some("de".to_string()))
        }

        fn urls(t: &FakeTransport, api: &str) -> Vec<String> {
            t.api_requests(api)
                .iter()
                .map(|r| format!("{} {}", r.method, r.url))
                .collect()
        }

        /// Prisma SD-WAN was seen to answer: a refused profile call with
        /// HTTP 400 is the product not being there, and a server error on a
        /// listing is a failure.
        #[test]
        fn sdwan_is_absent_on_a_refused_profile_call_and_fails_on_a_server_error() {
            let api = &crate::sdwan::SDWAN;
            let first = &api.collections[0];
            let t = FakeTransport::default();
            t.respond_session(
                "sdwan",
                400,
                r#"{"_error": [{"code": "PROFILE_INVALID_TSG_ID"}]}"#,
            );
            let err = with_region(&t, 2).list_tenant(api, first).unwrap_err();
            assert!(
                matches!(&err, ClientError::TenantApiUnavailable { status: 400, path, .. }
                    if path == "/sdwan/v2.1/api/profile"),
                "{err:?}"
            );
            for status in [403, 404] {
                let t = FakeTransport::default();
                t.respond_api("sdwan", status, "");
                let err = with_region(&t, 2).list_tenant(api, first).unwrap_err();
                assert!(
                    matches!(err, ClientError::TenantApiUnavailable { status: s, .. } if s == status),
                    "{status}: {err:?}"
                );
            }
            for status in [424, 500, 503] {
                let t = FakeTransport::default();
                for _ in 0..4 {
                    t.respond_api("sdwan", status, "broken");
                }
                let err = with_region(&t, 2).list_tenant(api, first).unwrap_err();
                assert!(
                    matches!(err, ClientError::Status { status: s, .. } if s == status),
                    "{status}: {err:?}"
                );
            }
        }

        /// Nothing says what these APIs answer a tenant without the
        /// product, and the lab tenant got 400, 424, and 503 from three of
        /// them, so every status on a first page means not available and
        /// the status is kept for the warning; a 401 counts once a fresh
        /// token was refused too.
        #[test]
        fn every_first_page_failure_means_the_product_is_not_available() {
            for api in scope::TENANT_APIS.iter().filter(|a| a.unseen) {
                let first = &api.collections[0];
                for status in [400, 403, 404, 424, 500, 503] {
                    let t = FakeTransport::default();
                    t.respond_api(api.name, status, "<html>no</html>");
                    let err = with_region(&t, 2).list_tenant(api, first).unwrap_err();
                    assert!(
                        matches!(err, ClientError::TenantApiUnavailable { status: s, .. } if s == status),
                        "{} {status}: {err:?}",
                        api.name
                    );
                    assert!(err.to_string().contains(&format!("HTTP {status}")), "{err}");
                }
                let t = FakeTransport::default();
                t.respond_api(api.name, 429, "slow down");
                let err = with_region(&t, 2).list_tenant(api, first).unwrap_err();
                assert!(
                    matches!(err, ClientError::Status { status: 429, .. }),
                    "{}: {err:?}",
                    api.name
                );
                let t = FakeTransport::default();
                t.respond_api(api.name, 401, "\"no\"")
                    .respond(200, &token_body("tok-2", 900))
                    .respond_api(api.name, 401, "\"no\"");
                // Since 2026-12-18 a fresh token refused on the first page
                // means the product is not available too (the user's
                // decision after a tenant without AI Security answered so).
                let err = with_region(&t, 2).list_tenant(api, first).unwrap_err();
                assert!(
                    matches!(err, ClientError::TenantApiUnavailable { status: 401, .. }),
                    "{}: {err:?}",
                    api.name
                );
                let t = FakeTransport::default();
                t.fail_api(api.name, "connection reset");
                let err = with_region(&t, 2).list_tenant(api, first).unwrap_err();
                assert!(
                    matches!(err, ClientError::Network { .. }),
                    "{}: {err:?}",
                    api.name
                );
            }
        }

        /// The API answered the first page, so a failure after it is one.
        #[test]
        fn a_failure_on_a_later_page_fails_the_listing() {
            let t = FakeTransport::default();
            t.respond_api(
                "adns",
                200,
                r#"{"data": [{"id": "d1", "domain": "a.example.com"}], "total": 2}"#,
            )
            .respond_api("adns", 503, "busy");
            let err = fresh(&t, 1)
                .list_tenant(&ADNS, of(&ADNS, "internal-domains"))
                .unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: 503, .. }),
                "{err:?}"
            );
            assert_eq!(
                urls(&t, "adns"),
                [
                    "GET https://api.strata.paloaltonetworks.com/adns-resolver/v1/internal-domains?offset=0&limit=1",
                    "GET https://api.strata.paloaltonetworks.com/adns-resolver/v1/internal-domains?offset=1&limit=1",
                ]
            );
        }

        /// A listing that ends below its total, as a server would give
        /// that caps the page size below what was asked, is an error.
        #[test]
        fn a_page_the_server_cut_short_is_an_error_and_never_a_short_list() {
            let t = FakeTransport::default();
            let page = r#"{"data": [{"profile_id": "p1", "name": "a"}], "total": 5, "limit": 1, "offset": 0}"#;
            t.respond_api("agentless-access", 200, page);
            let err = fresh(&t, 200)
                .list_tenant(&SAA, of(&SAA, "application-profiles"))
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("1 items arrived, but the response says total 5"),
                "{err}"
            );
        }

        /// The compliance API wants the tenant's region in a header, which
        /// only the config file knows. Without it nothing is sent.
        #[test]
        fn an_api_that_needs_the_region_is_not_asked_without_one() {
            let definitions = of(&COMPLIANCE, "definitions");
            let t = FakeTransport::default();
            let mut c = fresh(&t, 2);
            let body = json!({"name": "f"});
            let errors = [
                c.list_tenant(&COMPLIANCE, definitions).unwrap_err(),
                c.tenant_create(&COMPLIANCE, definitions, &body)
                    .unwrap_err(),
                c.tenant_update(&COMPLIANCE, definitions, "CCF-1", "f", &body)
                    .unwrap_err(),
                c.tenant_delete(&COMPLIANCE, definitions, "CCF-1", "f")
                    .unwrap_err(),
            ];
            for err in errors {
                assert!(
                    matches!(err, ClientError::TenantApiUnconfigured { .. }),
                    "{err:?}"
                );
                assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
                assert_eq!(
                    err.to_string(),
                    "request not sent: the compliance frameworks API needs the tenant's region \
                     in the `X-PANW-Region` header, and the config file has no `region` for \
                     this tenant"
                );
            }
            assert!(t.all_requests().is_empty(), "not even a token request");
        }

        #[test]
        fn the_region_goes_into_the_header_of_every_request_of_such_an_api() {
            let definitions = of(&COMPLIANCE, "definitions");
            let t = FakeTransport::default();
            t.respond_api("compliance", 200, r#"{"data": []}"#)
                .respond_api("compliance", 201, r#"{"name": "f"}"#)
                .respond_api("compliance", 200, r#"{"name": "f"}"#)
                .respond_api("compliance", 204, "");
            let mut c = with_region(&t, 2);
            let body = json!({"name": "f", "category": "CCF"});
            assert!(c.list_tenant(&COMPLIANCE, definitions).unwrap().is_empty());
            assert_eq!(
                c.tenant_create(&COMPLIANCE, definitions, &body).unwrap(),
                None
            );
            let id = "CCF-00000000-0000-4000-8000-0000000000c1";
            c.tenant_update(&COMPLIANCE, definitions, id, "f", &body)
                .unwrap();
            c.tenant_delete(&COMPLIANCE, definitions, id, "f").unwrap();
            let base = "https://api.strata.paloaltonetworks.com/posture/compliance-frameworks/v1";
            assert_eq!(
                urls(&t, "compliance"),
                [
                    format!("GET {base}/definitions"),
                    format!("POST {base}/definitions"),
                    format!("PUT {base}/definitions/{id}"),
                    format!("DELETE {base}/definitions/{id}"),
                ]
            );
            for req in t.api_requests("compliance") {
                let region: Vec<&str> = req
                    .headers
                    .iter()
                    .filter(|(name, _)| name == "X-PANW-Region")
                    .map(|(_, value)| value.as_str())
                    .collect();
                assert_eq!(region, ["de"], "{} {}", req.method, req.url);
                assert!(!req.retry_safe || req.method == Method::Get);
            }
            // An API that does not ask for the region never gets the header.
            let t = FakeTransport::default();
            t.respond_api("adns", 200, r#"{"data": []}"#);
            with_region(&t, 2)
                .list_tenant(&ADNS, of(&ADNS, "edls"))
                .unwrap();
            let sent = &t.api_requests("adns")[0];
            assert!(sent
                .headers
                .iter()
                .all(|(name, _)| !name.eq_ignore_ascii_case("x-panw-region")));
        }

        /// The resolver answers a create and an update with the stored
        /// object under `item`.
        #[test]
        fn a_stored_object_is_read_from_under_its_key_of_the_answer() {
            let domains = of(&ADNS, "internal-domains");
            let t = FakeTransport::default();
            t.respond_api(
                "adns",
                201,
                r#"{"item": {"id": "d-1", "domain": "a.example.com"}}"#,
            )
            .respond_api(
                "adns",
                200,
                r#"{"item": {"id": "d-1", "domain": "a.example.com"}}"#,
            )
            .respond_api("adns", 204, "")
            .respond_api("adns", 201, r#"{"id": "d-2"}"#);
            let mut c = fresh(&t, 2);
            let body = json!({"domain": "a.example.com"});
            let stored = c.tenant_create(&ADNS, domains, &body).unwrap();
            assert_eq!(
                stored,
                Some(json!({"id": "d-1", "domain": "a.example.com"}))
            );
            c.tenant_update(&ADNS, domains, "d-1", "a.example.com", &body)
                .unwrap();
            c.tenant_delete(&ADNS, domains, "d-1", "a.example.com")
                .unwrap();
            let err = c.tenant_create(&ADNS, domains, &body).unwrap_err();
            assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
            assert_eq!(err.write_outcome(), WriteOutcome::Applied);
            let base = "https://api.strata.paloaltonetworks.com/adns-resolver/v1/internal-domains";
            assert_eq!(
                urls(&t, "adns"),
                [
                    format!("POST {base}"),
                    format!("PUT {base}/d-1"),
                    format!("DELETE {base}/d-1"),
                    format!("POST {base}"),
                ]
            );
            let sent = &t.api_requests("adns")[0];
            assert_eq!(sent.body, br#"{"domain":"a.example.com"}"#);
        }

        /// The AIRS management APIs page with `skip` and `limit` and give
        /// the total under `pagination.total_items`.
        #[test]
        fn a_skip_listing_pages_until_its_total() {
            let api = &scope::AIRS_MODEL_SECURITY;
            let groups = of(api, "security-groups");
            let page = |ids: &[&str]| {
                let items: Vec<Value> = ids
                    .iter()
                    .map(|id| json!({"uuid": (*id), "name": (*id)}))
                    .collect();
                json!({"security_groups": items, "pagination": {"total_items": 3}}).to_string()
            };
            let t = FakeTransport::default();
            t.respond_api(api.name, 200, &page(&["a", "b"]))
                .respond_api(api.name, 200, &page(&["c"]));
            let items = fresh(&t, 2).list_tenant(api, groups).unwrap();
            assert_eq!(items.len(), 3);
            let base = "https://api.sase.paloaltonetworks.com/aims/mgmt/v1/security-groups";
            assert_eq!(
                urls(&t, api.name),
                [
                    format!("GET {base}?skip=0&limit=2"),
                    format!("GET {base}?skip=2&limit=2"),
                ]
            );
            let t = FakeTransport::default();
            t.respond_api(api.name, 200, &page(&["a", "b"]))
                .respond_api(api.name, 200, &page(&[]));
            let err = fresh(&t, 2).list_tenant(api, groups).unwrap_err();
            assert!(
                err.to_string()
                    .contains("2 items arrived, but the response says total 3"),
                "{err}"
            );
        }

        /// A supply chain security group is changed with PATCH, which is
        /// sent once like every write.
        #[test]
        fn an_update_goes_out_with_the_method_the_collection_names() {
            let api = &scope::AIRS_MODEL_SECURITY;
            let groups = of(api, "supply-chain-security-groups");
            let t = FakeTransport::default();
            t.respond_api(api.name, 200, r#"{"uuid": "u-1", "name": "g"}"#)
                .respond_api(api.name, 503, "busy");
            let mut c = fresh(&t, 2);
            let body = json!({"name": "g", "description": "d"});
            c.tenant_update(api, groups, "u-1", "g", &body).unwrap();
            let err = c.tenant_update(api, groups, "u-1", "g", &body).unwrap_err();
            assert_eq!(err.write_outcome(), WriteOutcome::Unknown);
            let sent = t.api_requests(api.name);
            assert_eq!(sent.len(), 2, "a write is never repeated");
            assert_eq!(sent[0].method, Method::Patch);
            assert!(!sent[0].retry_safe);
            assert_eq!(
                sent[0].url,
                "https://api.sase.paloaltonetworks.com/aims/mgmt/v1/supply-chain-security-groups/u-1"
            );
        }

        /// The browser API pages with a cursor.
        #[test]
        fn a_cursor_listing_follows_the_cursor_until_the_last_page() {
            let api = &scope::BROWSER;
            let groups = of(api, "user-groups");
            let page = |ids: &[&str], next: Option<&str>| {
                let items: Vec<Value> = ids
                    .iter()
                    .map(|id| json!({"id": (*id), "name": (*id)}))
                    .collect();
                let info = match next {
                    Some(cursor) => json!({"hasNextPage": true, "cursor": cursor}),
                    None => json!({"hasNextPage": false}),
                };
                json!({"pageInfo": info, "data": items}).to_string()
            };
            let t = FakeTransport::default();
            t.respond_api("browser", 200, &page(&["a", "b"], Some("c 1")))
                .respond_api("browser", 200, &page(&["c"], None));
            let items = fresh(&t, 2).list_tenant(api, groups).unwrap();
            assert_eq!(items.len(), 3);
            let base = "https://api.sase.paloaltonetworks.com/seb-api/v1/user-groups";
            assert_eq!(
                urls(&t, "browser"),
                [
                    format!("GET {base}?limit=2"),
                    format!("GET {base}?limit=2&cursor=c%201"),
                ]
            );
            let failing: [(Vec<String>, &str); 4] = [
                (
                    vec![page(&["a"], Some("x")), page(&["b"], Some("x"))],
                    "repeats a cursor",
                ),
                (
                    vec![json!({"pageInfo": {"hasNextPage": true}, "data": []}).to_string()],
                    "gives no cursor",
                ),
                (
                    vec![json!({"data": []}).to_string()],
                    "no pageInfo.hasNextPage",
                ),
                (
                    vec![page(&["a"], Some("x")), page(&["a"], None)],
                    "more than once",
                ),
            ];
            for (pages, expected) in failing {
                let t = FakeTransport::default();
                for body in &pages {
                    t.respond_api("browser", 200, body);
                }
                let err = fresh(&t, 2).list_tenant(api, groups).unwrap_err();
                assert!(err.to_string().contains(expected), "{expected}: {err}");
            }
            // A failure after the first page is no missing product.
            let t = FakeTransport::default();
            t.respond_api("browser", 200, &page(&["a"], Some("x")))
                .respond_api("browser", 403, "no");
            let err = fresh(&t, 2).list_tenant(api, groups).unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: 403, .. }),
                "{err:?}"
            );
        }

        /// The tag requests are a preview that needs a header (spec).
        #[test]
        fn the_tag_requests_carry_the_preview_header() {
            let api = &scope::BROWSER;
            let tags = of(api, "tags");
            let t = FakeTransport::default();
            t.respond_api(
                "browser",
                200,
                r#"{"pageInfo": {"hasNextPage": false}, "data": []}"#,
            )
            .respond_api("browser", 201, r#"{"id": "t-1"}"#)
            .respond_api("browser", 204, "");
            let mut c = fresh(&t, 2);
            c.list_tenant(api, tags).unwrap();
            c.tenant_create(api, tags, &json!({"name": "t"})).unwrap();
            c.tenant_delete(api, tags, "t-1", "t").unwrap();
            for req in t.api_requests("browser") {
                assert!(
                    req.headers.contains(&(
                        "x-prisma-browser-preview".to_string(),
                        "application-tags".to_string()
                    )),
                    "{} {}",
                    req.method,
                    req.url
                );
            }
            let t = FakeTransport::default();
            t.respond_api(
                "browser",
                200,
                r#"{"pageInfo": {"hasNextPage": false}, "data": []}"#,
            );
            fresh(&t, 2)
                .list_tenant(api, of(api, "user-groups"))
                .unwrap();
            let sent = &t.api_requests("browser")[0];
            assert!(sent
                .headers
                .iter()
                .all(|(k, _)| k != "x-prisma-browser-preview"));
        }

        /// Prisma SD-WAN answers 403 until the profile was read with the
        /// access token (docs), so that call comes first, once per token.
        #[test]
        fn the_sdwan_profile_is_read_once_with_each_token_before_anything_else() {
            let api = &crate::sdwan::SDWAN;
            let zones = of(api, "natzones");
            let empty = r#"{"count": 0, "items": []}"#;
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, empty)
                .respond_api("sdwan", 200, empty)
                .respond_api("sdwan", 401, "expired")
                .respond(200, &token_body("tok-2", 900))
                .respond_api("sdwan", 200, empty)
                .respond_api("sdwan", 200, empty);
            let mut c = fresh(&t, 2);
            c.list_tenant(api, zones).unwrap();
            c.list_tenant(api, zones).unwrap();
            c.list_tenant(api, zones).unwrap();
            c.list_tenant(api, zones).unwrap();
            let all: Vec<String> = t
                .all_requests()
                .iter()
                .map(|r| r.url.rsplit('/').next().unwrap().to_string())
                .collect();
            assert_eq!(
                all,
                [
                    "access_token",
                    "profile",
                    "natzones",
                    "natzones",
                    "natzones",
                    "access_token",
                    "profile",
                    "natzones",
                    "natzones",
                ],
                "the profile is read again once the token changed"
            );
            assert_eq!(
                t.session_requests()[0].url,
                "https://api.sase.paloaltonetworks.com/sdwan/v2.1/api/profile"
            );
        }

        /// The lab tenant answered the profile call with HTTP 400: the
        /// product is then not available, and the warning names that path.
        #[test]
        fn a_refused_sdwan_profile_means_the_product_is_not_available() {
            let api = &crate::sdwan::SDWAN;
            let t = FakeTransport::default();
            t.respond_session("sdwan", 400, r#"{"_error": [{"code": "BAD_REQUEST"}]}"#);
            let err = fresh(&t, 2)
                .list_tenant(api, &api.collections[0])
                .unwrap_err();
            assert!(
                err.to_string()
                    .starts_with("GET /sdwan/v2.1/api/profile: HTTP 400: the API does not serve"),
                "{err}"
            );
            assert!(t.api_requests("sdwan").is_empty());
        }

        /// An SD-WAN update sends the `_etag` and the `id` of the stored
        /// object, which it reads right before.
        #[test]
        fn an_sdwan_update_sends_the_etag_it_just_read() {
            let api = &crate::sdwan::SDWAN;
            let zones = of(api, "natzones");
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, r#"{"id": "17", "_etag": 4, "name": "z"}"#)
                .respond_api("sdwan", 200, r#"{"id": "17", "_etag": 5, "name": "z"}"#)
                .respond_api("sdwan", 200, r#"{"id": "17", "name": "z"}"#);
            let mut c = fresh(&t, 2);
            let body = json!({"name": "z", "description": "d"});
            let stored = c.tenant_update(api, zones, "17", "z", &body).unwrap();
            assert_eq!(stored.unwrap()["_etag"], json!(5));
            let sent = t.api_requests("sdwan");
            assert_eq!(sent[0].method, Method::Get);
            assert_eq!(
                sent[0].url,
                "https://api.sase.paloaltonetworks.com/sdwan/v2.0/api/natzones/17"
            );
            assert_eq!(sent[1].method, Method::Put);
            assert_eq!(sent[1].url, sent[0].url);
            assert_eq!(
                json::parse_bytes(&sent[1].body).unwrap(),
                json!({"name": "z", "description": "d", "_etag": 4, "id": "17"})
            );
            let err = c.tenant_update(api, zones, "17", "z", &body).unwrap_err();
            assert!(
                err.to_string()
                    .contains("gave no `_etag`, which the update must send"),
                "{err}"
            );
            assert_eq!(t.api_requests("sdwan").len(), 3, "no PUT without the etag");
        }

        /// The body of an SD-WAN update is the stored object with the
        /// snapshot's keys laid over it: a key the snapshot dropped goes, a
        /// key it never keeps stays, and the server's `_` keys are not sent.
        #[test]
        fn an_sdwan_update_replaces_only_the_keys_a_snapshot_keeps() {
            let api = &crate::sdwan::SDWAN;
            let zones = of(api, "natzones");
            let t = FakeTransport::default();
            let stored = r#"{"id": "17", "_etag": 4, "_schema": 2, "_created_on_utc": 1,
                "name": "z", "description": "old", "tags": ["gone"], "unknown_key": 5}"#;
            t.respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, stored);
            let body = json!({"name": "z", "description": "new"});
            fresh(&t, 2)
                .tenant_update(api, zones, "17", "z", &body)
                .unwrap();
            let sent = t.api_requests("sdwan");
            assert_eq!(
                json::parse_bytes(&sent[1].body).unwrap(),
                json!({"id": "17", "_etag": 4, "name": "z", "description": "new",
                    "unknown_key": 5})
            );
        }

        /// Item 58: `send_with` decodes every string in the plain form of
        /// every body, and only folder writes are checked for a plain form
        /// outside a secret path (`write_body_in`). A tenant-level write is
        /// not, and an SD-WAN update sends back the object it read from the
        /// tenant, so a text the tenant itself holds (a description someone
        /// typed that looks like `scmx1-<hex>`) is rewritten by an update
        /// of another field, and a snapshot text of that form in any field
        /// goes out as another text than the plan showed.
        #[test]
        fn rev58_sec_a_tenant_level_write_never_decodes_a_plain_form_outside_a_secret_field() {
            let api = &crate::sdwan::SDWAN;
            let zones = of(api, "natzones");
            let t = FakeTransport::default();
            let stored = r#"{"id": "17", "_etag": 4, "name": "z", "description": "old",
                "unknown_key": "scmx1-6869"}"#;
            t.respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, stored);
            let body = json!({"name": "z", "description": "scmx1-6f6f7073"});
            let result = fresh(&t, 2).tenant_update(api, zones, "17", "z", &body);
            let sent = t.api_requests("sdwan");
            let wire = sent
                .iter()
                .filter(|r| r.method != crate::http::Method::Get)
                .map(|r| String::from_utf8_lossy(&r.body).into_owned())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                result.is_err() || (!wire.contains("\"hi\"") && !wire.contains("\"oops\"")),
                "the request carries decoded texts: {wire}"
            );
        }

        /// Review of item 65. The create of an IPsec profile sends the
        /// made key in base64. That text has none of the forms the client
        /// hides in a quoted server answer, so a refusal that echoes the
        /// request puts the key, one `base64 -d` away, into the error the
        /// report prints.
        #[test]
        fn rev65_bug_a_refusal_that_echoes_the_encoded_key_does_not_print_it() {
            let api = &crate::sdwan::SDWAN;
            let profiles = of(api, "ipsecprofiles");
            let key = crate::snapshot::new_password(&[7u8; 16]);
            let encoded = crate::http::base64_encode(key.as_bytes());
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#)
                .respond_api(
                    "sdwan",
                    400,
                    &format!(
                        r#"{{"_error": [{{"code": "IPSECCONFIG_X", "message": "bad secret {encoded}"}}]}}"#
                    ),
                );
            let body =
                json!({"name": "p", "authentication": {"type": "psk", "secret": (key.clone())}});
            let err = fresh(&t, 2)
                .tenant_create(api, profiles, &body)
                .expect_err("the create is refused");
            let wire = t.api_requests("sdwan");
            let post = wire
                .iter()
                .find(|r| r.method == crate::http::Method::Post)
                .expect("the create was sent");
            assert!(
                String::from_utf8_lossy(&post.body).contains(&encoded),
                "the control: the request carries the encoded key"
            );
            let text = format!("{err} {err:?}");
            assert!(!text.contains(&encoded), "{text}");
            assert!(!text.contains(&key), "{text}");
        }

        /// Review of item 65. Only a create gives a new key and only a
        /// create encodes it. `tenant_body` now lets a made key through
        /// for an update too, which would send it as it is (no base64) in
        /// place of the tenant's key. The client refused every value at a
        /// secret path before, and `update_in` refuses a made password of
        /// a local user.
        #[test]
        fn rev65_bug_an_update_never_carries_a_made_key() {
            let api = &crate::sdwan::SDWAN;
            let profiles = of(api, "ipsecprofiles");
            let key = crate::snapshot::new_password(&[7u8; 16]);
            let t = FakeTransport::default();
            let stored = r#"{"id": "17", "_etag": 4, "name": "p",
                "authentication": {"type": "psk", "secret": null}}"#;
            t.respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, stored);
            let body =
                json!({"name": "p", "authentication": {"type": "psk", "secret": (key.clone())}});
            let result = fresh(&t, 2).tenant_update(api, profiles, "17", "p", &body);
            let wire: String = t
                .api_requests("sdwan")
                .iter()
                .filter(|r| r.method != crate::http::Method::Get)
                .map(|r| String::from_utf8_lossy(&r.body).into_owned())
                .collect();
            assert!(result.is_err(), "the update was sent: {wire}");
            assert!(!wire.contains(&key), "{wire}");
        }

        /// Security review of item 65: the key scmuggler makes for a new
        /// IPsec profile goes out in base64, and a refusal that echoes the
        /// request must not put that text, which decodes to the key, into
        /// the error (and so into the closing report).
        #[test]
        fn rev65_sec_a_refusal_that_echoes_the_encoded_key_does_not_show_it() {
            let api = &crate::sdwan::SDWAN;
            let profiles = of(api, "ipsecprofiles");
            let key = "scmp1-00112233445566778899aabbccddeeff";
            let encoded = crate::http::base64_encode(key.as_bytes());
            let t = FakeTransport::default();
            let refusal = format!(
                r#"{{"_error": [{{"code": "IPSECCONFIG_INVALID", "message": "authentication {{type=psk, secret={encoded}}} is invalid"}}]}}"#
            );
            t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#)
                .respond_api("sdwan", 400, &refusal);
            let body = json!({"name": "p", "authentication": {"type": "psk", "secret": key}});
            let err = fresh(&t, 2)
                .tenant_create(api, profiles, &body)
                .expect_err("the create is refused");
            let text = format!("{err} {err:?}");
            assert!(!text.contains(key), "{text}");
            assert!(
                !text.contains(&encoded),
                "the error shows the key in base64: {text}"
            );
            // A cut echo of it says most of the key too.
            assert!(!text.contains(&encoded[..24]), "{text}");
        }

        /// Security review of item 65: only a create gets a made key. An
        /// update that carries one would replace the key of the tenant's
        /// profile, so the client refuses it, as `update_in` refuses a
        /// made password of a local user.
        #[test]
        fn rev65_sec_an_update_never_carries_a_made_key() {
            let api = &crate::sdwan::SDWAN;
            let profiles = of(api, "ipsecprofiles");
            let key = "scmp1-00112233445566778899aabbccddeeff";
            let t = FakeTransport::default();
            let stored = r#"{"id": "17", "_etag": 4, "name": "p",
                "authentication": {"type": "psk", "secret": null}}"#;
            t.respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, stored);
            let body = json!({"name": "p", "authentication": {"type": "psk", "secret": key}});
            let result = fresh(&t, 2).tenant_update(api, profiles, "17", "p", &body);
            let wrote = t
                .api_requests("sdwan")
                .iter()
                .any(|r| r.method != crate::http::Method::Get);
            assert!(
                result.is_err() && !wrote,
                "an update went out with a made key: {result:?}"
            );
        }

        /// Security review of item 67. A secret the user gave in the file
        /// of missing secrets goes out as its text, and `decode_given`
        /// puts the text into `also_hidden`. For a collection whose made
        /// secret is sent in base64 (the IPsec profiles) the next lines
        /// of `tenant_create_in` assign `also_hidden` anew, so the given
        /// text is no longer hidden when the server's refusal echoes it.
        #[test]
        fn rev67_sec_a_given_secret_next_to_a_made_key_is_hidden_in_an_echoed_refusal() {
            let api = &crate::sdwan::SDWAN;
            let profiles = of(api, "ipsecprofiles");
            let key = crate::snapshot::new_password(&[7u8; 16]);
            let given = "holder text the user gave";
            let t = FakeTransport::default();
            let refusal = format!(
                r#"{{"_error": [{{"code": "IPSECCONFIG_X", "message": "certHolder {given} is invalid"}}]}}"#
            );
            t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#)
                .respond_api("sdwan", 400, &refusal);
            let body = json!({"name": "p", "authentication": {
                "type": "psk",
                "secret": (key.clone()),
                "x509Objects": {"certHolder": (crate::snapshot::plain(given))}
            }});
            let err = fresh(&t, 2)
                .tenant_create(api, profiles, &body)
                .expect_err("the create is refused");
            let wire = t.api_requests("sdwan");
            let post = wire
                .iter()
                .find(|r| r.method == crate::http::Method::Post)
                .expect("the create was sent");
            assert!(
                String::from_utf8_lossy(&post.body).contains(given),
                "the control: the request carries the given text"
            );
            let text = format!("{err} {err:?}");
            assert!(!text.contains(given), "{text}");
        }

        /// Security review of item 67. For folder config the credential
        /// parts of a sent URL are hidden by themselves in a quoted
        /// answer (`snapshot::url_secrets`). A tenant-level body gets no
        /// such treatment: only the whole given text is in `also_hidden`,
        /// so a refusal that names the password of the given receiver URL
        /// alone prints it.
        #[test]
        fn rev67_sec_the_password_of_a_given_url_is_hidden_in_a_refusal_that_names_it() {
            let api = crate::scope::api("log-forwarding").unwrap();
            let profiles = of(api, "https-profiles");
            let given = "https://logger:hunter2-pass-word@logs.example.com/in";
            let t = FakeTransport::default();
            t.respond_api(
                "log-forwarding",
                400,
                r#"{"code": 3, "message": "cannot sign in with hunter2-pass-word", "details": []}"#,
            );
            let body = json!({"destination": {
                "displayName": "p",
                "uri": (crate::snapshot::plain(given))
            }});
            let err = fresh(&t, 2)
                .tenant_create(api, profiles, &body)
                .expect_err("the create is refused");
            let wire = t.api_requests("log-forwarding");
            let post = wire
                .iter()
                .find(|r| r.method == crate::http::Method::Post)
                .expect("the create was sent");
            assert!(
                String::from_utf8_lossy(&post.body).contains(given),
                "the control: the request carries the given URL"
            );
            let text = format!("{err} {err:?}");
            assert!(!text.contains("hunter2-pass-word"), "{text}");
        }

        /// Control: a given secret is hidden in a refusal that echoes it,
        /// for a create and for an update, and a text in the plain form at
        /// a path that is no secret goes out as it is.
        #[test]
        fn rev67_sec_ok_a_given_secret_is_hidden_and_only_secret_paths_are_decoded() {
            let api = &crate::sdwan::SDWAN;
            let apn = of(api, "apnprofiles");
            let given = "apn password of the user";
            let elsewhere = crate::snapshot::plain("iam.everything");
            let refusal = format!(r#"{{"_error": [{{"code": "X", "message": "bad {given}"}}]}}"#);
            let body = json!({"name": "p", "description": (elsewhere.clone()),
                "password": (crate::snapshot::plain(given))});
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#)
                .respond_api("sdwan", 400, &refusal);
            let err = fresh(&t, 2)
                .tenant_create(api, apn, &body)
                .expect_err("the create is refused");
            let sent: String = t
                .api_requests("sdwan")
                .iter()
                .filter(|r| r.method != crate::http::Method::Get)
                .map(|r| String::from_utf8_lossy(&r.body).into_owned())
                .collect();
            assert!(sent.contains(given) && sent.contains(&elsewhere), "{sent}");
            assert!(!sent.contains("iam.everything"), "{sent}");
            assert!(!format!("{err} {err:?}").contains(given), "{err}");
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, r#"{"id": "17", "_etag": 4, "name": "p"}"#)
                .respond_api("sdwan", 400, &refusal);
            let err = fresh(&t, 2)
                .tenant_update(api, apn, "17", "p", &body)
                .expect_err("the update is refused");
            assert!(!format!("{err} {err:?}").contains(given), "{err}");
        }

        /// What `import` never writes is refused by the client too, and
        /// so is a body with a secret or an id that is no path segment.
        #[test]
        fn the_client_refuses_what_a_collection_never_takes() {
            let t = FakeTransport::default();
            let mut c = with_region(&t, 2);
            for api in &scope::TENANT_APIS[scope::ITEM_27..] {
                for coll in api.collections {
                    let body = json!({"name": "x"});
                    if !coll.creates {
                        let err = c.tenant_create(api, coll, &body).unwrap_err();
                        assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                    }
                    if !coll.changes {
                        let err = c.tenant_update(api, coll, "id-1", "x", &body).unwrap_err();
                        assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                    }
                    if !coll.deletes {
                        let err = c.tenant_delete(api, coll, "id-1", "x").unwrap_err();
                        assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                    }
                    if coll.changes && coll.uses_id() && coll.update_at != scope::At::Path {
                        let err = c.tenant_update(api, coll, "../x", "x", &body).unwrap_err();
                        assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                    }
                }
            }
            let edls = of(&ADNS, "edls");
            let secret = json!({"name": "e", "password": "typed-by-hand"});
            let err = c.tenant_create(&ADNS, edls, &secret).unwrap_err();
            assert!(err.to_string().contains("never sent"), "{err}");
            assert!(t.all_requests().is_empty());
        }

        /// Review of item 27: a client whose token is new makes the profile
        /// call before a create, an update, and a delete too, because the
        /// docs say every other call answers 403 without it.
        #[test]
        fn review_the_sdwan_profile_is_read_before_a_write_with_a_new_token() {
            let api = &crate::sdwan::SDWAN;
            let zones = of(api, "natzones");
            let body = json!({"name": "z"});
            let sent = |t: &FakeTransport| -> Vec<String> {
                t.all_requests()
                    .iter()
                    .map(|r| format!("{} {}", r.method, r.url.rsplit('/').next().unwrap()))
                    .collect()
            };
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#)
                .respond_api("sdwan", 201, r#"{"id": "17", "_etag": 1}"#);
            fresh(&t, 2).tenant_create(api, zones, &body).unwrap();
            assert_eq!(
                sent(&t),
                [
                    "POST access_token",
                    "GET profile",
                    "GET natzones",
                    "POST natzones"
                ]
            );
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, r#"{"id": "17", "_etag": 4}"#)
                .respond_api("sdwan", 200, r#"{"id": "17", "_etag": 5}"#);
            fresh(&t, 2)
                .tenant_update(api, zones, "17", "z", &body)
                .unwrap();
            assert_eq!(
                sent(&t),
                ["POST access_token", "GET profile", "GET 17", "PUT 17"]
            );
            let t = FakeTransport::default();
            t.respond_api("sdwan", 204, "");
            fresh(&t, 2).tenant_delete(api, zones, "17", "z").unwrap();
            assert_eq!(sent(&t), ["POST access_token", "GET profile", "DELETE 17"]);
        }

        /// A URL with a credential that an export kept in the plain form
        /// goes out as its text, also where the request wants the URL as
        /// an object.
        #[test]
        fn rev72_bug_a_kept_url_of_a_browser_application_goes_out_as_its_text() {
            let api = scope::api("browser").unwrap();
            let apps = of(api, "applications");
            let url = "https://user:example-secret-value@app.example.com/";
            let item = json!({"name": "a", "type": "custom", "classification": "Sanctioned",
                "tags": [], "urls": [(crate::snapshot::plain(url))]});
            let body = apps.write_body(&item, &|_, _| None).unwrap();
            let t = FakeTransport::default();
            t.respond_api("browser", 201, r#"{"id": "x"}"#);
            with_region(&t, 2).tenant_create(api, apps, &body).unwrap();
            let sent = t.api_requests("browser").pop().unwrap();
            let sent = json::parse_bytes(&sent.body).unwrap();
            assert_eq!(sent["urls"], json!([{"url": url}]));
        }

        /// The docs say what the code does since item 72.
        #[test]
        fn rev72_bug_the_docs_say_what_is_written_now() {
            let one_line = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
            let collections = one_line(include_str!("../docs/collections.md"));
            let commands = one_line(include_str!("../docs/commands.md"));
            let limitations = one_line(include_str!("../docs/limitations.md"));
            let mut stale = Vec::new();
            for (text, gone) in [
                (
                    &collections,
                    "the API has no update request, so settings that differ get a `?` line",
                ),
                (
                    &collections,
                    "The device context segments are stored under `All` only",
                ),
                (&collections, "`saas-tenant-restrictions` (never written)"),
                (
                    &commands,
                    "The API has no request that changes a certificate.",
                ),
                (
                    &limitations,
                    "Six product APIs are built from their specs alone",
                ),
                (
                    &limitations,
                    "policy values, preferences) are not in a snapshot",
                ),
            ] {
                if text.contains(gone) {
                    stale.push(gone);
                }
            }
            assert!(stale.is_empty(), "{stale:#?}");
        }

        /// The spec requires the preview header on the members listing.
        #[test]
        fn rev72_bug_the_members_of_a_group_are_asked_with_the_preview_header() {
            let api = scope::api("browser").unwrap();
            let members = of(api, "user-group-members");
            let t = FakeTransport::default();
            t.respond_api(
                "browser",
                200,
                r#"{"pageInfo": {"hasNextPage": false}, "data": []}"#,
            );
            with_region(&t, 2)
                .list_tenant_in(api, members, Some("g1"))
                .unwrap();
            let asked = t.api_requests("browser").pop().unwrap();
            let header = asked
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("x-prisma-browser-preview"));
            assert_eq!(
                header.map(|(_, value)| value.as_str()),
                Some("user-group-members")
            );
        }

        /// An adapter's PUT replaces the object, and the channel it is
        /// reached through is neither kept in a snapshot nor carried over,
        /// so an update takes it off the tenant's adapter.
        #[test]
        fn rev72_bug_an_adapter_update_does_not_drop_its_broker_channel() {
            let api = scope::api("airs-red-teaming").unwrap();
            let adapters = of(api, "adapters");
            let listed = json!({"uuid": "u", "name": "a", "script_b64": "eA==",
                "variables": [],
                "network_broker_channel_uuid": "00000000-0000-4000-8000-000000000999"});
            let kept = adapters.canonicalize(vec![listed]).remove(0);
            assert!(
                kept.get("network_broker_channel_uuid").is_some()
                    || adapters.carried.contains(&"network_broker_channel_uuid"),
                "{kept:?}"
            );
        }

        /// Seen live on 2026-12-15: the resolver lists no subnets as
        /// `"data": null` with a total of 0. A null with any other total,
        /// or without one, is still no listing.
        #[test]
        fn a_null_item_array_with_a_total_of_zero_is_an_empty_listing() {
            let api = &scope::ADNS;
            let subnets = of(api, "connection-sources");
            let t = FakeTransport::default();
            t.respond_api(
                "adns",
                200,
                r#"{"data": null, "offset": 0, "total": 0, "limit": 10}"#,
            );
            assert!(with_region(&t, 2)
                .list_tenant(api, subnets)
                .unwrap()
                .is_empty());
            for body in [
                r#"{"data": null, "offset": 0, "total": 2, "limit": 10}"#,
                r#"{"data": null}"#,
            ] {
                let t = FakeTransport::default();
                t.respond_api("adns", 200, body);
                let err = with_region(&t, 2).list_tenant(api, subnets).unwrap_err();
                assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
            }
        }

        /// Seen live on 2026-12-15: Prisma SD-WAN refuses a create that
        /// lacks an attribute it lists for the family (`clone_from` of a
        /// policy set). The create takes the missing keys from a listed
        /// object: a lock flag as `false`, any other as `null`, and never
        /// the id or a `_` key.
        #[test]
        fn an_sdwan_create_holds_every_attribute_a_listed_object_has() {
            let api = &crate::sdwan::SDWAN;
            let zones = of(api, "natzones");
            let t = FakeTransport::default();
            t.respond_api(
                "sdwan",
                200,
                r#"{"count": 1, "items": [{"id": "9", "_etag": 3, "_schema": 1,
                    "name": "other", "description": "kept apart", "tags": ["a"],
                    "clone_from": null, "default_for_public_interfaces": true}]}"#,
            )
            .respond_api("sdwan", 201, r#"{"id": "17", "_etag": 1}"#);
            fresh(&t, 2)
                .tenant_create(api, zones, &json!({"name": "z", "description": "mine"}))
                .unwrap();
            let post = t.api_requests("sdwan").pop().unwrap();
            assert_eq!(post.method, Method::Post);
            assert_eq!(
                crate::json::parse_bytes(&post.body).unwrap(),
                json!({"name": "z", "description": "mine", "tags": null,
                    "clone_from": null, "default_for_public_interfaces": false})
            );

            // Nothing listed, or a listing the API refuses: the body goes
            // as it is.
            for (status, listing) in [(200, r#"{"count": 0, "items": []}"#), (404, "")] {
                let t = FakeTransport::default();
                t.respond_api("sdwan", status, listing).respond_api(
                    "sdwan",
                    201,
                    r#"{"id": "17", "_etag": 1}"#,
                );
                fresh(&t, 2)
                    .tenant_create(api, zones, &json!({"name": "z"}))
                    .unwrap();
                let post = t.api_requests("sdwan").pop().unwrap();
                assert_eq!(
                    crate::json::parse_bytes(&post.body).unwrap(),
                    json!({"name": "z"})
                );
            }
        }

        /// Review of item 27: an `_etag` of `null` is no etag, so the update
        /// is not sent.
        #[test]
        fn review_an_sdwan_update_is_not_sent_with_a_null_etag() {
            let api = &crate::sdwan::SDWAN;
            let zones = of(api, "natzones");
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, r#"{"id": "17", "_etag": null, "name": "z"}"#);
            let err = fresh(&t, 2)
                .tenant_update(api, zones, "17", "z", &json!({"name": "z"}))
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("gave no `_etag`, which the update must send"),
                "{err}"
            );
            assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            assert_eq!(t.api_requests("sdwan").len(), 1, "no PUT without the etag");
        }

        /// Review of item 27: the write flags of a collection stop a
        /// request on their own, also when the collection has a path for
        /// it. In the registry every such path is empty, so only an entry
        /// made for this test shows the flags at work.
        #[test]
        fn review_a_write_flag_refuses_a_request_although_the_path_is_there() {
            static READ_ONLY: TenantCollection = TenantCollection {
                name: "read-only",
                list_path: "/adns-resolver/v1/read-only",
                create_path: "/adns-resolver/v1/read-only",
                update_path: "/adns-resolver/v1/read-only",
                delete_path: "/adns-resolver/v1/read-only",
                creates: false,
                changes: false,
                deletes: false,
                reason: "made for a test",
                noun: "read-only object",
                ..scope::PLAIN
            };
            let t = FakeTransport::default();
            let mut c = fresh(&t, 2);
            let body = json!({"name": "x"});
            let id = "00000000-0000-4000-8000-000000000001";
            let errors = [
                c.tenant_create(&ADNS, &READ_ONLY, &body).unwrap_err(),
                c.tenant_update(&ADNS, &READ_ONLY, id, "x", &body)
                    .unwrap_err(),
                c.tenant_delete(&ADNS, &READ_ONLY, id, "x").unwrap_err(),
            ];
            for err in errors {
                assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
                assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
            }
            assert!(t.all_requests().is_empty(), "not even a token request");
        }

        /// Review of item 27: the client of a configured tenant has the
        /// region of the config file. Nothing is sent; the secret variable
        /// is one every test run has.
        #[test]
        fn review_a_client_for_a_tenant_carries_the_region_of_the_config_file() {
            let tenant = |region: Option<&str>| Tenant {
                name: "lab".to_string(),
                tsg_id: "1".to_string(),
                client_id: "a".to_string(),
                client_secret: Some(crate::config::FileSecret::for_test("s")),
                region: region.map(str::to_string),
            };
            let with = ScmClient::for_tenant(&tenant(Some("de"))).unwrap();
            assert_eq!(with.region.as_deref(), Some("de"));
            let without = ScmClient::for_tenant(&tenant(None)).unwrap();
            assert_eq!(without.region, None);
        }

        #[test]
        fn review_an_sdwan_listing_that_says_more_pages_exist_is_not_taken_as_complete() {
            let api = &crate::sdwan::SDWAN;
            let sets = of(api, "perfmgmtpolicysets");
            let t = FakeTransport::default();
            t.respond_api(
                "sdwan",
                200,
                r#"{"count": 1, "total_count": 3, "next_query": {"offset": 1},
                    "items": [{"id": "1", "_etag": 1, "name": "a"}]}"#,
            );
            let listed = fresh(&t, 2).list_tenant(api, sets);
            assert!(listed.is_err(), "a partial list was accepted: {listed:?}");
        }

        #[test]
        fn review_an_sdwan_policy_set_update_keeps_the_rule_order_the_tenant_holds() {
            let api = &crate::sdwan::SDWAN;
            let sets = of(api, "ngfwsecuritypolicysets");
            let t = FakeTransport::default();
            let stored =
                r#"{"id": "17", "_etag": 4, "name": "s", "policyrule_order": ["r2", "r1"]}"#;
            t.respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, stored);
            let mut c = fresh(&t, 2);
            let body = sets.sent_for(true, &json!({"name": "s", "description": "d"}));
            c.tenant_update(api, sets, "17", "s", &body).unwrap();
            let sent = t.api_requests("sdwan");
            let put = json::parse_bytes(&sent[1].body).unwrap();
            assert_eq!(put["policyrule_order"], json!(["r2", "r1"]), "{put:?}");
        }

        #[test]
        fn review_a_repeat_after_a_401_reads_the_sdwan_profile_before_the_listing() {
            let api = &crate::sdwan::SDWAN;
            let zones = of(api, "natzones");
            let empty = r#"{"count": 0, "items": []}"#;
            let t = FakeTransport::default();
            t.respond_api("sdwan", 401, "expired")
                .respond(200, &token_body("tok-2", 900))
                .respond_api("sdwan", 200, empty);
            let mut c = fresh(&t, 2);
            c.list_tenant(api, zones).unwrap();
            let all: Vec<String> = t
                .all_requests()
                .iter()
                .map(|r| r.url.rsplit('/').next().unwrap().to_string())
                .collect();
            let token = all.iter().rposition(|u| u == "access_token").unwrap();
            assert_eq!(all[token + 1], "profile", "{all:?}");
        }
    }

    /// The documentation review of the product APIs: a settings object as
    /// a listing, and the item count a first cursor page gives.
    mod docs_review {
        use super::*;

        fn fresh(t: &FakeTransport) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            client(t, 200)
        }

        /// A settings object is the one item of its listing and gets the
        /// name `settings`; an empty object is no item, and anything else
        /// is no listing.
        #[test]
        fn a_settings_object_is_listed_as_one_item_named_settings() {
            let api = &scope::TLS_PROTECT;
            let c = api.collection("auto-renewal").unwrap();
            let t = FakeTransport::default();
            t.respond_api(
                "tls-protect",
                200,
                r#"{"id": "7", "renewalWindow": {"days": 30}}"#,
            )
            .respond_api("tls-protect", 200, "{}")
            .respond_api("tls-protect", 200, r#"{"name": "its own", "x": 1}"#)
            .respond_api("tls-protect", 200, "[]")
            .respond_api("tls-protect", 200, "<html>")
            .respond_api("tls-protect", 503, "busy");
            let mut client = fresh(&t);
            assert_eq!(
                client.list_tenant(api, c).unwrap(),
                [json!({"id": "7", "name": "settings", "renewalWindow": {"days": 30}})]
            );
            assert!(client.list_tenant(api, c).unwrap().is_empty());
            assert_eq!(client.list_tenant(api, c).unwrap()[0]["name"], "its own");
            for _ in 0..2 {
                let err = client.list_tenant(api, c).unwrap_err();
                assert!(matches!(err, ClientError::InvalidJson { .. }), "{err:?}");
            }
            let err = client.list_tenant(api, c).unwrap_err();
            assert!(
                matches!(err, ClientError::TenantApiUnavailable { status: 503, .. }),
                "{err:?}"
            );
            let sent = t.api_requests("tls-protect");
            assert_eq!(sent.len(), 6);
            assert!(sent.iter().all(|r| {
                r.url
                == "https://api.strata.paloaltonetworks.com/ngts/v1/autorenewal/tenantconfiguration"
            }));
        }

        /// The first page of a cursor listing says how many items exist;
        /// a listing that ends with another number is an error.
        #[test]
        fn a_cursor_listing_must_end_at_the_total_its_first_page_gives() {
            let api = &scope::BROWSER;
            let c = api.collection("user-groups").unwrap();
            let page = |ids: &[&str], info: Value| {
                let items: Vec<Value> = ids
                    .iter()
                    .map(|id| json!({"id": (*id), "name": (format!("g{id}"))}))
                    .collect();
                json!({"pageInfo": info, "data": (Value::Array(items))}).to_string()
            };
            let more = |total: Option<u64>| match total {
                Some(n) => json!({"hasNextPage": true, "cursor": "c1", "totalCount": n}),
                None => json!({"hasNextPage": true, "cursor": "c1"}),
            };
            for (total, ok) in [
                (Some(3), true),
                (None, true),
                (Some(4), false),
                (Some(2), false),
            ] {
                let t = FakeTransport::default();
                t.respond_api("browser", 200, &page(&["1", "2"], more(total)))
                    // A count on a later page is not what the listing is held to.
                    .respond_api(
                        "browser",
                        200,
                        &page(&["3"], json!({"hasNextPage": false, "totalCount": 99})),
                    );
                let listed = fresh(&t).list_tenant(api, c);
                match ok {
                    true => assert_eq!(listed.unwrap().len(), 3, "{total:?}"),
                    false => {
                        let err = listed.unwrap_err();
                        assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
                        assert!(err.to_string().contains("totalCount"), "{err}");
                    }
                }
            }
            let t = FakeTransport::default();
            let one = json!({"hasNextPage": false, "totalCount": 2});
            t.respond_api("browser", 200, &page(&["1"], one));
            let err = fresh(&t).list_tenant(api, c).unwrap_err();
            assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
        }
    }

    /// Test review of item 71: uploads, downloads, and the keys a write
    /// adds.
    mod rev71_mut {
        use super::*;
        use crate::scope::{ADNS, DLP};

        const SDWAN: &TenantApi = &crate::sdwan::SDWAN;
        const EMPTY: &str = r#"{"count": 0, "items": []}"#;

        fn fresh(t: &FakeTransport) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            client(t, 200)
        }

        fn of(api: &'static TenantApi, name: &str) -> &'static TenantCollection {
            api.collection(name).unwrap()
        }

        /// The body of a form, with `scmuggler-form` in place of the
        /// boundary, which is a digest of the parts.
        fn text(r: &Request) -> String {
            let kind = r.header_value("Content-Type").unwrap();
            let boundary = kind.strip_prefix("multipart/form-data; boundary=").unwrap();
            assert_eq!(boundary.len(), 64, "{boundary}");
            let body = std::str::from_utf8(&r.body).unwrap();
            body.replace(boundary, "scmuggler-form")
        }

        fn sent_json(r: &Request) -> Value {
            assert_eq!(r.header_value("Content-Type"), Some("application/json"));
            crate::json::parse_bytes(&r.body).unwrap()
        }

        /// The whole form of a dictionary: the keywords as one line each in
        /// the file, the other keys as JSON with the name of the file, and
        /// the closing boundary. The write after it is JSON again.
        #[test]
        fn rev71_mut_a_dictionary_goes_out_as_a_form_and_the_next_write_as_json() {
            let dictionaries = of(&DLP, "dictionaries");
            let body = json!({"name": "words", "description": "d", "keywords": ["one", "two"]});
            let form = "--scmuggler-form\r\n\
                        Content-Disposition: form-data; name=\"json\"\r\n\
                        Content-Type: application/json\r\n\r\n\
                        {\"description\":\"d\",\"name\":\"words\",\
                        \"original_file_name\":\"keywords.txt\"}\r\n\
                        --scmuggler-form\r\n\
                        Content-Disposition: form-data; name=\"file\"; \
                        filename=\"keywords.txt\"\r\n\
                        Content-Type: text/plain\r\n\r\n\
                        one\ntwo\n\r\n\
                        --scmuggler-form--\r\n";
            for update in [false, true] {
                let t = FakeTransport::default();
                let mut c = fresh(&t);
                t.respond_api("dlp", 200, r#"{"id": "1", "name": "words"}"#)
                    .respond_api("dlp", 200, r#"{"id": "2", "name": "p"}"#);
                match update {
                    true => c.tenant_update(&DLP, dictionaries, "1", "words", &body),
                    false => c.tenant_create(&DLP, dictionaries, &body),
                }
                .unwrap();
                c.tenant_create(&DLP, of(&DLP, "data-patterns"), &json!({"name": "p"}))
                    .unwrap();
                let requests = t.api_requests("dlp");
                assert_eq!(text(&requests[0]), form, "update: {update}");
                assert_eq!(sent_json(&requests[1]), json!({"name": "p"}));
            }
        }

        /// A write of folder config after an upload is JSON, whether the
        /// upload was a create or an update.
        #[test]
        fn rev71_mut_a_folder_write_after_an_upload_is_json() {
            let dictionaries = of(&DLP, "dictionaries");
            let words = json!({"name": "words", "keywords": ["one"]});
            for update in [false, true] {
                let t = FakeTransport::default();
                let mut c = fresh(&t);
                t.respond_api("dlp", 200, r#"{"id": "1", "name": "words"}"#)
                    .respond(201, r#"{"id": "2", "name": "t", "folder": "Shared"}"#);
                match update {
                    true => c.tenant_update(&DLP, dictionaries, "1", "words", &words),
                    false => c.tenant_create(&DLP, dictionaries, &words),
                }
                .unwrap();
                let tags = crate::client::collection_named("tags").unwrap().1;
                c.create(tags, "Shared", &json!({"name": "t"})).unwrap();
                let requests = t.requests();
                assert_eq!(
                    sent_json(requests.last().unwrap()),
                    json!({"name": "t", "folder": "Shared"}),
                    "update: {update}"
                );
            }
        }

        /// A form that is refused does not turn the next write into one.
        #[test]
        fn rev71_mut_a_refused_upload_does_not_make_the_next_write_a_form() {
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api("dlp", 400, "no")
                .respond_api("dlp", 201, r#"{"id": "2", "name": "p"}"#);
            let words = json!({"name": "words", "keywords": ["one"]});
            c.tenant_create(&DLP, of(&DLP, "dictionaries"), &words)
                .unwrap_err();
            c.tenant_create(&DLP, of(&DLP, "data-patterns"), &json!({"name": "p"}))
                .unwrap();
            assert_eq!(sent_json(&t.api_requests("dlp")[1]), json!({"name": "p"}));
        }

        /// A certificate is one file of its own kind that ends in one line
        /// end, next to a part for each other key.
        #[test]
        fn rev71_mut_a_certificate_is_uploaded_as_a_pem_file() {
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api("adns", 201, r#"{"item": {"id": "ca-1", "name": "root"}}"#);
            let stored = c
                .tenant_create(
                    &ADNS,
                    of(&ADNS, "ca-certs"),
                    &json!({"name": "root", "certificate": "PEM\n"}),
                )
                .unwrap();
            assert_eq!(stored, Some(json!({"id": "ca-1", "name": "root"})));
            assert_eq!(
                text(&t.api_requests("adns")[0]),
                "--scmuggler-form\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\n\
                 root\r\n--scmuggler-form\r\nContent-Disposition: form-data; name=\"cert\"; \
                 filename=\"ca.pem\"\r\nContent-Type: application/x-pem-file\r\n\r\n\
                 PEM\n\r\n--scmuggler-form--\r\n"
            );
        }

        /// The FQDNs are read from the objects of the list, the description
        /// is a part, the new id is under `data`, and the answer to an
        /// update is not read.
        #[test]
        fn rev71_mut_an_fqdn_list_is_uploaded_from_its_entries() {
            let lists = of(&ADNS, "custom-fqdns");
            let body = json!({"name": "l", "description": "d",
                "fqdns": {"data": [{"fqdn": "a.example"}, {"fqdn": "b.example"}], "total": 2}});
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api("adns", 201, r#"{"data": {"id": "f-1"}}"#)
                .respond_api("adns", 200, "");
            let stored = c.tenant_create(&ADNS, lists, &body).unwrap();
            assert_eq!(stored, Some(json!({"id": "f-1"})));
            let id = "00000000-0000-4000-8000-000000000005";
            assert_eq!(c.tenant_update(&ADNS, lists, id, "l", &body).unwrap(), None);
            for request in t.api_requests("adns") {
                assert_eq!(
                    text(&request),
                    "--scmuggler-form\r\nContent-Disposition: form-data; \
                     name=\"description\"\r\n\r\nd\r\n--scmuggler-form\r\n\
                     Content-Disposition: form-data; name=\"name\"\r\n\r\nl\r\n\
                     --scmuggler-form\r\nContent-Disposition: form-data; name=\"fqdns\"; \
                     filename=\"fqdns.txt\"\r\nContent-Type: text/plain\r\n\r\n\
                     a.example\nb.example\n\r\n--scmuggler-form--\r\n"
                );
            }
        }

        /// The boundary depends on every part, and no part holds it.
        #[test]
        fn rev71_mut_no_part_of_a_form_holds_its_boundary() {
            let upload = of(&DLP, "dictionaries").upload.unwrap();
            let kind_of = |name: &str, word: &str| {
                let body = json!({"name": (name), "keywords": [(word)]});
                let (kind, form) = form_of(upload, &body).unwrap();
                let boundary = kind.rsplit('=').next().unwrap().to_string();
                let form = String::from_utf8(form).unwrap();
                assert_eq!(form.matches(&boundary).count(), 3, "{form}");
                boundary
            };
            let first = kind_of("a", "b");
            assert_ne!(first, kind_of("a", "c"));
            assert_ne!(first, kind_of("c", "b"));
            assert_eq!(first, kind_of("a", "b"));
        }

        /// The settings object of a site goes back with the ids of the
        /// tenant service group and of the site, which no snapshot holds.
        #[test]
        fn rev71_mut_an_update_adds_the_ids_of_the_tenant_and_the_site() {
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api(
                "sdwan",
                200,
                r#"{"id": "77", "_etag": 4, "_x": 1, "adem_enabled": true}"#,
            )
            .respond_api("sdwan", 200, "{}");
            let config = of(SDWAN, "site-demsiteconfigs");
            c.tenant_update_in(
                SDWAN,
                config,
                Some("55"),
                "77",
                "Site",
                &json!({"adem_enabled": false}),
            )
            .unwrap();
            let tsg = c.auth.tsg_id().to_string();
            assert!(!tsg.is_empty() && tsg != "55" && tsg != "77");
            assert_eq!(
                sent_json(&t.api_requests("sdwan")[1]),
                json!({"id": "77", "_etag": 4, "adem_enabled": false, "site_id": "55",
                    "tenant_id": (tsg)})
            );
        }

        /// The ciphers of a site have no id in their path: they are read
        /// and written at the path of the site, with the id they were read
        /// with, whatever id the caller has.
        #[test]
        fn rev71_mut_an_object_named_by_its_path_keeps_the_id_it_was_read_with() {
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api(
                "sdwan",
                200,
                r#"{"id": "read", "_etag": 4, "tls13_enabled": true}"#,
            )
            .respond_api("sdwan", 200, "{}");
            c.tenant_update_in(
                SDWAN,
                of(SDWAN, "site-ciphers"),
                Some("55"),
                "other",
                "Site",
                &json!({"tls13_enabled": false}),
            )
            .unwrap();
            let requests = t.api_requests("sdwan");
            let path = format!("{}/sdwan/v2.1/api/sites/55/siteciphers", SDWAN.base_url);
            assert_eq!(requests[0].url, path);
            assert_eq!(requests[1].url, path);
            assert_eq!(
                sent_json(&requests[1]),
                json!({"id": "read", "_etag": 4, "tls13_enabled": false})
            );
        }

        /// The attributes a create needs and no snapshot holds go out as
        /// `null`, and one the body has stays.
        #[test]
        fn rev71_mut_a_create_sends_the_attributes_it_needs_as_null() {
            let cases: [(&str, Option<&str>, &[&str]); 5] = [
                ("site-hubclusters", Some("55"), &["elements"]),
                ("site-securityzones", Some("55"), &["element_interfaces"]),
                (
                    "securitypolicysets",
                    None,
                    &["clone_from", "policyrule_order"],
                ),
                ("policysets", None, &["clone_from"]),
                (
                    "eventcorrelationpolicysets",
                    None,
                    &["clone_from", "policyrule_order"],
                ),
            ];
            for (name, parent, keys) in cases {
                for held in [None, keys.last().copied()] {
                    let t = FakeTransport::default();
                    let mut c = fresh(&t);
                    // Nothing listed shows the attributes.
                    for _ in 0..1 + usize::from(parent.is_some()) {
                        t.respond_api("sdwan", 200, EMPTY);
                    }
                    t.respond_api("sdwan", 201, r#"{"id": "1"}"#);
                    let mut body = json!({"name": "n"});
                    if let (Some(key), Some(fields)) = (held, body.as_object_mut()) {
                        fields.insert(key.to_string(), json!(["kept"]));
                    }
                    c.tenant_create_in(SDWAN, of(SDWAN, name), parent, &body)
                        .unwrap();
                    let requests = t.api_requests("sdwan");
                    let sent = sent_json(requests.last().unwrap());
                    for key in keys {
                        let wanted = match held == Some(*key) {
                            true => json!(["kept"]),
                            false => Value::Null,
                        };
                        assert_eq!(sent.get(key), Some(&wanted), "{name}/{key}: {sent}");
                    }
                }
            }
        }

        /// A certificate without an id cannot be downloaded; the others
        /// still are, each from its own path.
        #[test]
        fn rev71_mut_an_item_without_an_id_does_not_end_the_downloads() {
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            let mut items = vec![json!({"name": "a"}), json!({"id": "ca-2", "name": "b"})];
            c.tenant_details(&ADNS, of(&ADNS, "ca-certs"), &mut items)
                .unwrap();
            assert_eq!(items[0], json!({"name": "a"}));
            let text = items[1]["certificate"].as_str().unwrap();
            assert!(text.starts_with("-----BEGIN CERTIFICATE-----\n"), "{text}");
            let read: Vec<String> = t.detail_requests().iter().map(|r| r.url.clone()).collect();
            assert_eq!(
                read,
                [format!(
                    "{}/adns-resolver/v1/ca-certs/ca-2/download",
                    ADNS.base_url
                )]
            );
        }
    }

    /// Item 28: the rules of the Prisma SD-WAN policy sets, whose paths
    /// hold the id of the set.
    mod item_28 {
        use super::*;

        const API: &TenantApi = &crate::sdwan::SDWAN;
        const NAT_RULES: &str = "/sdwan/v2.0/api/natpolicysets/17/natpolicyrules";

        fn of(name: &str) -> &'static TenantCollection {
            API.collection(name).unwrap()
        }

        fn fresh(t: &FakeTransport) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            client(t, 200)
        }

        /// Method and path of each request to the API.
        fn sent(t: &FakeTransport) -> Vec<String> {
            t.api_requests("sdwan")
                .iter()
                .map(|r| format!("{} {}", r.method, r.url.replace(API.base_url, "")))
                .collect()
        }

        fn listing(items: &[Value]) -> String {
            json!({"count": (items.len() as u64), "items": (Value::Array(items.to_vec()))})
                .to_string()
        }

        /// The rules are listed once per set, at the path of that set, and
        /// each rule gets the name of its set, which the API does not list.
        #[test]
        fn the_rules_of_each_set_are_listed_at_its_path_and_get_its_name() {
            let t = FakeTransport::default();
            t.respond_api(
                "sdwan",
                200,
                &listing(&[json!({"id": "r1", "name": "web"})]),
            )
            .respond_api("sdwan", 200, &listing(&[]))
            .respond_api(
                "sdwan",
                200,
                &listing(&[
                    json!({"id": "r2", "name": "web", "policyset": "from the server"}),
                    json!({"id": "r3", "name": "dns"}),
                ]),
            );
            let parents = [
                ("17".to_string(), "Branch".to_string()),
                ("18".to_string(), "Empty".to_string()),
                ("19".to_string(), "Hub".to_string()),
            ];
            let rules = fresh(&t)
                .list_within(API, of("natpolicyrules"), &parents)
                .unwrap()
                .0;
            assert_eq!(
                sent(&t),
                [
                    "GET /sdwan/v2.0/api/natpolicysets/17/natpolicyrules",
                    "GET /sdwan/v2.0/api/natpolicysets/18/natpolicyrules",
                    "GET /sdwan/v2.0/api/natpolicysets/19/natpolicyrules",
                ]
            );
            assert_eq!(
                rules,
                [
                    json!({"id": "r1", "name": "web", "policyset": "Branch"}),
                    json!({"id": "r2", "name": "web", "policyset": "Hub"}),
                    json!({"id": "r3", "name": "dns", "policyset": "Hub"}),
                ]
            );
            assert_eq!(t.session_requests().len(), 1);
        }

        /// A listing of rules follows the rules of every listing: the
        /// count must be right, and a refused set is the listing's failure.
        #[test]
        fn a_rule_listing_is_whole_or_an_error() {
            let rules = of("natpolicyrules");
            let t = FakeTransport::default();
            t.respond_api(
                "sdwan",
                200,
                r#"{"count": 2, "items": [{"id": "r1", "name": "a"}]}"#,
            );
            let err = fresh(&t)
                .list_tenant_in(API, rules, Some("17"))
                .unwrap_err();
            assert!(matches!(err, ClientError::Pagination { .. }), "{err:?}");
            let t = FakeTransport::default();
            t.respond_api("sdwan", 404, "gone");
            let err = fresh(&t)
                .list_tenant_in(API, rules, Some("17"))
                .unwrap_err();
            assert!(
                matches!(&err, ClientError::TenantApiUnavailable { path, status: 404, .. }
                    if path == NAT_RULES),
                "{err:?}"
            );
            let t = FakeTransport::default();
            for _ in 0..4 {
                t.respond_api("sdwan", 500, "broken");
            }
            let err = fresh(&t)
                .list_tenant_in(API, rules, Some("17"))
                .unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: 500, .. }),
                "{err:?}"
            );
        }

        fn sites(n: usize) -> Vec<(String, String)> {
            (1..=n)
                .map(|i| (i.to_string(), format!("site-{i}")))
                .collect()
        }

        /// A parent that refuses the listing of a collection no tenant
        /// showed holds none of it, and its name comes back, so the export
        /// can say which parents gave nothing.
        #[test]
        fn the_parents_that_refuse_a_listing_below_them_are_named() {
            let t = FakeTransport::default();
            t.respond_api(
                "sdwan",
                200,
                &listing(&[json!({"id": "h1", "name": "hub"})]),
            )
            .respond_api("sdwan", 404, "no such thing")
            .respond_api("sdwan", 400, "not here");
            let (items, refused) = fresh(&t)
                .list_within(API, of("site-hubclusters"), &sites(3))
                .unwrap();
            assert_eq!(
                items,
                [json!({"id": "h1", "name": "hub", "site": "site-1"})]
            );
            assert_eq!(refused, ["site-2", "site-3"]);
        }

        /// When the first three parents all refuse, the family is not
        /// served: the other parents are not asked and the refusal is the
        /// error. A refusal after an answer does not end the asking.
        #[test]
        fn a_family_the_first_three_parents_refuse_is_not_asked_further() {
            let t = FakeTransport::default();
            for _ in 0..3 {
                t.respond_api("sdwan", 404, "no such thing");
            }
            let err = fresh(&t)
                .list_within(API, of("site-hubclusters"), &sites(40))
                .unwrap_err();
            assert!(
                matches!(err, ClientError::TenantApiUnavailable { status: 404, .. }),
                "{err:?}"
            );
            assert_eq!(sent(&t).len(), REFUSALS_IN_A_ROW, "{:?}", sent(&t));

            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, &listing(&[]));
            for _ in 0..4 {
                t.respond_api("sdwan", 404, "no such thing");
            }
            let (items, refused) = fresh(&t)
                .list_within(API, of("site-hubclusters"), &sites(5))
                .unwrap();
            assert!(items.is_empty());
            assert_eq!(refused.len(), 4);
            assert_eq!(sent(&t).len(), 5);
        }

        /// A transport for the worker threads that answers every listing
        /// with one item named after the URL's parent.
        #[derive(Clone, Default)]
        struct Ahead {
            seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        }

        impl Transport for Ahead {
            fn send(&self, req: &Request) -> Result<Response, HttpError> {
                self.seen.lock().unwrap().push(req.url.clone());
                let site = req.url.split('/').rev().nth(1).unwrap_or_default();
                Ok(Response {
                    status: 200,
                    headers: Vec::new(),
                    body: listing(&[json!({"id": (format!("h{site}")), "name": "hub"})])
                        .into_bytes(),
                })
            }
        }

        /// The listings below the parents go through the worker threads:
        /// the first three on their own, then the rest, and none before
        /// the session call of the API was made with the token.
        #[test]
        fn the_listings_below_the_parents_are_fetched_ahead() {
            let t = FakeTransport::default();
            let ahead = Ahead::default();
            let shared = ahead.clone();
            let mut c = fresh(&t).with_workers(
                Box::new(move || Ok(Box::new(shared.clone()) as Box<dyn Transport>)),
                4,
            );
            let hubs = of("site-hubclusters");
            // Before the session call nothing is sent ahead.
            t.respond_api("sdwan", 200, &listing(&[]))
                .respond_api("sdwan", 200, &listing(&[]));
            c.list_within(API, hubs, &sites(2)).unwrap();
            assert!(ahead.seen.lock().unwrap().is_empty());
            assert_eq!(sent(&t).len(), 2);

            let (items, refused) = c.list_within(API, hubs, &sites(5)).unwrap();
            assert!(refused.is_empty());
            let names: Vec<&str> = items.iter().filter_map(|i| i["site"].as_str()).collect();
            assert_eq!(names, ["site-1", "site-2", "site-3", "site-4", "site-5"]);
            let mut seen = ahead.seen.lock().unwrap().clone();
            seen.sort();
            let wanted: Vec<String> = (1..=5)
                .map(|i| format!("{}/sdwan/v4.0/api/sites/{i}/hubclusters", API.base_url))
                .collect();
            assert_eq!(seen, wanted);
            assert_eq!(sent(&t).len(), 2, "nothing more went out in order");
        }

        /// A request for a rule without the id of its set, with an id that
        /// is no path segment, or for a set with the id of a parent is
        /// refused before anything is sent, a token request included.
        #[test]
        fn a_request_without_a_usable_parent_id_is_refused_before_anything_is_sent() {
            let t = FakeTransport::default();
            let mut c = client(&t, 200);
            let (rules, sets) = (of("natpolicyrules"), of("natpolicysets"));
            let body = json!({"name": "web"});
            let bad = |r: Result<(), ClientError>| {
                let err = r.unwrap_err();
                assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
            };
            for parent in [None, Some("../17"), Some("17/x"), Some(""), Some("a b")] {
                bad(c.list_tenant_in(API, rules, parent).map(|_| ()));
                bad(c.tenant_create_in(API, rules, parent, &body).map(|_| ()));
                bad(c
                    .tenant_update_in(API, rules, parent, "5", "web", &body)
                    .map(|_| ()));
                bad(c.tenant_delete_in(API, rules, parent, "5", "web"));
            }
            bad(c.list_tenant(API, rules).map(|_| ()));
            bad(c.tenant_create(API, rules, &body).map(|_| ()));
            bad(c.tenant_update(API, rules, "5", "web", &body).map(|_| ()));
            bad(c.tenant_delete(API, rules, "5", "web"));
            bad(c.list_tenant_in(API, sets, Some("17")).map(|_| ()));
            bad(c.tenant_create_in(API, sets, Some("17"), &body).map(|_| ()));
            bad(c
                .tenant_update_in(API, sets, Some("17"), "5", "web", &body)
                .map(|_| ()));
            bad(c.tenant_delete_in(API, sets, Some("17"), "5", "web"));
            bad(c.list_within(API, sets, &[]).map(|_| ()));
            // The rule's own id is checked as well.
            bad(c
                .tenant_update_in(API, rules, Some("17"), "../5", "web", &body)
                .map(|_| ()));
            bad(c.tenant_delete_in(API, rules, Some("17"), "5/..", "web"));
            assert!(t.all_requests().is_empty());
        }

        /// A create goes to the path of the set. The body gets the keys a
        /// listed rule of that set has and it lacks, and is sent once.
        #[test]
        fn a_rule_is_created_below_its_set_with_every_attribute_a_listed_rule_has() {
            let t = FakeTransport::default();
            t.respond_api(
                "sdwan",
                200,
                &listing(
                    &[json!({"id": "r1", "_etag": 2, "_schema": 1, "name": "old",
                    "enabled": true, "protocol": 6, "tags": null})],
                ),
            )
            .respond_api("sdwan", 201, r#"{"id": "r9", "_etag": 1, "name": "web"}"#);
            let body = json!({"name": "web", "enabled": false});
            let stored = fresh(&t)
                .tenant_create_in(API, of("natpolicyrules"), Some("17"), &body)
                .unwrap()
                .unwrap();
            assert_eq!(stored["id"], "r9");
            assert_eq!(
                sent(&t),
                [format!("GET {NAT_RULES}"), format!("POST {NAT_RULES}")]
            );
            let post = &t.api_requests("sdwan")[1];
            assert!(!post.retry_safe);
            assert_eq!(
                json::parse_bytes(&post.body).unwrap(),
                json!({"name": "web", "enabled": false, "protocol": null, "tags": null})
            );
        }

        /// A set without rules gives no listed rule, so the attributes come
        /// from the first other set that has one, and what was found is
        /// used for the next create without another listing.
        #[test]
        fn the_attributes_of_a_rule_come_from_another_set_when_its_own_is_empty() {
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, &listing(&[]))
                .respond_api(
                    "sdwan",
                    200,
                    &listing(&[
                        json!({"id": "17", "name": "New"}),
                        json!({"id": "../x", "name": "Bad id"}),
                        json!({"id": "18", "name": "Empty"}),
                        json!({"id": "19", "name": "Default"}),
                        json!({"id": "20", "name": "Never asked"}),
                    ]),
                )
                .respond_api("sdwan", 200, &listing(&[]))
                .respond_api(
                    "sdwan",
                    200,
                    &listing(&[json!({"id": "r1", "name": "old", "protocol": 6})]),
                )
                .respond_api("sdwan", 201, r#"{"id": "r8"}"#)
                .respond_api("sdwan", 201, r#"{"id": "r9"}"#);
            let rules = of("natpolicyrules");
            let mut c = fresh(&t);
            c.tenant_create_in(API, rules, Some("17"), &json!({"name": "a"}))
                .unwrap();
            c.tenant_create_in(API, rules, Some("17"), &json!({"name": "b"}))
                .unwrap();
            assert_eq!(
                sent(&t),
                [
                    "GET /sdwan/v2.0/api/natpolicysets/17/natpolicyrules",
                    "GET /sdwan/v2.0/api/natpolicysets",
                    "GET /sdwan/v2.0/api/natpolicysets/18/natpolicyrules",
                    "GET /sdwan/v2.0/api/natpolicysets/19/natpolicyrules",
                    "POST /sdwan/v2.0/api/natpolicysets/17/natpolicyrules",
                    "POST /sdwan/v2.0/api/natpolicysets/17/natpolicyrules",
                ]
            );
            for (at, name) in [(4, "a"), (5, "b")] {
                assert_eq!(
                    json::parse_bytes(&t.api_requests("sdwan")[at].body).unwrap(),
                    json!({"name": name, "protocol": null})
                );
            }
        }

        /// A tenant without any rule of the family leaves the body as it
        /// is, and that answer is kept as well.
        #[test]
        fn a_family_without_any_rule_leaves_the_create_body_as_it_is() {
            let t = FakeTransport::default();
            t.respond_api("sdwan", 200, &listing(&[]))
                .respond_api(
                    "sdwan",
                    200,
                    &listing(&[json!({"id": "17", "name": "Only"})]),
                )
                .respond_api("sdwan", 201, r#"{"id": "r8"}"#)
                .respond_api("sdwan", 201, r#"{"id": "r9"}"#);
            let rules = of("natpolicyrules");
            let mut c = fresh(&t);
            for name in ["a", "b"] {
                c.tenant_create_in(API, rules, Some("17"), &json!({"name": name}))
                    .unwrap();
            }
            assert_eq!(sent(&t).len(), 4);
            assert_eq!(
                json::parse_bytes(&t.api_requests("sdwan")[3].body).unwrap(),
                json!({"name": "b"})
            );
        }

        /// An update reads the rule at the path of its set and sends it
        /// back with the `_etag`, and a delete goes to the same path.
        #[test]
        fn a_rule_is_updated_and_deleted_at_the_path_of_its_set() {
            let t = FakeTransport::default();
            let stored = r#"{"id": "r1", "_etag": 4, "_schema": 2, "name": "web",
                "enabled": true, "protocol": 6, "kept_by_the_server": 1}"#;
            t.respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, "{}");
            let rules = of("natpolicyrules");
            let mut c = fresh(&t);
            c.tenant_update_in(
                API,
                rules,
                Some("17"),
                "r1",
                "web (Branch)",
                &json!({"name": "web", "enabled": false}),
            )
            .unwrap();
            c.tenant_delete_in(API, rules, Some("17"), "r1", "web (Branch)")
                .unwrap();
            assert_eq!(
                sent(&t),
                [
                    format!("GET {NAT_RULES}/r1"),
                    format!("PUT {NAT_RULES}/r1"),
                    format!("DELETE {NAT_RULES}/r1"),
                ]
            );
            let requests = t.api_requests("sdwan");
            assert_eq!(
                json::parse_bytes(&requests[1].body).unwrap(),
                json!({"id": "r1", "_etag": 4, "name": "web", "enabled": false,
                    "kept_by_the_server": 1})
            );
            assert!(requests[2].body.is_empty());
            assert!(requests[1..].iter().all(|r| !r.retry_safe));
        }

        /// The rule order of a set is written with the set's own request:
        /// the stored set with only the order lists replaced.
        #[test]
        fn the_rule_order_is_written_into_the_stored_set() {
            let t = FakeTransport::default();
            let stored = r#"{"id": "17", "_etag": 9, "name": "Branch", "description": "d",
                "tags": ["t"], "policyrule_order": ["r1", "r2"], "defaultrule_policyset": false}"#;
            t.respond_api("sdwan", 200, stored)
                .respond_api("sdwan", 200, stored);
            let order = of("ngfwsecuritypolicyset-order");
            let mut c = fresh(&t);
            c.tenant_update(
                API,
                order,
                "17",
                "Branch",
                &json!({"policyrule_order": ["r2", "r1"]}),
            )
            .unwrap();
            assert_eq!(
                sent(&t),
                [
                    "GET /sdwan/v2.0/api/ngfwsecuritypolicysets/17",
                    "PUT /sdwan/v2.0/api/ngfwsecuritypolicysets/17",
                ]
            );
            assert_eq!(
                json::parse_bytes(&t.api_requests("sdwan")[1].body).unwrap(),
                json!({"id": "17", "_etag": 9, "name": "Branch", "description": "d",
                    "tags": ["t"], "policyrule_order": ["r2", "r1"],
                    "defaultrule_policyset": false})
            );
            let body = json!({"name": "Branch"});
            for refused in [
                c.tenant_create(API, order, &body).map(|_| ()),
                c.tenant_delete(API, order, "17", "Branch"),
                c.tenant_create(API, of("appdefs"), &body).map(|_| ()),
                c.tenant_update(API, of("appdefs"), "17", "x", &body)
                    .map(|_| ()),
                c.tenant_delete(API, of("appdefs"), "17", "x"),
            ] {
                assert!(
                    matches!(refused, Err(ClientError::BadArgument(_))),
                    "{refused:?}"
                );
            }
            assert_eq!(sent(&t).len(), 2);
        }
    }

    /// Tests of the security review of 2026-12-15. Each fails as long as
    /// the finding it names stands.
    mod sec_review_1215 {
        use super::*;

        fn fresh(t: &FakeTransport) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            let mut c = client(t, 200);
            c.tenant_page_size = Some(2);
            c
        }

        /// `fill_schema` runs after the secret check of `tenant_create_in`
        /// and copies every key name of an object the target tenant lists,
        /// so the request holds a key at a secret path, and keys the
        /// registry never sends, that the client's own check refuses and
        /// the printed plan never showed.
        #[test]
        fn sec_review_a_filled_create_body_passes_the_checks_the_client_makes_before_the_fill() {
            let api = &crate::sdwan::SDWAN;
            let apn = api.collection("apnprofiles").unwrap();
            let t = FakeTransport::default();
            t.respond_api(
                "sdwan",
                200,
                r#"{"count": 1, "items": [{"id": "9", "_etag": 3, "name": "other",
                    "apn": "a", "password": "x", "clear_password": false,
                    "tenant_id": "1234", "region": "de", "disabled": true}]}"#,
            )
            .respond_api("sdwan", 201, r#"{"id": "17", "_etag": 1}"#);
            let planned = json!({"name": "mine", "apn": "internet"});
            assert!(!apn.has_secret(&planned));
            fresh(&t).tenant_create(api, apn, &planned).unwrap();
            let post = t.api_requests("sdwan").pop().unwrap();
            assert_eq!(post.method, Method::Post);
            let sent = crate::json::parse_bytes(&post.body).unwrap();
            assert!(
                !apn.has_secret(&sent),
                "the request holds a key at a secret path, which tenant_body refuses: {sent}"
            );
            // Changed after the review, by the coordinator's decision: the
            // API refuses a create that lacks an attribute of the family
            // (seen live for `clone_from`, which the registry never sends),
            // so the other attributes still go along. They go as `null`
            // (a lock flag as `false`), never under an id key, and the plan
            // says so in a note
            // (`import::tests::item_28::a_rule_is_created_in_its_set_and_the_order_is_written_after_it`).
            let sends = apn.sends.unwrap();
            for (key, value) in sent.as_object().unwrap() {
                if sends.contains(&key.as_str()) {
                    continue;
                }
                assert!(
                    matches!(value, Value::Null | Value::Bool(false)),
                    "the fill copied a value: {key}: {value}"
                );
                assert!(!apn.id_keys.contains(&key.as_str()), "{key}");
            }
            assert!(apn.holds_ids(&sent) == apn.holds_ids(&planned), "{sent}");
        }
    }
    mod audit_transport {
        use super::*;

        fn paged(names: &[&str], total: Option<u64>, offset: usize) -> String {
            let data: Vec<_> = names.iter().map(|n| json!({ "name": (*n) })).collect();
            let mut v = json!({ "data": data, "limit": 2, "offset": (offset as u64) });
            if let (Some(total), Value::Object(fields)) = (total, &mut v) {
                fields.insert("total".to_string(), Value::from(total));
            }
            v.to_string()
        }

        /// The first page says there are five items. A later page that
        /// leaves `total` out and holds nothing, or fewer than a page, must
        /// not end the listing as if it were whole: two or three of five
        /// objects would show up as deletes in `diff` and `import`.
        /// `list_offset` keeps the first total for this check;
        /// `list_paged_in` looks only at the total of the page in hand.
        #[test]
        fn audit_a_later_page_without_total_does_not_end_a_listing_the_first_page_said_was_longer()
        {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(200, &paged(&["a", "b"], Some(5), 0))
                .respond(200, &paged(&[], None, 2));
            let empty = client(&t, 2).list_all(PATH, "Shared", &[]);
            assert!(
                matches!(empty, Err(ClientError::Pagination { .. })),
                "an empty page without total after 2 of 5 items was taken as the end: {empty:?}"
            );

            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(200, &paged(&["a", "b"], Some(5), 0))
                .respond(200, &paged(&["c"], None, 2));
            let short = client(&t, 2).list_all(PATH, "Shared", &[]);
            assert!(
                matches!(short, Err(ClientError::Pagination { .. })),
                "a short page without total after 2 of 5 items was taken as the end: {short:?}"
            );
        }

        /// A page that holds more items than the `total` it states cannot
        /// be the whole listing that `total` describes, and paging stops
        /// right there because `items.len() >= total`. `list_tenant` treats
        /// more items than the total as an error; `list_paged_in` (folder
        /// collections, the folders listing, and the setup API) does not.
        #[test]
        fn audit_a_page_with_more_items_than_its_total_is_an_error() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(200, &paged(&["a", "b"], Some(1), 0));
            let listed = client(&t, 2).list_all(PATH, "Shared", &[]);
            assert!(
                matches!(listed, Err(ClientError::Pagination { .. })),
                "two items under a total of 1 were taken as the whole listing: {listed:?}"
            );
        }

        /// A token whose `expires_in` is at most the 60 s refresh margin is
        /// never cached (`refresh_at` is now), so every `token()` call
        /// fetches a new one. In `send_with` the session call of Prisma
        /// SD-WAN is made, then the token is read again to record it, then
        /// the loop reads it once more to compare: each read is a new
        /// token, so the session call is repeated without end. Here the
        /// token queue runs dry after eight tokens and the fake panics;
        /// against the real token service the command never ends.
        #[test]
        fn audit_a_short_lived_token_does_not_loop_the_sdwan_session_call() {
            let api = &crate::sdwan::SDWAN;
            let zones = api.collection("natzones").unwrap();
            let t = FakeTransport::default();
            for i in 1..=8 {
                t.respond(200, &token_body(&format!("tok-{i}"), 30));
            }
            t.respond_api("sdwan", 200, r#"{"count": 0, "items": []}"#);
            let mut c = client(&t, 200);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                c.list_tenant(api, zones).map(|items| items.len())
            }));
            let tokens = t
                .requests()
                .iter()
                .filter(|r| r.url == crate::auth::TOKEN_URL)
                .count();
            assert!(
                matches!(outcome, Ok(Ok(0))),
                "the listing did not finish; {tokens} token requests and {} profile calls were \
                 sent",
                t.session_requests().len()
            );
            assert!(tokens <= 2, "{tokens} token requests for one listing");
        }
    }

    /// Findings of the tenant-level registry audit (2026-12-17).
    mod audit {
        use super::*;
        use crate::scope::{ADNS, BROWSER, IOT};

        fn product_client(t: &FakeTransport) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            client(t, 200)
        }

        /// A browser rule is read by id for its scope and settings. When
        /// the listing gives the rule under another id key, or an id of
        /// another shape, `tenant_details` skips the read without a word,
        /// and the rule reaches the snapshot without `scope` and without
        /// `action` or `controls`, a file that looks complete. The review
        /// of item 28 made an answer by id of another shape an error for
        /// exactly this reason; an item that cannot be read by id is the
        /// same case one step earlier.
        #[test]
        fn audit_a_rule_that_cannot_be_read_by_id_is_not_kept_without_its_details() {
            let t = FakeTransport::default();
            let mut c = product_client(&t);
            let policy = BROWSER.collection("sign-in-policy").unwrap();
            let mut items = vec![
                json!({"ruleId": "00000000-0000-4000-8000-000000000411",
                       "name": "r", "type": "Rule", "mode": "active"}),
                json!({"id": "rule:412", "name": "s", "type": "Rule", "mode": "active"}),
            ];
            let got = c.tenant_details(&BROWSER, policy, &mut items);
            let complete = items.iter().all(|item| item.get("scope").is_some());
            let said = match &got {
                Ok(lines) => !lines.is_empty(),
                Err(_) => true,
            };
            assert!(
                complete || said,
                "two rules are kept without their scope and nothing says so: {items:?}"
            );
        }

        /// The FQDNs of a resolver custom FQDN list are read page by page
        /// to their total. A server that ignores `fqdn-offset` answers the
        /// first page again, and the client appends it: the list then holds
        /// every entry twice, reaches its total, and gets no warning. Every
        /// other pager of the client refuses a page that repeats the one
        /// before it.
        #[test]
        fn audit_a_later_page_of_fqdns_that_repeats_the_first_is_not_appended() {
            let t = FakeTransport::default();
            let mut c = product_client(&t);
            let lists = ADNS.collection("custom-fqdns").unwrap();
            let id = "00000000-0000-4000-8000-000000000005";
            let page = json!({"item": {"id": id, "name": "example-fqdns",
                "fqdns": {"data": ["a.example.com", "b.example.com"],
                          "limit": 1000, "offset": 0, "total": 4}}})
            .to_string();
            t.respond_detail("adns", 200, &page);
            t.respond_detail("adns", 200, &page);
            let mut items = vec![json!({"id": id, "name": "example-fqdns"})];
            let lines = c.tenant_details(&ADNS, lists, &mut items).unwrap();
            let data = items[0]["fqdns"]["data"].as_array().cloned().unwrap();
            let mut unique = data.clone();
            unique.sort_by_key(|v| v.to_string());
            unique.dedup();
            assert!(
                unique.len() == data.len() || !lines.is_empty(),
                "the list holds repeated entries and nothing says so: {data:?}"
            );
        }

        /// The spec describes `total` of a network segment listing as the
        /// "Total number of network segments returned" (`iot/components/
        /// schemas.yaml`, `GetNetworkSegmentResponse`), and CLAUDE.md says
        /// the tool pages until a short page whether `total` counts every
        /// segment or the page. `list_offset` requires one `total` on every
        /// page, so a listing of more than one page whose `total` counts
        /// the page fails the export of a product a tenant answered.
        #[test]
        fn audit_a_segment_listing_whose_total_counts_the_page_is_read_to_its_end() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            let mut c = client(&t, 200);
            c.tenant_page_size = Some(2);
            let page = |names: &[&str]| {
                let items: Vec<Value> = names
                    .iter()
                    .map(|n| json!({"name": (*n), "segmentId": (format!("seg-{n}"))}))
                    .collect();
                let total = items.len() as u64;
                json!({"networkSegments": items, "total": total}).to_string()
            };
            t.respond_api("iot", 200, &page(&["a", "b"]))
                .respond_api("iot", 200, &page(&["c"]));
            let segments = IOT.collection("network-segments").unwrap();
            let got = c.list_tenant(&IOT, segments);
            assert!(
                got.as_ref().is_ok_and(|items| items.len() == 3),
                "a two-page segment listing with a total per page: {got:?}"
            );
        }
    }

    /// Tests of the fixes that followed the audit of 2026-12-17.
    mod audit_fixes {
        use super::*;
        use crate::scope::{ADNS, IOT};

        fn iot_client(t: &FakeTransport) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            client(t, 200)
        }

        /// An update that moves a Device Security group to the top sends
        /// its parent as `null`, which the spec's `UpdateOrganizationGroupItem`
        /// reads as "directly under the top-level group"; nothing is listed
        /// first.
        #[test]
        fn an_update_to_the_top_sends_a_null_parent() {
            let t = FakeTransport::default();
            let mut c = iot_client(&t);
            let groups = IOT.collection("groups").unwrap();
            t.respond_api("iot", 200, r#"{"message": "OK"}"#);
            c.tenant_update(&IOT, groups, "", "g", &json!({"parent": null}))
                .unwrap();
            let sent = t.api_requests("iot");
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].method, Method::Put);
            assert_eq!(
                json::parse_bytes(&sent[0].body).unwrap(),
                json!({"group": "g", "parent": null})
            );
        }

        /// The page total rule is for the network segments alone: another
        /// offset listing whose total counts a full page still fails when a
        /// later page says another total.
        #[test]
        fn a_total_per_page_is_taken_only_where_the_registry_says_so() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            let mut c = client(&t, 200);
            c.tenant_page_size = Some(2);
            let page = |names: &[&str]| {
                let items: Vec<Value> = names
                    .iter()
                    .map(|n| json!({"id": (format!("id-{n}")), "domain": (*n)}))
                    .collect();
                let total = items.len() as u64;
                json!({"data": items, "total": total}).to_string()
            };
            t.respond_api("adns", 200, &page(&["a", "b"]))
                .respond_api("adns", 200, &page(&["c"]));
            let domains = ADNS.collection("internal-domains").unwrap();
            assert!(matches!(
                c.list_tenant(&ADNS, domains),
                Err(ClientError::Pagination { .. })
            ));
        }

        /// A segment page whose total is neither its count nor the first
        /// total is an error.
        #[test]
        fn a_segment_page_with_a_total_of_neither_kind_is_an_error() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            let mut c = client(&t, 200);
            c.tenant_page_size = Some(2);
            let page = |names: &[&str], total: u64| {
                let items: Vec<Value> = names
                    .iter()
                    .map(|n| json!({"name": (*n), "segmentId": (format!("seg-{n}"))}))
                    .collect();
                json!({"networkSegments": items, "total": total}).to_string()
            };
            t.respond_api("iot", 200, &page(&["a", "b"], 2))
                .respond_api("iot", 200, &page(&["c"], 7));
            let segments = IOT.collection("network-segments").unwrap();
            assert!(matches!(
                c.list_tenant(&IOT, segments),
                Err(ClientError::Pagination { .. })
            ));
        }

        /// A token service whose tokens expire at once changes the token
        /// with every request; the session call is then made a few times
        /// and the request fails with a message that says why.
        #[test]
        fn a_token_that_changes_with_every_request_ends_the_session_calls() {
            let api = &crate::sdwan::SDWAN;
            let zones = api.collection("natzones").unwrap();
            let t = FakeTransport::default();
            for i in 1..=20 {
                t.respond(200, &token_body(&format!("tok-{i}"), 0));
            }
            let mut c = client(&t, 200);
            let err = c.list_tenant(api, zones).unwrap_err();
            assert!(err.to_string().contains("session call"), "{err}");
            assert_eq!(t.session_requests().len(), MAX_SESSION_CALLS);
        }

        /// An error answer that echoes the token the request carried does
        /// not show it, also after the token was dropped for a 401.
        #[test]
        fn a_second_401_that_echoes_the_new_token_does_not_show_it() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("first-token-value", 900))
                .respond(401, "Bearer first-token-value")
                .respond(200, &token_body("second-token-value", 900))
                .respond(401, "Bearer second-token-value");
            let err = client(&t, 2).list_all(PATH, "Shared", &[]).unwrap_err();
            let text = err.to_string();
            assert!(matches!(err, ClientError::Unauthorized { .. }), "{err:?}");
            assert!(!text.contains("token-value"), "{text}");
            assert!(text.contains("<hidden>"), "{text}");
        }

        /// A later page that leaves out the total in an offset listing of a
        /// tenant-level API is an error too, and so are more items than the
        /// total.
        #[test]
        fn an_offset_listing_checks_a_missing_total_and_too_many_items() {
            let page = |names: &[&str], total: Option<u64>| {
                let items: Vec<Value> = names
                    .iter()
                    .map(|n| json!({"id": (format!("id-{n}")), "domain": (*n)}))
                    .collect();
                let mut v = json!({"data": items});
                if let (Some(total), Value::Object(fields)) = (total, &mut v) {
                    fields.insert("total".to_string(), Value::from(total));
                }
                v.to_string()
            };
            let domains = ADNS.collection("internal-domains").unwrap();
            for (first, second) in [
                (page(&["a", "b"], Some(3)), page(&["c"], None)),
                (page(&["a", "b"], Some(1)), page(&[], Some(1))),
            ] {
                let t = FakeTransport::default();
                t.respond(200, &token_body("tok-1", 900));
                let mut c = client(&t, 200);
                c.tenant_page_size = Some(2);
                t.respond_api("adns", 200, &first)
                    .respond_api("adns", 200, &second);
                let got = c.list_tenant(&ADNS, domains);
                assert!(
                    matches!(got, Err(ClientError::Pagination { .. })),
                    "{got:?}"
                );
            }
        }
    }

    /// Mutation review of item 72: the requests of the new writes.
    mod rev72_mut {
        use super::*;
        use crate::scope::{fixtures, AIRS_RED_TEAMING, BROWSER, DLP, IOT, TLS_PROTECT};
        use crate::snapshot;

        const ID: &str = "00000000-0000-4000-8000-0000000000aa";
        const SEB: &str = "https://api.sase.paloaltonetworks.com/seb-api/v1";
        const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

        fn fresh(t: &FakeTransport) -> ScmClient {
            t.respond(200, &token_body("tok-1", 900));
            client(t, 200)
        }

        fn of(api: &'static TenantApi, name: &str) -> &'static TenantCollection {
            api.collection(name).unwrap()
        }

        fn json_of(r: &Request) -> Value {
            crate::json::parse_bytes(&r.body).unwrap()
        }

        fn line(r: &Request) -> String {
            format!("{} {}", r.method, r.url)
        }

        /// The request body for the snapshot object `v`, whose references
        /// all have the id `ID`.
        fn body_of(c: &TenantCollection, v: &Value) -> Value {
            c.write_body(v, &|_, _| Some((ID.to_string(), None)))
                .unwrap()
        }

        fn bad_argument(result: Result<Value, ClientError>) -> String {
            match result.unwrap_err() {
                ClientError::BadArgument(msg) => msg,
                other => panic!("{other:?}"),
            }
        }

        /// The type of an application is a part of its path and stays in
        /// the body, and the URLs and tags go out in the request's form. A
        /// type no path is known for is refused before anything is sent.
        #[test]
        fn rev72_mut_an_application_goes_to_the_path_of_its_type() {
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            let apps = of(&BROWSER, "applications");
            let app = json!({"name": "a", "type": "non-web", "urls": ["https://a.example"],
                "tags": ["example-tag"]});
            t.respond_api("browser", 201, r#"{"id": "x"}"#);
            c.tenant_create(&BROWSER, apps, &body_of(apps, &app))
                .unwrap();
            let odd = json!({"name": "a", "type": "other"});
            let err = c.tenant_create(&BROWSER, apps, &odd).unwrap_err();
            assert!(matches!(err, ClientError::BadArgument(_)), "{err:?}");
            let sent = t.api_requests("browser");
            assert_eq!(sent.len(), 1);
            assert_eq!(
                line(&sent[0]),
                format!("POST {SEB}/applications/type/non-web")
            );
            assert_eq!(
                json_of(&sent[0]),
                json!({"name": "a", "type": "non-web", "tagIDs": [ID],
                    "urls": [{"url": "https://a.example"}]})
            );
        }

        /// A URL with a credential is in a snapshot in the plain form, and
        /// the request holds the URL itself.
        #[test]
        fn rev72_mut_bug_an_application_url_with_a_credential_is_sent_as_the_url() {
            let url = "https://svc:hunter2-long@intranet.example.com/";
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            let apps = of(&BROWSER, "applications");
            let held = apps
                .canonical_one_keeping(json!({"name": "a", "type": "custom", "urls": [url]}), true);
            t.respond_api("browser", 201, r#"{"id": "x"}"#);
            c.tenant_create(&BROWSER, apps, &body_of(apps, &held))
                .unwrap();
            let sent = json_of(&t.api_requests("browser")[0]);
            assert_eq!(sent["urls"], json!([{"url": url}]));
        }

        /// The same for a URL that a rule of the access and data policy
        /// applies to.
        #[test]
        fn rev72_mut_bug_a_rule_url_with_a_credential_is_sent_as_the_url() {
            let url = "https://svc:hunter2-long@intranet.example.com/";
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            let policy = of(&BROWSER, "access-and-data-policy");
            let held = policy.canonical_one_keeping(
                json!({"name": "r", "type": "Rule",
                    "applications": {"saas": {"specific": {"urls": [url]}}}}),
                true,
            );
            t.respond_api("browser", 201, r#"{"id": "x"}"#);
            c.tenant_create(&BROWSER, policy, &body_of(policy, &held))
                .unwrap();
            let sent = json_of(&t.api_requests("browser")[0]);
            assert_eq!(
                sent["applications"]["saas"]["specific"]["urls"],
                json!([{"url": url}])
            );
        }

        /// A text at a URL field that is no list goes out as the URL, and a
        /// refusal that quotes only its password shows none of it.
        #[test]
        fn rev72_mut_a_url_with_a_credential_is_decoded_and_hidden_from_a_refusal() {
            let url = "https://svc:hunter2-long@intranet.example.com/";
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            let apps = of(&BROWSER, "applications");
            let held = apps.canonical_one_keeping(
                json!({"name": "a", "type": "private", "primaryUrl": url}),
                true,
            );
            t.respond_api("browser", 400, "the password hunter2-long is not allowed");
            let err = c
                .tenant_create(&BROWSER, apps, &body_of(apps, &held))
                .unwrap_err();
            assert_eq!(json_of(&t.api_requests("browser")[0])["primaryUrl"], url);
            assert!(!err.to_string().contains("hunter2-long"), "{err}");
        }

        /// The settings that are deleted and created again are checked
        /// before the delete, so a refusal leaves them in place.
        #[test]
        fn rev72_mut_nothing_is_deleted_for_settings_that_cannot_be_created() {
            let uao = crate::client::collection_named("url-admin-override")
                .unwrap()
                .1;
            let stored = json!({"mode": {"transparent": {}}, "password":
                "-AQ==MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3OA=="});
            let hidden = json!({"mode": {"transparent": {}},
                "password": (snapshot::SECRET_PLACEHOLDER)});
            for (settings, keeps) in [(&stored, false), (&hidden, false), (&hidden, true)] {
                let t = FakeTransport::default();
                let mut c = fresh(&t).with_stored_secrets(keeps);
                // Answers for a client that sends it all the same.
                t.respond_shaped(200, "").respond_shaped(201, "{}");
                let err = c.update(uao, ID, "Mid", settings);
                assert!(matches!(err, Err(ClientError::BadArgument(_))), "{err:?}");
                assert!(t.shaped_requests().is_empty(), "{settings:?} {keeps}");
            }
        }

        /// A certificate with its key is imported over the old one only by
        /// a run that works with secrets.
        #[test]
        fn rev72_mut_a_certificate_key_is_not_sent_by_a_run_without_secrets() {
            let certs = crate::client::collection_named("certificates").unwrap().1;
            let object = json!({"name": "c", "public_key": PEM,
                "private_key": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----",
                "passphrase": (snapshot::key_passphrase(&[7; 12]))});
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond(200, r#"{"name": "c"}"#);
            let msg = bad_argument(c.update(certs, ID, "Mid", &object));
            assert!(msg.contains("stored secret"), "{msg}");
            assert!(t.requests().is_empty(), "{:?}", t.requests());
            let t = FakeTransport::default();
            let mut c = fresh(&t).with_stored_secrets(true);
            t.respond(200, r#"{"name": "c"}"#);
            c.update(certs, ID, "Mid", &object).unwrap();
            let sent = t.requests();
            assert!(sent[1].url.ends_with("/certificates:import"));
        }

        /// The delete of a bandwidth allocation names what the tenant lists
        /// for that allocation, all of it, and no folder.
        #[test]
        fn rev72_mut_a_bandwidth_delete_names_the_spns_of_its_own_allocation() {
            let bandwidth = crate::client::collection_named("bandwidth-allocations")
                .unwrap()
                .1;
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_shaped(
                200,
                r#"{"data": [{"name": "x", "spn_name_list": ["spn-x"]},
                    {"name": "y", "spn_name_list": ["spn-1", "spn-2"]}],
                    "limit": 200, "offset": 0, "total": 2}"#,
            )
            .respond_shaped(200, "");
            c.delete_named(bandwidth, "Remote Networks", "y").unwrap();
            let sent = t.shaped_requests();
            assert_eq!(sent[1].method, Method::Delete);
            let query = sent[1].url.split_once('?').unwrap().1;
            assert_eq!(query, "name=y&spn_name_list=spn-1%2Cspn-2");
        }

        /// The tag a value belongs to is one segment of the path, whatever
        /// its name, and a name that is no segment is refused.
        #[test]
        fn rev72_mut_a_tag_value_goes_below_its_encoded_tag() {
            let values = of(&TLS_PROTECT, "tag-values");
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api("tls-protect", 201, "");
            c.tenant_create(
                &TLS_PROTECT,
                values,
                &json!({"tag": "a/b c", "values": ["v"]}),
            )
            .unwrap();
            let sent = t.api_requests("tls-protect");
            assert!(
                sent[0].url.ends_with("/ngts/v1/tags/a%2Fb%20c/values"),
                "{}",
                sent[0].url
            );
            assert_eq!(json_of(&sent[0]), json!({"values": ["v"]}));
            for tag in [".", ".."] {
                let body = json!({"tag": tag, "values": ["v"]});
                let err = c.tenant_create(&TLS_PROTECT, values, &body).unwrap_err();
                assert!(
                    err.to_string().contains("names no usable `tag`"),
                    "{tag}: {err}"
                );
            }
            assert_eq!(t.api_requests("tls-protect").len(), 1);
        }

        /// A value that names no tag has no path, and the refusal the client
        /// has for it is what comes back.
        #[test]
        fn rev72_mut_bug_a_tag_value_without_a_tag_is_refused() {
            let values = of(&TLS_PROTECT, "tag-values");
            for body in [
                json!({"values": ["v"]}),
                json!({"tag": "", "values": ["v"]}),
            ] {
                let t = FakeTransport::default();
                let mut c = fresh(&t);
                t.respond_api("tls-protect", 201, "");
                let result = c.tenant_create(&TLS_PROTECT, values, &body);
                let sent: Vec<String> = t.api_requests("tls-protect").iter().map(line).collect();
                assert!(
                    matches!(result, Err(ClientError::BadArgument(_))),
                    "{result:?} {sent:?}"
                );
                assert!(sent.is_empty(), "{sent:?}");
            }
        }

        /// A target is written without the check that it can be reached, by
        /// a create and by an update.
        #[test]
        fn rev72_mut_a_target_is_written_without_a_check() {
            let targets = of(&AIRS_RED_TEAMING, "targets");
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            let answer = r#"{"uuid": "x", "name": "t"}"#;
            t.respond_api("airs-red-teaming", 201, answer).respond_api(
                "airs-red-teaming",
                200,
                answer,
            );
            let body = json!({"name": "t"});
            c.tenant_create(&AIRS_RED_TEAMING, targets, &body).unwrap();
            c.tenant_update(&AIRS_RED_TEAMING, targets, ID, "t", &body)
                .unwrap();
            let base = "https://api.sase.paloaltonetworks.com/ai-red-teaming/mgmt-plane/v1/target";
            let sent: Vec<String> = t
                .api_requests("airs-red-teaming")
                .iter()
                .map(line)
                .collect();
            assert_eq!(
                sent,
                [
                    format!("POST {base}?validate=false"),
                    format!("PUT {base}/{ID}?validate=false"),
                ]
            );
        }

        fn half_made(listing: &str) -> Vec<String> {
            let dir = crate::scratch::Scratch::new("rev72-mut-half");
            std::fs::create_dir_all(&*dir).unwrap();
            let file = dir.join("a.txt");
            std::fs::write(&file, "text").unwrap();
            let read = training_file(&file.display().to_string()).unwrap();
            let types = of(&DLP, "document-types");
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            // What the tenant holds before the create.
            let none = r#"{"content": [], "number": 0, "size": 50, "total_elements": 0}"#;
            t.respond_api("dlp", 200, none)
                .respond_api("dlp", 400, "too short")
                .respond_api("dlp", 200, listing)
                .respond_api("dlp", 204, "");
            let body = json!({"name": "d", "detection_technique": "document_fingerprint",
                "training_files": {"file": {"path": (read.path.as_str()), "sha256": (read.digest.as_str())}}});
            let err = c.tenant_create(&DLP, types, &body).unwrap_err();
            assert!(
                matches!(err, ClientError::Status { status: 400, .. }),
                "{err:?}"
            );
            t.api_requests("dlp").iter().map(line).collect()
        }

        /// After a refused training file the half-made type goes, and only
        /// when the tenant holds exactly one of that name that can be
        /// written.
        #[test]
        fn rev72_mut_only_the_one_half_made_document_type_is_deleted() {
            let page = |items: &str, n: usize| {
                format!(
                    r#"{{"content": [{items}], "number": 0, "size": 50, "total_elements": {n}}}"#
                )
            };
            let own = r#"{"id": "7", "name": "d", "type": "custom"}"#;
            let twin = r#"{"id": "8", "name": "d", "type": "custom"}"#;
            let shipped = r#"{"id": "9", "name": "d", "type": "predefined"}"#;
            let other = r#"{"id": "6", "name": "e", "type": "custom"}"#;
            let sent = half_made(&page(&format!("{other}, {shipped}, {own}"), 3));
            assert_eq!(sent.len(), 4, "{sent:?}");
            assert_eq!(
                sent[3],
                "DELETE https://api.dlp.paloaltonetworks.com/v2/api/document-types/7"
            );
            for listing in [
                page(&format!("{own}, {twin}"), 2),
                page(shipped, 1),
                page(other, 1),
            ] {
                let sent = half_made(&listing);
                assert_eq!(sent.len(), 3, "{listing}: {sent:?}");
            }
        }

        /// The firewalls of the segment that is changed are read from the
        /// tenant and sent back, not the ones of another segment.
        #[test]
        fn rev72_mut_a_segment_update_carries_its_own_firewalls() {
            let segments = of(&IOT, "network-segments");
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api(
                "iot",
                200,
                r#"{"networkSegments": [
                    {"segmentId": "s1", "name": "a", "firewallsList": ["f1"]},
                    {"segmentId": "s2", "name": "b", "firewallsList": ["f2"]}], "total": 2}"#,
            )
            .respond_api("iot", 200, "{}");
            c.tenant_update(&IOT, segments, "s2", "b", &json!({"name": "b"}))
                .unwrap();
            let sent = t.api_requests("iot");
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[1].method, Method::Put);
            assert_eq!(
                json_of(&sent[1]),
                json!([{"name": "b", "segmentId": "s2", "firewallsList": ["f2"]}])
            );
        }

        /// The recipients of the expiration notices are the tenant's, and
        /// the one settings object has no id to find it by.
        #[test]
        fn rev72_mut_the_notices_carry_the_recipients_of_the_tenant() {
            let notices = of(&TLS_PROTECT, "expiration-notifications");
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api(
                "tls-protect",
                200,
                r#"{"enabled": true, "additionalRecipients": [{"id": "p"}]}"#,
            )
            .respond_api("tls-protect", 200, "");
            c.tenant_update(
                &TLS_PROTECT,
                notices,
                "",
                "settings",
                &json!({"enabled": false}),
            )
            .unwrap();
            assert_eq!(
                json_of(&t.api_requests("tls-protect")[1]),
                json!({"enabled": false, "additionalRecipients": [{"id": "p"}]})
            );
        }

        /// The update of a document type is JSON without a file.
        #[test]
        fn rev72_mut_the_update_of_a_document_type_is_json() {
            let types = of(&DLP, "document-types");
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api("dlp", 200, r#"{"id": "7", "name": "d"}"#);
            let body = json!({"name": "d", "description": "x"});
            c.tenant_update(&DLP, types, "7", "d", &body).unwrap();
            let sent = t.api_requests("dlp");
            assert_eq!(
                sent[0].header_value("Content-Type"),
                Some("application/json")
            );
            assert_eq!(json_of(&sent[0]), body);
        }

        /// A delete finds the path of the kind in the key of the object, a
        /// member goes with a PUT to its group, and a custom attribute is
        /// named by its id in the query.
        #[test]
        fn rev72_mut_the_three_new_forms_of_a_delete() {
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api("browser", 204, "")
                .respond_api("browser", 204, "")
                .respond_api("browser", 200, "")
                .respond_api("iot", 200, "");
            let policy = of(&BROWSER, "security-policy");
            for name in ["a (Rule)", "b (Section) (copy 2)"] {
                c.tenant_delete(&BROWSER, policy, ID, name).unwrap();
            }
            let members = of(&BROWSER, "user-group-members");
            let group = "00000000-0000-4000-8000-0000000000bb";
            c.tenant_delete_in(&BROWSER, members, Some(group), ID, "p@example.com (g)")
                .unwrap();
            let attributes = of(&IOT, "custom-attributes");
            c.tenant_delete(&IOT, attributes, "a1", "owner").unwrap();
            let sent = t.api_requests("browser");
            assert_eq!(
                sent.iter().map(line).collect::<Vec<_>>(),
                [
                    format!("DELETE {SEB}/policy/security/rules/{ID}"),
                    format!("DELETE {SEB}/policy/security/sections/{ID}"),
                    format!("PUT {SEB}/user-groups/{group}"),
                ]
            );
            assert_eq!(
                json_of(&sent[2]),
                json!({"users": [{"userId": ID, "action": "remove"}]})
            );
            assert_eq!(
                line(&t.api_requests("iot")[0]),
                "DELETE https://api.strata.paloaltonetworks.com/iot/pub/v1/customAttribute\
                 ?customAttributeId=a1"
            );
        }

        /// An update names the object by its id in the body where the
        /// request wants it there.
        #[test]
        fn rev72_mut_a_custom_attribute_is_updated_by_the_id_in_its_body() {
            let t = FakeTransport::default();
            let mut c = fresh(&t);
            t.respond_api("iot", 200, "");
            let attributes = of(&IOT, "custom-attributes");
            let body = json!({"customAttributeName": "owner"});
            c.tenant_update(&IOT, attributes, "a1", "owner", &body)
                .unwrap();
            assert_eq!(
                json_of(&t.api_requests("iot")[0]),
                json!({"customAttributeName": "owner", "customAttributeId": "a1"})
            );
        }

        /// The refusal of a write that is never made reads as a sentence.
        #[test]
        fn rev72_mut_a_refused_write_has_the_article_of_its_noun() {
            let said = |api, name| never(api, of(api, name), "deletes").to_string();
            assert!(said(&TLS_PROTECT, "expiration-notifications")
                .contains("never deletes an expiration notification configuration"));
            assert!(said(&TLS_PROTECT, "tag-values").contains("never deletes a tag value"));
        }

        /// What a training file must be: a regular file that holds
        /// something, of at most 64 MiB, under a name that cannot leave the
        /// header line it goes into.
        #[test]
        fn rev72_mut_a_training_file_is_checked_before_it_is_read() {
            let dir = crate::scratch::Scratch::new("rev72-mut-training");
            std::fs::create_dir_all(&*dir).unwrap();
            let write = |name: &str, text: &str| {
                let path = dir.join(name);
                std::fs::write(&path, text).unwrap();
                path.display().to_string()
            };
            let read = training_file(&write("a b.txt", "text")).unwrap();
            assert_eq!(
                (read.name.as_str(), read.bytes),
                ("a b.txt", b"text".to_vec())
            );
            let why = |path: &str| training_file(path).unwrap_err();
            assert!(why(&write("empty.txt", "")).contains("is empty"));
            assert!(why(&dir.join("none").display().to_string()).starts_with("cannot read"));
            #[cfg(unix)]
            for name in ["a\"b", "a\\b", "a\nb"] {
                let said = why(&write(name, "text"));
                assert!(said.contains("no file name a request can carry"), "{said}");
            }
            let below = dir.join("folder");
            std::fs::create_dir(&below).unwrap();
            assert!(why(&below.display().to_string()).contains("no regular file"));
            let big = write("big", "");
            let file = std::fs::File::options().write(true).open(&big).unwrap();
            file.set_len(MAX_TRAINING_BYTES + 1).unwrap();
            assert!(why(&big).contains("larger than 64 MiB"));
        }

        /// The fixtures and the registry agree on which listing is used a
        /// second time.
        #[test]
        fn rev72_mut_a_collection_that_reuses_a_listing_comes_after_it() {
            for api in scope::TENANT_APIS {
                for (i, c) in api.collections.iter().enumerate() {
                    let Some(of) = c.reuse else { continue };
                    let at = api.collections.iter().position(|d| d.name == of);
                    assert!(at.is_some_and(|at| at < i), "{}/{}", api.name, c.name);
                    assert_eq!(
                        api.collections[at.unwrap()].list_path,
                        c.list_path,
                        "{}/{}",
                        api.name,
                        c.name
                    );
                    assert!(fixtures::has_file(api.name, c.name));
                }
            }
        }
    }
}

/// Tests of the transport security audit of 2026-12-17. Each fails as long
/// as the finding it names stands.
#[cfg(test)]
mod audit {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;

    /// Every `ClientError` that quotes the server's answer
    /// (`body_snippet`) prints it on stderr. An error page that echoes the
    /// request headers (a proxy, a WAF, a debug page of a gateway) puts the
    /// bearer token into the message; the client holds the token and could
    /// take it out.
    #[test]
    fn audit_an_error_answer_that_reflects_the_bearer_token_does_not_reach_the_error() {
        const TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.reflected-access-token-value";
        for status in [400, 403, 500] {
            let t = FakeTransport::default();
            t.respond(200, &token_body(TOKEN, 900));
            t.respond(
                status,
                &format!("<pre>request headers: Authorization: Bearer {TOKEN}</pre>"),
            );
            let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            let err = c
                .list_all("/config/objects/v1/addresses", "Shared", &[])
                .unwrap_err();
            let text = format!("{err} {err:#?}");
            assert!(
                !text.contains("reflected-access-token-value"),
                "HTTP {status}: the error prints the access token: {text}"
            );
        }
    }
}

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec {
    use super::*;
    use crate::auth::test_support::{token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    /// An answer fetched ahead by a worker thread was sent with the token
    /// of the moment of the prefetch. When the main thread takes it, the
    /// token may have been refreshed (it is refreshed 60 s before expiry,
    /// so the old one still works). `send_with` hides the current token
    /// and the authenticator's values, not the token the kept request
    /// carried, so an error page that echoes the request prints a token
    /// the server still accepts.
    #[test]
    fn fix34sec_a_kept_answer_that_echoes_the_token_it_was_sent_with_hides_it() {
        let t = FakeTransport::default();
        let clock = FakeClock::new();
        let auth = Authenticator::new(
            "svc@1234567890.iam.panserviceaccount.com",
            Secret::new("s3cret"),
            "1234567890",
            Box::new(clock.clone()),
        );
        let mut c = ScmClient::new(Box::new(t.clone()), auth);
        c.page_size = 2;
        t.respond(200, &token_body("tok-old-0123456789abcdef", 900));
        let first = c.auth.token(c.transport.as_ref()).unwrap();
        assert_eq!(first, "tok-old-0123456789abcdef");
        let url = format!("{BASE_URL}/config/objects/v1/tags?folder=Shared&limit=2&offset=0");
        c.prefetched.insert(
            url,
            Ok(Response {
                status: 403,
                headers: Vec::new(),
                body: json!({"message": "denied", "echo": "Authorization: Bearer tok-old-0123456789abcdef"})
                    .to_string()
                    .into_bytes(),
            }),
        );
        clock.advance(std::time::Duration::from_secs(850));
        t.respond(200, &token_body("tok-new-fedcba9876543210", 900));
        let (_, tags) = collection_named("tags").unwrap();
        let err = c.list_collection(tags, "Shared").unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(
            !text.contains("tok-old-0123456789abcdef"),
            "the token the kept request carried reached the error: {text}"
        );
    }

    /// The client is the second line behind the planner. The planner
    /// refuses a snippet whose name is a locked one in another letter
    /// case (`writable_snippet`), but `write_body_in` compares
    /// `LOCKED_SNIPPETS` exactly, so a create into `Predefined-Snippet`
    /// or `PREDEFINED` passes the client.
    #[test]
    fn fix34sec_the_client_refuses_a_locked_snippet_name_in_any_letter_case() {
        let (_, tags) = collection_named("tags").unwrap();
        for name in ["Predefined-Snippet", "PREDEFINED", "Predefined"] {
            let t = FakeTransport::default();
            let clock = FakeClock::new();
            let auth = Authenticator::new(
                "svc@1234567890.iam.panserviceaccount.com",
                Secret::new("s3cret"),
                "1234567890",
                Box::new(clock.clone()),
            );
            let mut c = ScmClient::new(Box::new(t.clone()), auth);
            t.respond(200, &token_body("tok-1", 900)).respond(
                201,
                &json!({"id": "00000000-0000-4000-8000-000000000001", "name": "x"}).to_string(),
            );
            let got = c.create_in(tags, Container::Snippet(name), &json!({"name": "x"}));
            assert!(
                matches!(got, Err(ClientError::BadArgument(_))),
                "a write into snippet `{name}` was not refused before sending: {got:?}"
            );
        }
    }
}

/// Security review of item 52 (stored secrets). Each test fails as long as
/// the finding it names stands.
#[cfg(test)]
mod rev52_sec {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    /// The client's own check of a tenant-level body (`tenant_body`, the
    /// second line behind the planner) lets a stored-form text at a secret
    /// path through, for a client that was never told to work with stored
    /// secrets. Before item 52 any value there was refused.
    #[test]
    fn rev52_sec_the_client_refuses_a_tenant_level_body_with_a_stored_secret() {
        let c = crate::scope::LOG_FORWARDING
            .collections
            .iter()
            .find(|c| c.secrets.contains(&"destination.profileToken"))
            .expect("a log forwarding collection with a token");
        let typed = json!({"destination": {"displayName": "d", "profileToken": "typed by hand"}});
        assert!(tenant_body(c, &typed, true).is_err(), "the control");
        let stored = json!({"destination": {"displayName": "d", "profileToken": STORED}});
        assert!(
            tenant_body(c, &stored, true).is_err(),
            "a tenant-level write body with a stored-form token passes the client's check"
        );
    }

    /// A text in the stored form at a path the registry does not list as a
    /// secret (a Panorama `-AQ==` value that `convert` carried over in a
    /// field typed `s`, or a text typed into an older snapshot) is sent by a
    /// client that was never told to work with stored secrets, while the
    /// plan prints `<secret>` in its place (`snapshot::masked` masks by
    /// form anywhere). `may_send` looks at the registry's secret paths
    /// alone, so what is masked in the plan and what the gate holds back
    /// are two different sets.
    #[test]
    fn rev52_sec_a_stored_form_outside_the_secret_paths_is_not_sent_without_the_gate() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(
            201,
            r#"{"id": "00000000-0000-4000-8000-0000000000a1", "name": "a"}"#,
        );
        let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        assert!(!c.stored_secrets());
        let (_, addresses) = collection_named("addresses").unwrap();
        let object = json!({"name": "a", "fqdn": "a.example.com", "description": STORED});
        // What the plan shows of this object holds no trace of the value.
        let shown = crate::snapshot::masked(&object).to_string();
        assert!(!shown.contains("-AQ=="), "{shown}");
        let result = c.create(addresses, "All", &object);
        let sent: Vec<String> = t
            .all_requests()
            .iter()
            .map(|r| String::from_utf8_lossy(&r.body).into_owned())
            .filter(|body| body.contains(STORED))
            .collect();
        assert!(
            result.is_err() && sent.is_empty(),
            "a stored-form text was sent by a client without stored secrets: {sent:?}"
        );
    }
}

/// Mutation review of item 52 (stored secrets): the write requests besides
/// a create, and a server answer that echoes a stored secret.
#[cfg(test)]
mod rev52_mut {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const STORED: &str =
        "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const ID: &str = "11111111-2222-3333-4444-555555555555";

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
    }

    fn radius() -> Value {
        json!({"name": "r", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812, "secret": STORED}]})
    }

    fn refused(e: &ClientError) -> bool {
        matches!(e, ClientError::BadArgument(_)) && e.to_string().contains("stored secret")
    }

    #[test]
    fn rev52_mut_an_update_by_id_refuses_a_stored_secret_unless_the_run_works_with_them() {
        let (_, c) = collection_named("radius-server-profiles").unwrap();
        let t = FakeTransport::default();
        let e = client(&t)
            .update_in(c, ID, Container::Folder("Mid"), &radius())
            .unwrap_err();
        assert!(refused(&e), "{e}");
        assert!(t.all_requests().is_empty(), "something was sent");
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &radius().to_string());
        client(&t)
            .with_stored_secrets(true)
            .update_in(c, ID, Container::Folder("Mid"), &radius())
            .unwrap();
        let sent = t.requests();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[1].method, Method::Put);
        assert!(String::from_utf8_lossy(&sent[1].body).contains(STORED));
    }

    #[test]
    fn rev52_mut_an_update_by_name_refuses_a_stored_secret_before_anything_is_sent() {
        let (_, c) = collection_named("agent-profiles").unwrap();
        assert_eq!(c.address, Address::Name);
        let profile = json!({"name": "p", "agent_ui": {"passcode": STORED}});
        let t = FakeTransport::default();
        let e = client(&t)
            .update_named(c, "Mobile Users", &profile)
            .unwrap_err();
        // Since item 69 an agent profile has no update at all, which is
        // refused before the secret is looked at.
        assert!(matches!(e, ClientError::BadArgument(_)), "{e}");
        assert!(t.all_requests().is_empty(), "something was sent");
    }

    /// The one collection that is replaced whole and has a secret sends
    /// only the keys its request takes (since 2026-12-24), so the stored
    /// secret of the listed object is no part of the write.
    #[test]
    fn rev52_mut_a_whole_object_replace_never_carries_the_stored_secret() {
        let (_, c) = collection_named("shared-infrastructure-settings").unwrap();
        assert_eq!(c.address, Address::Whole);
        let settings = json!({"api_key": STORED, "infra_bgp_as": "65000"});
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond_shaped(200, "{}");
        client(&t).replace(c, "Shared", &settings).unwrap();
        let sent = t.shaped_requests();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            String::from_utf8_lossy(&sent[0].body),
            r#"{"infra_bgp_as":"65000"}"#
        );
    }

    /// A refusal that repeats the request must not put the stored secret
    /// of that request into the error, wherever in the body it sat.
    #[test]
    fn rev52_mut_an_answer_that_echoes_the_request_shows_no_stored_secret() {
        let (_, c) = collection_named("radius-server-profiles").unwrap();
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, &format!("secret {STORED} is invalid"));
        let e = client(&t)
            .with_stored_secrets(true)
            .create_in(c, Container::Folder("Mid"), &radius())
            .unwrap_err();
        assert!(matches!(e, ClientError::Status { .. }), "{e:?}");
        let text = format!("{e} {e:?}");
        assert!(!text.contains("-AQ=="), "{text}");
        assert!(text.contains("<hidden>"), "{text}");
    }
}

#[cfg(test)]
mod rev53_mut {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const ID: &str = "11111111-2222-3333-4444-555555555555";
    const HASH: &str = "$5$salt$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
    }

    /// The read by id refuses an id that is no UUID before anything is
    /// sent, gives the value of a key the answer holds, and gives nothing
    /// for a key that is `null` or missing.
    #[test]
    fn rev53_mut_a_secret_by_id_needs_a_uuid_and_skips_a_null() {
        let (_, c) = collection_named("local-users").unwrap();
        assert_eq!(c.secrets_by_id, ["password"]);
        let t = FakeTransport::default();
        let e = client(&t).secrets_by_id(c, "../folders").unwrap_err();
        assert!(matches!(e, ClientError::BadArgument(_)), "{e}");
        assert!(t.all_requests().is_empty(), "something was sent");

        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(
            200,
            &json!({"id": ID, "name": "u", "password": HASH}).to_string(),
        );
        let found = client(&t).secrets_by_id(c, ID).unwrap();
        assert_eq!(found, vec![("password", Value::from(HASH))]);
        let sent = t.requests();
        assert_eq!(sent[1].method, Method::Get);
        assert!(
            sent[1].url.ends_with(&format!("/local-users/{ID}")),
            "{}",
            sent[1].url
        );

        for answer in [
            json!({"id": ID, "name": "u", "password": null}),
            json!({"id": ID, "name": "u"}),
        ] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(200, &answer.to_string());
            let found = client(&t).secrets_by_id(c, ID).unwrap();
            assert!(found.is_empty(), "{found:?}");
        }
    }
}

/// Bug review of item 54 (certificates with private keys).
#[cfg(test)]
mod rev54_bugs {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const ID: &str = "11111111-2222-3333-4444-555555555555";
    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    const KEY: &str =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";
    const PASS: &str = "scmk1-0123456789abcdef01234567";

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
    }

    fn certs() -> &'static Collection {
        collection_named("certificates").unwrap().1
    }

    /// The lab tenant answered a refused key import with HTTP 400 and
    /// still created the certificate, without its key. The outcome of
    /// such an answer is therefore not "not applied": the report must not
    /// tell the user that nothing changed.
    #[test]
    fn rev54_bug_a_refused_key_import_is_not_reported_as_not_applied() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(
            400,
            r#"{"_errors":[{"code":"API_I00013","message":"passphrase is invalid"}]}"#,
        );
        let mut c = client(&t).with_stored_secrets(true);
        let cert = json!({"name": "a", "public_key": PEM, "private_key": KEY, "passphrase": PASS});
        let err = c.create(certs(), "Shared", &cert).unwrap_err();
        assert_eq!(t.requests().len(), 2, "the import was sent");
        assert_ne!(
            err.write_outcome(),
            WriteOutcome::NotApplied,
            "the API can leave the certificate behind without its key: {err}"
        );
    }

    /// The export of a key reads and changes nothing. After a stop was
    /// asked for it is not sent, like every other read of an export.
    #[test]
    fn rev54_bug_an_interrupted_export_asks_for_no_further_key() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &json!({"certificate": PEM}).to_string());
        let stop = crate::interrupt::Interrupt::new();
        let mut c = client(&t).with_interrupt(stop.clone());
        stop.request();
        let result = c.export_key(certs(), ID, PASS);
        assert!(
            matches!(result, Err(ClientError::Interrupted { .. })),
            "{result:?}"
        );
        assert!(t.requests().is_empty(), "{:?}", t.requests());
    }

    /// The export of a key is a read under the method POST: it is safe to
    /// repeat, so a passing HTTP 502 or a lost connection must not end an
    /// export that has read the tenant for minutes.
    #[test]
    fn rev54_bug_the_export_of_a_key_is_repeated_like_a_read() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(200, &json!({"certificate": PEM}).to_string());
        client(&t).export_key(certs(), ID, PASS).unwrap();
        let reqs = t.requests();
        assert!(reqs[1].url.ends_with(":export"), "{}", reqs[1].url);
        assert!(
            reqs[1].retry_safe,
            "a key export is sent once and never repeated"
        );
    }
}

// Goes at the end of src/client.rs, as a new top-level module after `mod rev53_mut`.
#[cfg(test)]
mod rev54_mut {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    const KEY: &str =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
            .with_stored_secrets(true)
    }

    fn certs() -> &'static Collection {
        collection_named("certificates").unwrap().1
    }

    fn b64(text: &str) -> String {
        crate::http::base64_encode(text.as_bytes())
    }

    /// A `public_key` that is no PEM certificate and an empty passphrase
    /// are refused, and a passphrase of 31 characters is the longest one
    /// that is taken.
    #[test]
    fn rev54_mut_an_import_needs_a_pem_certificate_and_a_passphrase_of_1_to_31() {
        let keyed = certs().keyed.unwrap();
        let with = |pass: &str| json!({"name": "a", "public_key": PEM, "private_key": KEY, "passphrase": pass});
        assert_eq!(keyed.refusal(&with(&"p".repeat(31))), None);
        assert_eq!(keyed.refusal(&with("p")), None);
        assert!(keyed.refusal(&with(&"p".repeat(32))).is_some());
        assert_eq!(
            keyed.refusal(&with("")),
            Some("the passphrase of the private key is empty or too long")
        );
        for public in [json!("MIIBraw"), json!(""), json!(7), json!(null)] {
            let cert = json!({"name": "a", "public_key": public});
            assert_eq!(
                keyed.refusal(&cert),
                Some("the object holds no certificate in PEM form"),
                "{cert}"
            );
        }
        let t = FakeTransport::default();
        let raw = json!({"name": "a", "public_key": "MIIBraw"});
        let e = client(&t).create(certs(), "Shared", &raw).unwrap_err();
        assert!(e.to_string().contains("no certificate in PEM form"), "{e}");
        // At a secret path only scmuggler's own passphrase form is sent.
        let e = client(&t).create(certs(), "Shared", &with("")).unwrap_err();
        assert!(e.to_string().contains("secret field"), "{e}");
        assert!(t.all_requests().is_empty(), "something was sent");
    }

    /// A certificate of a snippet is imported with `snippet` in the body,
    /// and each PEM text is sent without the whitespace around it and
    /// with one line end.
    #[test]
    fn rev54_mut_an_import_into_a_snippet_names_it_and_trims_the_pem_texts() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(200, "{}");
        let cert = json!({"name": "a", "public_key": (format!("\n  {PEM}\n\n")),
                          "private_key": (format!("{KEY}\n")), "passphrase": "scmk1-0123456789abcdef01234567"});
        client(&t)
            .create_in(certs(), Container::Snippet("snip"), &cert)
            .unwrap();
        let reqs = t.requests();
        assert_eq!(reqs.len(), 2);
        assert!(
            reqs[1].url.ends_with("/certificates:import"),
            "{}",
            reqs[1].url
        );
        assert_eq!(
            json::parse_bytes(&reqs[1].body).unwrap(),
            json!({"name": "a", "snippet": "snip", "format": "pem",
                   "certificate_file": (b64(&format!("{PEM}\n"))),
                   "key_file": (b64(&format!("{KEY}\n"))), "passphrase": "scmk1-0123456789abcdef01234567"})
        );
    }

    /// An import the API refuses is an error with its status, and an
    /// answer of HTTP 200 without a JSON object is still a create.
    #[test]
    fn rev54_mut_a_refused_import_is_an_error_and_an_empty_answer_is_none() {
        let cert = json!({"name": "a", "public_key": PEM});
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(
            400,
            r#"{"_errors": [{"code": "API_I00013", "message": "certificate_file is invalid"}]}"#,
        );
        let e = client(&t).create(certs(), "Shared", &cert).unwrap_err();
        assert!(
            matches!(e, ClientError::Status { status: 400, .. }),
            "{e:?}"
        );
        assert!(e.to_string().contains("certificate_file is invalid"), "{e}");
        for body in ["", "[]", "done"] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900)).respond(200, body);
            let stored = client(&t).create(certs(), "Shared", &cert).unwrap();
            assert_eq!(stored, json!({}), "{body}");
        }
    }

    /// A refusal that repeats the import request shows neither the
    /// passphrase, also one that is not in scmuggler's own form, nor the
    /// base64 of the key file.
    #[test]
    fn rev54_mut_an_answer_that_echoes_an_import_shows_no_key_and_no_passphrase() {
        let pass = "scmk1-0123456789abcdef01234567";
        let cert = json!({"name": "a", "public_key": PEM, "private_key": KEY, "passphrase": pass});
        let key_file = b64(&format!("{KEY}\n"));
        for echoed in [pass.to_string(), key_file.clone()] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(400, &format!("value {echoed} is invalid"));
            let e = client(&t).create(certs(), "Shared", &cert).unwrap_err();
            assert!(matches!(e, ClientError::KeyRefused(_)), "{e:?}");
            let text = format!("{e} {e:?}");
            assert!(!text.contains(pass) && !text.contains(&key_file), "{text}");
            assert!(text.contains("<hidden>"), "{text}");
        }
    }

    /// A key block that any write carries is hidden in a refusal that
    /// repeats it in another spelling than the one it was sent in, as a
    /// stored secret is.
    #[test]
    fn rev54_mut_an_answer_that_echoes_a_key_block_percent_encoded_shows_none() {
        let (_, addresses) = collection_named("addresses").unwrap();
        let object = json!({"name": "a", "fqdn": "a.example.com", "description": KEY});
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(
            400,
            &format!("value {} is invalid", crate::http::percent_encode(KEY)),
        );
        let e = client(&t).create(addresses, "Shared", &object).unwrap_err();
        assert!(matches!(e, ClientError::Status { .. }), "{e:?}");
        let text = format!("{e} {e:?}");
        assert!(!text.contains("BBBB"), "{text}");
    }
}

/// Mutation review of items 55 and 56.
#[cfg(test)]
mod rev56_mut {
    use super::*;
    use crate::json::json;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
    const KEY: &str =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nBBBB\n-----END ENCRYPTED PRIVATE KEY-----";

    /// The zones a rule names are the references the API was seen not to
    /// check, in every rulebase, and no other reference is marked so.
    #[test]
    fn rev56_mut_only_the_zone_fields_of_the_rulebases_are_unchecked() {
        let mut marked = Vec::new();
        for c in all_collections() {
            for r in c.refs {
                let zones_of_a_rule = c.rulebase().is_some() && r.to == ["zones"];
                assert_eq!(r.unchecked, zones_of_a_rule, "{} {}", c.name, r.field);
                assert!(
                    !(r.unchecked && (r.peer || r.deferrable)),
                    "{} {}",
                    c.name,
                    r.field
                );
                if r.unchecked && c.rulebase() == Some(Rulebase::Pre) {
                    marked.push(format!("{}/{}", c.name, r.field));
                }
            }
        }
        assert_eq!(
            marked,
            [
                "security-rules/from",
                "security-rules/to",
                "decryption-rules/from",
                "decryption-rules/to",
                "authentication-rules/from",
                "authentication-rules/to",
                "app-override-rules/from",
                "app-override-rules/to",
                "nat-rules/from",
                "nat-rules/to",
                "pbf-rules/from.zone",
                "dos-protection-rules/from.zone",
                "dos-protection-rules/to.zone",
                "dos-protection-rules/from",
                "dos-protection-rules/to",
                "sdwan-rules/from",
                "sdwan-rules/to",
                "network_packet_broker_rules/from",
                "network_packet_broker_rules/to",
            ]
        );
    }

    /// Under the key of a certificate a write carries a key block, or the
    /// `null` that marks a certificate without a key, and nothing else.
    #[test]
    fn rev56_mut_the_key_of_a_certificate_is_a_key_block_or_null() {
        let certs = collection_named("certificates").unwrap().1;
        let pass = crate::snapshot::key_passphrase(&[7; 12]);
        let keyless = json!({"name": "c", "public_key": PEM, "private_key": null});
        assert!(!certs.holds_unsendable_secret(&keyless));
        let keyed = json!({"name": "c", "public_key": PEM, "private_key": KEY,
                           "passphrase": (pass.as_str())});
        assert!(!certs.holds_unsendable_secret(&keyed));
        for typed in [
            json!("typed by hand"),
            json!(pass.as_str()),
            json!(crate::snapshot::new_password(&[1; 16])),
            json!(crate::snapshot::SECRET_PLACEHOLDER),
            json!(7),
        ] {
            let cert = json!({"name": "c", "public_key": PEM, "private_key": typed});
            assert!(certs.holds_unsendable_secret(&cert), "{cert}");
        }
        // The passphrase is no place for a `null` or a key.
        let no_pass = json!({"name": "c", "public_key": PEM, "private_key": KEY,
                             "passphrase": null});
        assert!(certs.holds_unsendable_secret(&no_pass));
    }

    /// A made password is carried only under the key of a collection that
    /// gets one, and only in its exact form.
    #[test]
    fn rev56_mut_a_made_password_is_sendable_only_as_the_password_of_a_local_user() {
        let users = collection_named("local-users").unwrap().1;
        assert_eq!(users.new_secret, Some("password"));
        let with_new_secret: Vec<&str> = all_collections()
            .filter(|c| c.new_secret.is_some())
            .map(|c| c.name)
            .collect();
        assert_eq!(with_new_secret, ["local-users"]);
        let made = crate::snapshot::new_password(&[9; 16]);
        assert!(!users.holds_unsendable_secret(&json!({"name": "u", "password": (made.as_str())})));
        for other in [
            format!("{made}0"),
            format!("{made} "),
            made[..made.len() - 1].to_string(),
            made.to_uppercase(),
            "$5$salt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ".to_string(),
        ] {
            let user = json!({"name": "u", "password": (other.as_str())});
            assert!(users.holds_unsendable_secret(&user), "{other}");
        }
        let bgp = collection_named("bgp-auth-profiles").unwrap().1;
        assert!(bgp.holds_unsendable_secret(&json!({"name": "b", "secret": (made.as_str())})));
        // A value that is no object has no key to allow.
        assert!(!users.holds_unsendable_secret(&json!([1])));
    }
}

/// Mutation review of item 58: a secret in the plain form goes out as its
/// text, and a server answer that repeats that text does not show it.
#[cfg(test)]
mod rev58_mut {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
    }

    fn radius(secret: &str) -> Value {
        json!({"name": "r", "protocol": {"PAP": {}},
               "server": [{"name": "s1", "ip_address": "192.0.2.11", "port": 1812,
                           "secret": (crate::snapshot::plain(secret))}]})
    }

    #[test]
    fn rev58_mut_an_answer_that_echoes_a_decoded_secret_does_not_show_it() {
        let (_, c) = collection_named("radius-server-profiles").unwrap();
        for secret in ["Zq7-plain-radius-text", "Zq7!"] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(400, &format!("secret {secret} is invalid"));
            let e = client(&t)
                .with_stored_secrets(true)
                .create_in(c, Container::Folder("Mid"), &radius(secret))
                .unwrap_err();
            assert!(matches!(e, ClientError::Status { .. }), "{e:?}");
            let sent = t.requests();
            let body = String::from_utf8_lossy(&sent[1].body).to_string();
            assert!(body.contains(secret) && !body.contains("scmx1-"), "{body}");
            let text = format!("{e} {e:?}");
            assert!(!text.contains(secret), "{text}");
            assert!(text.contains("<hidden>"), "{text}");
        }
    }

    /// Without the flag of a run that works with secrets, a plain secret
    /// is refused before anything is sent.
    #[test]
    fn rev58_mut_a_plain_secret_is_not_sent_by_a_run_without_secrets() {
        let (_, c) = collection_named("radius-server-profiles").unwrap();
        let t = FakeTransport::default();
        let e = client(&t)
            .create_in(
                c,
                Container::Folder("Mid"),
                &radius("Zq7-plain-radius-text"),
            )
            .unwrap_err();
        assert!(matches!(e, ClientError::BadArgument(_)), "{e:?}");
        assert!(t.all_requests().is_empty(), "something was sent");
    }
}

/// Bug review of item 59.
#[cfg(test)]
mod rev59_bugs {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    /// Since item 59 an export keeps the parameter values of an HTTP server
    /// profile and the app settings of an agent profile, which are words
    /// such as `no`, `yes`, or `1`. The answer to a refused write must
    /// still be readable: such a word is no credential the server echoed.
    #[test]
    fn rev59_bug_a_refusal_stays_readable_when_a_kept_value_is_a_common_word() {
        let (_, c) = collection_named("http-server-profiles").unwrap();
        let profile = json!({"name": "hook",
            "server": [{"name": "s1", "address": "192.0.2.5"}],
            "format": {"system": {"params": [
                {"name": "retry", "value": (crate::snapshot::plain("no"))},
                {"name": "version", "value": (crate::snapshot::plain("1"))}]}}});
        let refusal = r#"{"_errors":[{"code":"API_I00013","message":"Node can be at most 31 characters","details":{}}],"_request_id":"r-1"}"#;
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, refusal);
        let e = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
            .with_stored_secrets(true)
            .create_in(c, Container::Folder("Mid"), &profile)
            .unwrap_err();
        let text = e.to_string();
        assert!(text.contains("Node can be at most 31 characters"), "{text}");
    }
}

/// Security review of item 59: what a refused write of a kept text shows.
#[cfg(test)]
mod rev59_sec {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
    }

    /// A list URL with a credential is kept and sent since item 59. The
    /// client hides the sent text in a server answer only as one whole
    /// string, so a refusal that names the authority of the URL or its
    /// credential parameter puts the password into the error on stderr.
    #[test]
    fn rev59_sec_a_refusal_that_names_part_of_a_sent_list_url_does_not_show_the_credential() {
        let (_, c) = collection_named("external-dynamic-lists").unwrap();
        let url = "https://feeduser:Ed1-pw77@feeds.example/l.txt?token=Tk9-zz8812";
        let list = json!({"name": "e", "type": {"ip": {
            "url": (crate::snapshot::plain(url)), "recurring": {"daily": {"at": "03"}}}}});
        assert_eq!(write_refusal(c, "Mid", &list), None);
        for (answer, secret) in [
            (
                "cannot reach feeduser:Ed1-pw77@feeds.example".to_string(),
                "Ed1-pw77",
            ),
            (
                "the parameter token=Tk9-zz8812 was rejected".to_string(),
                "Tk9-zz8812",
            ),
        ] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(400, &answer);
            let e = client(&t)
                .with_stored_secrets(true)
                .create_in(c, Container::Folder("Mid"), &list)
                .unwrap_err();
            let sent = t.requests();
            let body = String::from_utf8_lossy(&sent[1].body).to_string();
            assert!(body.contains(url), "{body}");
            let text = format!("{e} {e:?}");
            assert!(!text.contains(secret), "{text}");
        }
    }
}

/// End-of-round security review (items 52 to 61).
#[cfg(test)]
mod final_sec {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
    }

    /// Since items 58 and 59 a write carries secrets as their text. The API
    /// words a refusal with part of a value (seen live on 2026-12-24 for a
    /// passphrase that is too long), and the client hides a sent text only
    /// as one whole string, so the start of the secret is in the error.
    #[test]
    fn final_sec_a_refusal_that_echoes_a_cut_secret_does_not_show_its_start() {
        let (_, c) = collection_named("radius-server-profiles").unwrap();
        let secret = "Sup3rSecretRadiusKey-0123456789abcdefXYZ";
        let profile = json!({"name": "r", "server": [{"name": "s1",
            "ip_address": "192.0.2.1", "port": 1812,
            "secret": (crate::snapshot::plain(secret))}]});
        assert_eq!(write_refusal(c, "Mid", &profile), None);
        let t = FakeTransport::default();
        let answer = format!(
            "secret '{}' Node can be at most 31 characters",
            &secret[..31]
        );
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, &answer);
        let e = client(&t)
            .with_stored_secrets(true)
            .create_in(c, Container::Folder("Mid"), &profile)
            .unwrap_err();
        let text = format!("{e} {e:?}");
        assert!(!text.contains(&secret[..12]), "{text}");
    }

    /// `scep_challenge.fixed` is a password by the registry, under a key
    /// whose name holds no secret word. A challenge under eight characters
    /// that the API echoes is printed, because only the key name and the
    /// length decide what is hidden, and not the registry path.
    #[test]
    fn final_sec_a_short_secret_at_a_registry_secret_path_is_hidden_in_a_refusal() {
        let (_, c) = collection_named("scep-profiles").unwrap();
        let profile = json!({"name": "s",
            "scep_challenge": {"fixed": (crate::snapshot::plain("Zq7!xW"))}});
        assert_eq!(write_refusal(c, "Mid", &profile), None);
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, "challenge 'Zq7!xW' is invalid");
        let e = client(&t)
            .with_stored_secrets(true)
            .create_in(c, Container::Folder("Mid"), &profile)
            .unwrap_err();
        let text = format!("{e} {e:?}");
        assert!(!text.contains("Zq7!xW"), "{text}");
    }

    /// The password of a local user is read by id and is a hash the API
    /// never takes back. A hash `is_password_hash` does not know (a scheme
    /// name over three characters) is wrapped into the plain form by
    /// `encode_listed_secrets`, which makes it a text a write sends: an
    /// update would set the user's password to the hash string.
    #[test]
    fn final_sec_a_password_read_by_id_is_never_kept_as_a_text_a_write_sends() {
        let (_, c) = collection_named("local-users").unwrap();
        let hash = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG";
        let mut user = json!({"name": "u", "folder": "Mid", "password": (hash)});
        crate::snapshot::encode_listed_secrets(&mut user, c.secrets);
        let kept = crate::snapshot::canonicalize_keeping(vec![user], c, true);
        assert!(
            !crate::snapshot::is_sendable_secret(&kept[0]["password"]),
            "a hash is held as a sendable text"
        );
        assert!(c.holds_unsendable_secret(&kept[0]));
    }
}

/// End-of-round bug review, part A.
#[cfg(test)]
mod final_bugs {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const ID: &str = "11111111-2222-3333-4444-555555555555";

    fn client(t: &FakeTransport) -> ScmClient {
        ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
    }

    /// Items 53 and 59 together: the answer by id of a local user is put
    /// into the item before `encode_listed_secrets` runs. A hash that
    /// `is_password_hash` does not know (a scheme name of more than three
    /// characters, a `+` or `-` in it) is then taken for a listed text,
    /// kept in the plain form, and a write would send the hash text as the
    /// user's password.
    #[test]
    fn final_bug_a_hash_of_an_unknown_scheme_is_never_a_text_to_send_back() {
        let (_, c) = collection_named("local-users").unwrap();
        let hash = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG";
        let mut user = json!({"name": "u", "folder": "Mid", "password": hash});
        crate::snapshot::encode_listed_secrets(&mut user, c.secrets);
        let kept = crate::snapshot::canonicalize_keeping(vec![user], c, true);
        assert!(
            c.holds_unsendable_secret(&kept[0]),
            "the hash of the answer by id is kept as a text a write sends: {}",
            crate::snapshot::masked(&kept[0])
        );
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(200, "{}");
        let sent = client(&t).with_stored_secrets(true).update_in(
            c,
            ID,
            Container::Folder("Mid"),
            &kept[0],
        );
        let bodies: Vec<String> = t
            .requests()
            .iter()
            .map(|r| String::from_utf8_lossy(&r.body).to_string())
            .collect();
        assert!(
            !bodies.iter().any(|b| b.contains("argon2id")),
            "the hash went out as the password ({sent:?}): {bodies:?}"
        );
    }

    /// Item 56: a password scmuggler made is for a user an import creates.
    /// `holds_unsendable_secret` lets it through for any write, so the
    /// client's second line does not stop an update that would set a new
    /// password for a user the tenant has.
    #[test]
    fn final_bug_an_update_never_carries_a_made_password() {
        let (_, c) = collection_named("local-users").unwrap();
        let made = crate::snapshot::new_password(&[7; 16]);
        let user = json!({"name": "u", "password": (made.clone())});
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900)).respond(200, "{}");
        let sent = client(&t).update_in(c, ID, Container::Folder("Mid"), &user);
        assert!(matches!(sent, Err(ClientError::BadArgument(_))), "{sent:?}");
        assert!(t.all_requests().is_empty(), "something was sent");
    }

    /// Items 58 and 59 together: `decode_plain` hides a decoded text of
    /// fewer than eight characters only under a key named like a secret.
    /// The SCEP challenge is a secret under the key `fixed`, so a short
    /// one that a refusal echoes is in the error on stderr.
    #[test]
    fn final_bug_a_short_decoded_secret_is_not_shown_in_a_refusal() {
        let (_, c) = collection_named("scep-profiles").unwrap();
        let secret = "Zq7-xyz";
        let profile = json!({"name": "s",
            "scep_challenge": {"fixed": (crate::snapshot::plain(secret))}});
        assert_eq!(write_refusal(c, "Mid", &profile), None);
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, &format!("value '{secret}' is invalid"));
        let e = client(&t)
            .with_stored_secrets(true)
            .create_in(c, Container::Folder("Mid"), &profile)
            .unwrap_err();
        let text = format!("{e} {e:?}");
        assert!(!text.contains(secret), "{text}");
    }
}

/// Security review of item 71 (uploads).
#[cfg(test)]
mod rev71_sec {
    use super::*;
    use crate::json::json;

    fn upload(api: &str, c: &str) -> scope::Upload {
        let c = scope::api(api).unwrap().collection(c).unwrap();
        c.upload.unwrap()
    }

    /// RFC 2046 allows a boundary of 70 characters, and one that grows by
    /// two characters per scan costs the square of a hostile text.
    #[test]
    fn rev71_sec_a_text_that_holds_the_boundary_gives_a_short_one_quickly() {
        let words = format!("scmuggler-form{}", "-x".repeat(20_000));
        let body = json!({"name": "d", "keywords": [(words)]});
        let started = std::time::Instant::now();
        let (kind, _) = form_of(upload("dlp", "dictionaries"), &body).unwrap();
        let boundary = kind.split_once("boundary=").unwrap().1;
        assert!(
            boundary.len() <= 70,
            "{} characters after {:?}",
            boundary.len(),
            started.elapsed()
        );
    }

    /// An entry in the form the detail fixture has is a line of the file.
    #[test]
    fn rev71_sec_no_entry_of_a_list_is_dropped_from_its_file_in_silence() {
        let body = json!({"name": "l", "fqdns": {"data": ["a.example.com"], "total": 1}});
        let (_, form) = form_of(upload("adns", "custom-fqdns"), &body).unwrap();
        let form = String::from_utf8(form).unwrap();
        assert!(form.contains("a.example.com"), "{form}");
    }

    /// One entry of a list is one line, so an entry with a line break in
    /// it must not become two entries of the tenant.
    #[test]
    fn rev71_sec_one_entry_never_becomes_two_lines() {
        let one = json!({"name": "d", "keywords": ["alpha\nbeta"]});
        let two = json!({"name": "d", "keywords": ["alpha", "beta"]});
        let form = |v: &Value| form_of(upload("dlp", "dictionaries"), v).map(|(_, form)| form);
        assert_ne!(form(&one), form(&two));
    }
}

/// Review of item 76: the HTTP 404 of a path a tenant does not serve.
#[cfg(test)]
mod rev76 {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    const NOT_FOUND: &str = r#"{"statusCode": 404, "error": "Not Found"}"#;

    fn client(t: &FakeTransport, page_size: usize) -> ScmClient {
        let mut c = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        c.page_size = page_size;
        c
    }

    /// The first page of two: two items of three.
    fn first_page(container: (&str, &str)) -> String {
        let item = |n: &str| {
            let mut object = json::Map::new();
            for (key, value) in [("id", n), ("name", n), container] {
                object.insert(key.to_string(), Value::from(value));
            }
            Value::from(object)
        };
        json!({"data": [(item("a")), (item("b"))], "limit": 2, "offset": 0, "total": 3}).to_string()
    }

    /// A path that answered its first page is served. An HTTP 404 for a
    /// later page is a failure of that listing, as for every other
    /// collection (and as a tenant-level listing treats a later page): it
    /// is no refusal that an export records, and the collection is still
    /// asked for the next folder.
    #[test]
    fn rev76_bug_a_404_for_a_later_page_does_not_mean_the_tenant_does_not_serve_the_path() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 2);
        let steering = collection_named("steering-rules").unwrap().1;
        t.respond_shaped_for(steering.name, 200, &first_page(("folder", "Branch")));
        t.respond_shaped_for(steering.name, 404, NOT_FOUND);
        let listed = c.list_collection(steering, "Branch");
        assert!(
            matches!(listed, Err(ClientError::Status { status: 404, .. })),
            "{listed:?}"
        );
        // The next folder is asked: the path was seen to answer.
        let before = t.shaped_requests().len();
        let next = c.list_collection(steering, "Other");
        assert!(
            matches!(next, Ok(ref items) if items.is_empty()),
            "{next:?}"
        );
        assert_eq!(t.shaped_requests().len(), before + 1);
    }

    /// The same for a snippet, where the answer of the change is an empty
    /// listing: the two objects of the first page are gone without an
    /// error.
    #[test]
    fn rev76_bug_a_404_for_a_later_page_of_a_snippet_is_not_an_empty_listing() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 2);
        let steering = collection_named("steering-rules").unwrap().1;
        t.respond_snippet(steering.name, 200, &first_page(("snippet", "s")));
        t.respond_snippet(steering.name, 404, NOT_FOUND);
        let listed = c.list_in(steering, Container::Snippet("s"));
        assert!(
            matches!(listed, Err(ClientError::Status { status: 404, .. })),
            "{listed:?}"
        );
    }

    /// Only the HTTP 404 of a path that does not exist says that a tenant
    /// does not serve a collection: a 403 fails the read as before, and
    /// the path is asked again.
    #[test]
    fn rev76_mut_a_403_is_no_sign_of_a_path_the_tenant_does_not_serve() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let mut c = client(&t, 200);
        let steering = collection_named("steering-rules").unwrap().1;
        t.respond_shaped_for(steering.name, 403, r#"{"error": "AUTHZ_DENIED"}"#);
        let listed = c.list_collection(steering, "Branch");
        assert!(
            matches!(listed, Err(ClientError::Status { status: 403, .. })),
            "{listed:?}"
        );
        let before = t.shaped_requests().len();
        assert!(c.list_collection(steering, "Other").unwrap().is_empty());
        assert_eq!(t.shaped_requests().len(), before + 1);
    }

    /// A worker transport that answers the steering rules with the HTTP
    /// 404 of a path that does not exist and everything else with an
    /// empty listing.
    #[derive(Clone, Default)]
    struct Workers {
        seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl Transport for Workers {
        fn send(&self, req: &Request) -> Result<Response, HttpError> {
            self.seen.lock().unwrap().push(req.url.clone());
            let (status, body) = match req.url.contains("/steering-rules?") {
                true => (404, NOT_FOUND.to_string()),
                false => (
                    200,
                    r#"{"data": [], "limit": 200, "offset": 0, "total": 0}"#.to_string(),
                ),
            };
            Ok(Response {
                status,
                headers: Vec::new(),
                body: body.into_bytes(),
            })
        }
    }

    /// The answer a worker fetched ahead settles the question like one
    /// received in order, and the listings of the next folder are fetched
    /// ahead without the path the tenant does not serve.
    #[test]
    fn rev76_mut_an_unserved_path_is_not_fetched_ahead_for_the_next_folder() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        let workers = Workers::default();
        let mut c = client(&t, 200);
        let shared = workers.clone();
        c.workers = Some(Box::new(move || {
            Ok(Box::new(shared.clone()) as Box<dyn Transport>)
        }));
        c.jobs = 2;
        let of = |name: &str| collection_named(name).unwrap().1;
        let (steering, templates, tags) = (of("steering-rules"), of("ha-templates"), of("tags"));
        let listings =
            |folder: &'static str| [(steering, folder), (templates, folder), (tags, folder)];
        // The question is settled before anything is fetched ahead.
        t.does_not_serve(steering.name);
        assert!(!c.serves(steering).unwrap());
        let asked = |workers: &Workers, folder: &str| {
            let seen = workers.seen.lock().unwrap();
            seen.iter()
                .filter(|u| u.contains("/steering-rules?"))
                .filter(|u| u.contains(&format!("folder={folder}")))
                .count()
        };
        for folder in ["One", "Two"] {
            c.prefetch(&listings(folder)).unwrap();
            assert_eq!(asked(&workers, folder), 0);
            assert!(matches!(
                c.list_collection(steering, folder),
                Err(ClientError::FolderUnavailable { status: 404, .. })
            ));
            assert!(c.list_collection(templates, folder).unwrap().is_empty());
        }
        assert_eq!(workers.seen.lock().unwrap().len(), 4);
        // The token and the two questions went through the main transport.
        assert_eq!(t.all_requests().len(), 3);
    }
}
