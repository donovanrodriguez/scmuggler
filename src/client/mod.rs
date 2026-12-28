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
mod tests;

/// Tests of the transport security audit of 2026-12-17. Each fails as long
/// as the finding it names stands.
#[cfg(test)]
mod audit;

/// Security review of the fix pass of 2026-12-17 (fix34-sec). Each test
/// fails as long as the finding it names stands.
#[cfg(test)]
mod fix34sec;

/// Security review of item 52 (stored secrets). Each test fails as long as
/// the finding it names stands.
#[cfg(test)]
mod rev52_sec;

/// Mutation review of item 52 (stored secrets): the write requests besides
/// a create, and a server answer that echoes a stored secret.
#[cfg(test)]
mod rev52_mut;

#[cfg(test)]
mod rev53_mut;

/// Bug review of item 54 (certificates with private keys).
#[cfg(test)]
mod rev54_bugs;

// Goes at the end of src/client.rs, as a new top-level module after `mod rev53_mut`.
#[cfg(test)]
mod rev54_mut;

/// Mutation review of items 55 and 56.
#[cfg(test)]
mod rev56_mut;

/// Mutation review of item 58: a secret in the plain form goes out as its
/// text, and a server answer that repeats that text does not show it.
#[cfg(test)]
mod rev58_mut;

/// Bug review of item 59.
#[cfg(test)]
mod rev59_bugs;

/// Security review of item 59: what a refused write of a kept text shows.
#[cfg(test)]
mod rev59_sec;

/// End-of-round security review (items 52 to 61).
#[cfg(test)]
mod final_sec;

/// End-of-round bug review, part A.
#[cfg(test)]
mod final_bugs;

/// Security review of item 71 (uploads).
#[cfg(test)]
mod rev71_sec;

/// Review of item 76: the HTTP 404 of a path a tenant does not serve.
#[cfg(test)]
mod rev76;
