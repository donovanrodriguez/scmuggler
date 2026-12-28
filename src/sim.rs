//! A model tenant for tests: a `Transport` that keeps folders, snippets,
//! objects, and rulebases in memory and answers the requests of the SCM
//! config API as the lab tenant was seen to answer them (the "API facts"
//! sections of CLAUDE.md). `export`, `diff`, and `import --apply` run
//! against it unchanged, so a test can read a tenant, write to it, and
//! read it again.
//!
//! The model does not use the reference fields of the registry. It finds a
//! reference by looking for the name of a known object in any string of an
//! object, so its answers to a create that names a missing object (HTTP
//! 400) and to a delete of an object that is still named (HTTP 409) are an
//! independent check of the import planner.
//!
//! What the model takes from live answers: a listing holds the objects of
//! the folders above and of attached snippets; a pre rulebase holds one
//! marker per attached snippet; a created rule lands below the last item
//! of its folder; `top` puts a rule above the folder's own marker; NAT and
//! PBF rules answer a move with HTTP 500, and DoS protection, SD-WAN, and
//! packet broker rules with HTTP 404; a PUT replaces the object; a name is
//! unique over both rulebases of a rule path and over addresses and
//! address groups (HTTP 400); the port of an ethernet interface
//! (`default_value`) is taken once along a folder's line (HTTP 400, "Item
//! 29 facts"); and the defaults `normalize` adds. From item
//! 22: a bare list and a one-object answer are listed as such; a
//! collection that is written by name or replaced whole lists no id; a
//! create by name answers a list that holds the stored object; `PUT` and
//! `DELETE` on the collection path name an object by its name and folder;
//! a new mobile-agent authentication setting gets a name of the model's
//! own (`UserAuth_<n>`); and the BGP routing settings refuse an empty
//! `outbound_routes_for_services` in a `PUT` and store an empty list when
//! the key is left out.
//!
//! What the model assumes, because no tenant showed it:
//! - the marker of a snippet that is attached to a folder with rules lands
//!   below those rules;
//! - a post listing has the order of a pre listing;
//! - an object of a snippet can name only objects of that snippet;
//! - a create under the name of an object that a folder above defines is
//!   accepted, and the two are different objects;
//! - a delete is accepted when another object of that name, in a folder
//!   above, still resolves every reference;
//! - a folder PUT that detaches a snippet is accepted also when an object
//!   of the folder still names an object of that snippet;
//! - names are shared between addresses and address groups in a snippet as
//!   they are in a folder.
//! - an update by name answers a list that holds the stored object, as a
//!   create by name does (the answer was not recorded);
//! - an object that is replaced whole is kept in the first folder its
//!   collection is bound to.
//!
//! What the model leaves out: the merged rule listings of three Prisma
//! Access folders, the count-only answers, the `Prisma Access` and `Shared`
//! naming, refusals of a collection for a folder, paging beyond `limit`
//! and `offset`, and an update by id of a collection whose folder goes in
//! the query or nowhere (the model wants the folder in the body). A reference is checked only for names registered
//! with `Sim::know`, so a test that registers none checks no order.

use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::client::{self, Address, Answer, Collection, FolderIn, ScmClient};
use crate::http::{HttpError, Method, Request, Response, Transport};
use crate::json::{self, Map, Value};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

const API: &str = "https://api.strata.paloaltonetworks.com";
const FOLDERS: &str = "/config/setup/v1/folders";
const SNIPPETS: &str = "/config/setup/v1/snippets";
const LABELS: &str = "/config/setup/v1/labels";

/// The collection whose new entries the server names itself, and the
/// settings object that refuses an empty list at one key in a PUT and
/// stores the empty list when the key is left out ("Item 22 API facts").
const SERVER_NAMED: &str = "/config/mobile-agent/v1/authentication-settings";
const ROUTING: &str = "/config/deployment/v1/bgp-routing";
const ROUTES: &str = "outbound_routes_for_services";
/// The autoscale settings: a `PUT` creates them for a folder that has none
/// and the listing gives them an id (seen live on 2026-12-24).
const AUTOSCALE: &str = "/config/device/v1/autoscale";

/// The collection whose `default_value` (the port) the lab tenant took
/// once along a folder's line ("Item 29 facts").
const PORTED: &str = "/config/network/v1/ethernet-interfaces";
const PORT: &str = "default_value";

/// The paths whose `:move` request the lab tenant answered with HTTP 500,
/// and the ones that have no such route (HTTP 404).
const MOVE_FAILS: &[&str] = &[
    "/config/network/v1/nat-rules",
    "/config/network/v1/pbf-rules",
];
const MOVE_MISSING: &[&str] = &[
    "/config/security/v1/dos-protection-rules",
    "/config/network/v1/sdwan-rules",
    "/config/network/v1/network_packet_broker_rules",
];

/// Where an object is defined.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Home {
    Folder(String),
    Snippet(String),
}

impl Home {
    pub fn folder(name: &str) -> Home {
        Home::Folder(name.to_string())
    }

    pub fn snippet(name: &str) -> Home {
        Home::Snippet(name.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct Obj {
    pub id: String,
    pub path: &'static str,
    pub home: Home,
    /// For a rule: true when it is in the post rulebase.
    pub post: bool,
    /// True for the marker of a snippet in a pre rulebase.
    pub marker: bool,
    /// The object without `id`, `folder`, `snippet`, and `position`.
    pub value: Map,
}

impl Obj {
    pub fn name(&self) -> &str {
        self.value.get("name").and_then(Value::as_str).unwrap_or("")
    }
}

#[derive(Debug, Clone)]
struct Folder {
    id: String,
    name: String,
    parent: String,
    description: String,
    labels: Vec<Value>,
    snippets: Vec<String>,
}

#[derive(Debug, Clone)]
struct Defined {
    id: String,
    value: Map,
}

/// One write request the model received, and the status it answered.
#[derive(Debug, Clone)]
pub struct Written {
    pub method: Method,
    pub url: String,
    pub body: Option<Value>,
    pub status: u16,
}

const LOCAL_USERS: &str = "/config/identity/v1/local-users";
const CERTIFICATES: &str = "/config/identity/v1/certificates";
const CERTIFICATE_IMPORT: &str = "/config/identity/v1/certificates:import";

#[derive(Debug, Clone, Default)]
struct State {
    folders: Vec<Folder>,
    snippets: Vec<Defined>,
    labels: Vec<Defined>,
    objects: Vec<Obj>,
    next_id: u32,
    /// The ids of the certificates that hold a private key.
    keys: BTreeSet<String>,
    /// Names the model takes for the names of objects when it meets them
    /// in a string of another object.
    universe: BTreeSet<String>,
    written: Vec<Written>,
    /// The URL of every list and read request the model received.
    asked: Vec<String>,
    /// Names whose create the model refuses (`Sim::refuse_creates_of`).
    refused: BTreeSet<String>,
}

#[derive(Clone, Default)]
pub struct Sim {
    state: Rc<RefCell<State>>,
}

fn answer(status: u16, body: &Value) -> Response {
    Response {
        status,
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    }
}

fn error(status: u16, code: &str, message: &str) -> Response {
    let mut e = Map::new();
    e.insert("code".to_string(), Value::from(code));
    e.insert("message".to_string(), Value::from(message));
    e.insert("details".to_string(), Value::from(Map::new()));
    let mut body = Map::new();
    body.insert("_errors".to_string(), Value::Array(vec![Value::from(e)]));
    body.insert("_request_id".to_string(), Value::from("sim"));
    answer(status, &Value::from(body))
}

fn decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(b)) => {
                out.push(b);
                i += 3;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).expect("a query value is UTF-8")
}

fn query_of(url: &str) -> Vec<(String, String)> {
    let Some((_, query)) = url.split_once('?') else {
        return Vec::new();
    };
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

fn param<'q>(query: &'q [(String, String)], key: &str) -> Option<&'q str> {
    query
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn is_rule_path(path: &str) -> bool {
    client::all_collections().any(|c| c.path == path && c.rulebase().is_some())
}

fn collection_at(path: &str) -> Option<&'static Collection> {
    client::all_collections().find(|c| c.path == path)
}

/// Every string of `value`, at any depth, that could name another object:
/// the top-level keys that say what and where the object is are left out.
fn strings_of(value: &Map) -> Vec<&str> {
    fn walk<'v>(v: &'v Value, found: &mut Vec<&'v str>) {
        match v {
            Value::String(s) => found.push(s),
            Value::Array(items) => items.iter().for_each(|i| walk(i, found)),
            Value::Object(fields) => fields.values().for_each(|f| walk(f, found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    for (key, v) in value {
        if !["name", "folder", "snippet", "id", "description"].contains(&key.as_str()) {
            walk(v, &mut found);
        }
    }
    found
}

impl State {
    fn new_id(&mut self) -> String {
        self.next_id += 1;
        format!("{:08x}-0000-4000-8000-000000000000", self.next_id)
    }

    /// The folder and the folders above it, the root first.
    fn lineage(&self, folder: &str) -> Vec<&Folder> {
        let mut chain = Vec::new();
        let mut at = self.folders.iter().find(|f| f.name == folder);
        while let Some(f) = at {
            chain.push(f);
            at = self.folders.iter().find(|p| p.name == f.parent);
        }
        chain.reverse();
        chain
    }

    /// The folder through which `folder` lists the objects of `snippet`.
    fn attached_above(&self, folder: &str, snippet: &str) -> Option<&str> {
        self.lineage(folder)
            .into_iter()
            .find(|f| f.snippets.iter().any(|s| s == snippet))
            .map(|f| f.name.as_str())
    }

    /// True when an object defined in `from` can name `target`.
    fn sees(&self, from: &Home, target: &Obj) -> bool {
        match (from, &target.home) {
            (Home::Folder(f), Home::Folder(h)) => self.lineage(f).iter().any(|l| l.name == *h),
            (Home::Folder(f), Home::Snippet(s)) => self.attached_above(f, s).is_some(),
            (Home::Snippet(a), Home::Snippet(b)) => a == b,
            (Home::Snippet(_), Home::Folder(_)) => false,
        }
    }

    /// The first name of the universe in `value` that no object `home`
    /// sees carries.
    fn dangling(&self, home: &Home, value: &Map) -> Option<String> {
        strings_of(value)
            .into_iter()
            .filter(|s| self.universe.contains(*s))
            .find(|s| {
                !self.objects.iter().any(|o| {
                    !o.marker && !is_rule_path(o.path) && o.name() == *s && self.sees(home, o)
                })
            })
            .map(str::to_string)
    }

    /// The objects that name `target` and would name nothing without it.
    pub fn referrers(&self, target: &Obj) -> Vec<&Obj> {
        let name = target.name();
        self.objects
            .iter()
            .filter(|o| o.id != target.id && !o.marker)
            .filter(|o| strings_of(&o.value).contains(&name) && self.sees(&o.home, target))
            .filter(|o| {
                !self.objects.iter().any(|other| {
                    other.id != target.id
                        && !other.marker
                        && !is_rule_path(other.path)
                        && other.name() == name
                        && self.sees(&o.home, other)
                })
            })
            .collect()
    }

    fn render(&self, o: &Obj, folder: Option<&str>) -> Value {
        let mut item = o.value.clone();
        // The collections that are written by name or replaced whole list
        // no id (seen live).
        if collection_at(o.path)
            .is_none_or(|c| c.write.address == Address::Id || c.write.delete_by_id)
            || o.path == AUTOSCALE
        {
            item.insert("id".to_string(), Value::from(o.id.as_str()));
        }
        match (&o.home, folder) {
            (Home::Folder(h), _) => {
                item.insert("folder".to_string(), Value::from(h.as_str()));
            }
            (Home::Snippet(s), Some(listed)) => {
                let at = self.attached_above(listed, s).unwrap_or(listed);
                item.insert("folder".to_string(), Value::from(at));
                item.insert("snippet".to_string(), Value::from(s.as_str()));
            }
            (Home::Snippet(s), None) => {
                item.insert("snippet".to_string(), Value::from(s.as_str()));
            }
        }
        if o.post && o.path == "/config/security/v1/security-rules" && folder.is_some() {
            item.insert("position".to_string(), Value::from("post"));
        }
        Value::from(item)
    }

    fn listing(
        &self,
        path: &'static str,
        query: &[(String, String)],
    ) -> Result<Vec<Value>, Response> {
        let rules = is_rule_path(path);
        let post = param(query, "position") == Some("post");
        if let Some(snippet) = param(query, "snippet") {
            // The model holds no predefined catalog, so the snippet that
            // stands for one lists nothing.
            let catalog = crate::client::all_collections()
                .any(|c| c.path == path && c.list.catalog == Some(snippet));
            if catalog {
                return Ok(Vec::new());
            }
            if !self.snippets.iter().any(|s| s.value["name"] == snippet) {
                return Err(error(
                    400,
                    "API_I00013",
                    &format!("Snippet {snippet} doesn't exist. Please create it before running the command"),
                ));
            }
            let home = Home::snippet(snippet);
            return Ok(self
                .objects
                .iter()
                .filter(|o| o.path == path && o.home == home)
                .map(|o| self.render(o, None))
                .collect());
        }
        let folder = param(query, "folder").unwrap_or_default();
        let lineage = self.lineage(folder);
        if lineage.is_empty() {
            return Err(error(
                400,
                "API_I00013",
                &format!(
                    "Folder {folder} doesn't exist. Please create it before running the command"
                ),
            ));
        }
        let mut items = Vec::new();
        for f in lineage {
            let home = Home::folder(&f.name);
            for o in self
                .objects
                .iter()
                .filter(|o| o.path == path && o.home == home)
            {
                if rules && o.post != post {
                    continue;
                }
                items.push(self.render(o, Some(folder)));
            }
            if rules {
                continue;
            }
            for s in &f.snippets {
                let home = Home::snippet(s);
                for o in self
                    .objects
                    .iter()
                    .filter(|o| o.path == path && o.home == home)
                {
                    items.push(self.render(o, Some(folder)));
                }
            }
        }
        Ok(items)
    }

    /// What the server adds to or drops from an object it stores, as far
    /// as the lab tenant showed it.
    fn normalize(&self, path: &str, value: &mut Map) {
        let default = |value: &mut Map, key: &str, v: Value| {
            value.entry(key.to_string()).or_insert(v);
        };
        match path {
            "/config/security/v1/security-rules" if value.contains_key("action") => {
                default(value, "log_end", Value::from(true));
                default(value, "log_setting", Value::from("Cortex Data Lake"));
                default(value, "policy_type", Value::from("Security"));
            }
            "/config/identity/v1/authentication-rules" => default(
                value,
                "authentication_enforcement",
                Value::from("default-no-captive-portal"),
            ),
            "/config/network/v1/qos-policy-rules" => value.retain(|k, _| {
                [
                    "name",
                    "action",
                    "description",
                    "schedule",
                    "dscp_tos",
                    "disabled",
                ]
                .contains(&k.as_str())
            }),
            // One branch of `protection` is stored (seen live with both).
            "/config/security/v1/dos-protection-rules" => {
                if let Some(Value::Object(protection)) = value.get_mut("protection") {
                    if protection.contains_key("aggregate") {
                        protection.remove("classified");
                    }
                }
            }
            "/config/network/v1/pbf-rules" => {
                default(value, "source_user", Value::Array(vec![Value::from("any")]))
            }
            "/config/objects/v1/application-filters"
            | "/config/security/v1/decryption-profiles" => {
                value.remove("description");
            }
            _ => {}
        }
    }

    /// The ids of the rules and markers of one rulebase of one container,
    /// in order.
    fn rulebase(&self, path: &str, home: &Home, post: bool) -> Vec<usize> {
        let whole = matches!(home, Home::Snippet(_));
        self.objects
            .iter()
            .enumerate()
            .filter(|(_, o)| o.path == path && o.home == *home && (whole || o.post == post))
            .map(|(i, _)| i)
            .collect()
    }

    fn add_markers(&mut self, folder: &str, snippet: &str) {
        let mut paths: Vec<&'static str> = Vec::new();
        for c in client::all_collections().filter(|c| c.rulebase().is_some()) {
            if !paths.contains(&c.path) {
                paths.push(c.path);
            }
        }
        for path in paths {
            let mut value = Map::new();
            value.insert("name".to_string(), Value::from(snippet));
            if path == "/config/security/v1/security-rules" {
                value.insert("policy_type".to_string(), Value::from("Security"));
            }
            let id = self.new_id();
            self.objects.push(Obj {
                id,
                path,
                home: Home::folder(folder),
                post: false,
                marker: true,
                value,
            });
        }
    }

    fn set_snippets(&mut self, folder: &str, snippets: Vec<String>) {
        let Some(at) = self.folders.iter().position(|f| f.name == folder) else {
            return;
        };
        let before = std::mem::replace(&mut self.folders[at].snippets, snippets.clone());
        let home = Home::folder(folder);
        self.objects
            .retain(|o| !(o.marker && o.home == home && !snippets.iter().any(|s| s == o.name())));
        for s in snippets.iter().filter(|s| !before.contains(s)) {
            self.add_markers(folder, s);
        }
    }

    fn create(&mut self, path: &'static str, query: &[(String, String)], body: &Value) -> Response {
        let Some(c) = collection_at(path) else {
            return error(404, "E404", "Not Found");
        };
        let Some(fields) = body.as_object() else {
            return error(400, "API_I00035", "Invalid Request Payload");
        };
        let mut value = fields.clone();
        let in_query = c.write.folder_in == FolderIn::Query;
        let home = match (
            value.remove("folder"),
            value.remove("snippet"),
            param(query, "folder"),
        ) {
            (Some(Value::String(f)), None, None) if !in_query => Home::Folder(f),
            (None, Some(Value::String(s)), None) if !in_query => Home::Snippet(s),
            (None, None, Some(f)) if in_query => Home::folder(f),
            // A collection whose writes name no folder is kept in the
            // folder it is bound to.
            (None, None, None)
                if c.write.folder_in == FolderIn::Nowhere && !c.list.bound_to.is_empty() =>
            {
                Home::folder(c.list.bound_to[0])
            }
            _ => return error(400, "API_I00035", "exactly one container is required"),
        };
        let known = match &home {
            Home::Folder(f) => self.folders.iter().any(|x| x.name == *f),
            Home::Snippet(s) => self.snippets.iter().any(|x| x.value["name"] == s.as_str()),
        };
        if !known {
            return error(400, "API_I00013", "Folder doesn't exist");
        }
        if value.contains_key("id") {
            return error(400, "API_I00035", "id is read-only");
        }
        let rules = is_rule_path(path);
        let post = param(query, "position") == Some("post");
        if rules && param(query, "position").is_none() {
            return error(400, "API_I00035", "position is required");
        }
        let Some(key) = c.key_of(&Value::from(value.clone())) else {
            return error(400, "API_I00035", "the object has no name");
        };
        // A name is unique in its collection and container, over both
        // rulebases of a rule path, and over the collections that share
        // their names (seen live, HTTP 400).
        let shares = |other: &str| {
            other == path
                || client::SHARED_NAMES.iter().any(|group| {
                    let paths: Vec<&str> = group
                        .iter()
                        .filter_map(|name| client::collection_named(name).map(|(_, c)| c.path))
                        .collect();
                    paths.contains(&path) && paths.contains(&other)
                })
        };
        let taken = self.objects.iter().any(|o| {
            shares(o.path)
                && o.home == home
                && !o.marker
                && c.key_of(&Value::from(o.value.clone())).as_deref() == Some(&key)
        });
        if taken {
            return error(
                400,
                "API_I00013",
                &format!("Your configuration is not valid. '{key}' is already in use"),
            );
        }
        if self.refused.contains(&key) {
            return error(400, "API_I00013", "Your configuration is not valid.");
        }
        if let Some(Value::String(port)) = value.get(PORT).filter(|_| path == PORTED) {
            let held = self.objects.iter().any(|o| {
                o.path == PORTED
                    && o.name() != key
                    && self.sees(&home, o)
                    && o.value.get(PORT).and_then(Value::as_str) == Some(port)
            });
            if held {
                return error(
                    400,
                    "PRISMA_ACCESS_API_I00013",
                    &format!("default-value '{port}' is already in use"),
                );
            }
        }
        if let Some(name) = self.dangling(&home, &value) {
            return error(400, "E003", &format!("'{name}' is not a valid reference"));
        }
        self.normalize(path, &mut value);
        let id = self.new_id();
        if path == SERVER_NAMED {
            let name = format!("UserAuth_{}", self.next_id);
            value.insert("name".to_string(), Value::from(name));
        }
        let obj = Obj {
            id,
            path,
            home,
            post,
            marker: false,
            value,
        };
        let stored = self.render(&obj, None);
        self.objects.push(obj);
        match c.write.address {
            // A create by name answers a list that holds the stored object.
            Address::Name => answer(201, &Value::Array(vec![stored])),
            _ => answer(201, &stored),
        }
    }

    fn update(&mut self, path: &'static str, id: &str, body: &Value) -> Response {
        let Some(at) = self
            .objects
            .iter()
            .position(|o| o.path == path && o.id == id && !o.marker)
        else {
            return error(404, "API_I00013", "Object Not Present");
        };
        let Some(fields) = body.as_object() else {
            return error(400, "API_I00035", "Invalid Request Payload");
        };
        let mut value = fields.clone();
        let home = self.objects[at].home.clone();
        let named = match (value.remove("folder"), value.remove("snippet")) {
            (Some(Value::String(f)), None) => Home::Folder(f),
            (None, Some(Value::String(s))) => Home::Snippet(s),
            _ => return error(400, "API_I00035", "exactly one container is required"),
        };
        if named != home || value.contains_key("id") {
            return error(400, "API_I00035", "the container or id does not match");
        }
        if value.get("name").and_then(Value::as_str) != Some(self.objects[at].name()) {
            return error(400, "API_I00035", "the model does not rename an object");
        }
        if let Some(name) = self.dangling(&home, &value) {
            return error(400, "E003", &format!("'{name}' is not a valid reference"));
        }
        self.normalize(path, &mut value);
        self.objects[at].value = value;
        answer(200, &self.render(&self.objects[at], None))
    }

    /// `PUT <path>?folder=<folder>` of an object that is written by name,
    /// and `PUT <path>` of the one object that is replaced whole.
    fn update_at_path(
        &mut self,
        c: &'static Collection,
        query: &[(String, String)],
        body: &Value,
    ) -> Response {
        let Some(fields) = body.as_object() else {
            return error(400, "API_I00035", "Invalid Request Payload");
        };
        let mut value = fields.clone();
        let in_body = value.remove("folder");
        if value.contains_key("id") {
            return error(400, "API_I00035", "id is read-only");
        }
        match c.write.address {
            Address::Name => {
                // A collection whose writes name no folder (the bandwidth
                // allocations) is kept in the folder it is bound to.
                // A SaaS tenant restriction names its folder in the body
                // (seen live; without it the answer was 404).
                let folder = match (c.write.folder_in, c.list.bound_to.first()) {
                    (FolderIn::Nowhere, Some(bound)) => Some(*bound),
                    (FolderIn::Body, _) => in_body.as_ref().and_then(Value::as_str),
                    _ => param(query, "folder"),
                };
                let Some(folder) = folder else {
                    return error(400, "API_I00035", "folder is required");
                };
                let home = Home::folder(folder);
                let name = value.get("name").and_then(Value::as_str).unwrap_or("");
                let Some(at) = self
                    .objects
                    .iter()
                    .position(|o| o.path == c.path && o.home == home && o.name() == name)
                else {
                    return error(404, "API_I00013", "Object Not Present");
                };
                self.normalize(c.path, &mut value);
                self.objects[at].value = value;
                answer(
                    200,
                    &Value::Array(vec![self.render(&self.objects[at], None)]),
                )
            }
            Address::Whole => {
                if c.path == ROUTING {
                    match value.get(ROUTES) {
                        Some(Value::Array(routes)) if routes.is_empty() => {
                            return error(
                                400,
                                "API_I00013",
                                "outbound-routes-for-services is invalid",
                            )
                        }
                        None => {
                            value.insert(ROUTES.to_string(), Value::Array(Vec::new()));
                        }
                        _ => {}
                    }
                }
                let Some(folder) = c.list.bound_to.first() else {
                    return error(
                        400,
                        "API_I00035",
                        "the model knows no folder for this object",
                    );
                };
                // Assumed from the listing, which refuses every folder but
                // the bound one: a write that takes the folder in the
                // query wants that folder.
                if c.write.folder_in == FolderIn::Query && param(query, "folder") != Some(*folder) {
                    return error(400, "API_I00035", "\"folder\" must be the bound folder");
                }
                let home = Home::folder(folder);
                self.normalize(c.path, &mut value);
                // A request that sends only some keys, under names of its
                // own, changes those keys of the stored object and leaves
                // the server's keys (seen live for the shared
                // infrastructure settings, whose answer is the whole
                // object).
                if !c.write.only_sends.is_empty() {
                    let stored = self
                        .objects
                        .iter()
                        .find(|o| o.path == c.path && o.home == home)
                        .map(|o| o.value.clone())
                        .unwrap_or_default();
                    let mut merged = stored;
                    for (listed, wire) in c.write.only_sends {
                        if let Some(sent) = value.get(*wire) {
                            merged.insert(listed.to_string(), sent.clone());
                        }
                    }
                    value = merged;
                }
                match self
                    .objects
                    .iter()
                    .position(|o| o.path == c.path && o.home == home)
                {
                    Some(at) => self.objects[at].value = value,
                    None => {
                        let id = self.new_id();
                        self.objects.push(Obj {
                            id,
                            path: c.path,
                            home,
                            post: false,
                            marker: false,
                            value,
                        });
                    }
                }
                let stored = self
                    .objects
                    .iter()
                    .find(|o| o.path == c.path)
                    .expect("stored");
                answer(200, &self.render(stored, None))
            }
            // The settings of a folder: the body names the folder, and
            // settings the folder does not hold as its own cannot be
            // replaced (seen live: HTTP 404, `No object to edit`).
            Address::Folder => {
                let Some(Value::String(folder)) = fields.get("folder") else {
                    return error(400, "API_I00035", "folder is required");
                };
                let home = Home::folder(folder);
                let found = self
                    .objects
                    .iter()
                    .position(|o| o.path == c.path && o.home == home);
                // Seen live: the autoscale settings are created by a `PUT`
                // for a folder that has none, and the decryption settings
                // answer 404 there. Written by path, as the other facts.
                let at = match found {
                    Some(at) => at,
                    None if c.path == AUTOSCALE => {
                        return self.create(c.path, &[], body);
                    }
                    None => return error(404, "API_I00013", "No object to edit in edit handler"),
                };
                self.normalize(c.path, &mut value);
                self.objects[at].value = value;
                answer(200, &self.render(&self.objects[at], None))
            }
            Address::Id => error(405, "E405", "Method Not Allowed"),
        }
    }

    /// `DELETE <path>?name=<name>&folder=<folder>` of an object that is
    /// written by name.
    fn delete_at_path(&mut self, c: &'static Collection, query: &[(String, String)]) -> Response {
        if c.write.address == Address::Folder {
            let Some(folder) = param(query, "folder") else {
                return error(400, "API_I00035", "folder is required");
            };
            let home = Home::folder(folder);
            let Some(at) = self
                .objects
                .iter()
                .position(|o| o.path == c.path && o.home == home)
            else {
                return error(404, "API_I00013", "Object Not Present");
            };
            let gone = self.objects.remove(at);
            return answer(200, &self.render(&gone, None));
        }
        if c.write.address != Address::Name {
            return error(405, "E405", "Method Not Allowed");
        }
        // A bandwidth allocation is named with its SPN names and without a
        // folder (seen live).
        let place = match c.path.ends_with("/bandwidth-allocations") {
            true => param(query, "spn_name_list").map(|_| "Remote Networks"),
            false => param(query, "folder"),
        };
        let (Some(name), Some(folder)) = (param(query, "name"), place) else {
            return error(400, "API_I00035", "name and folder are required");
        };
        let home = Home::folder(folder);
        let Some(at) = self
            .objects
            .iter()
            .position(|o| o.path == c.path && o.home == home && o.name() == name)
        else {
            return error(404, "API_I00013", "Object Not Present");
        };
        let gone = self.objects.remove(at);
        answer(200, &self.render(&gone, None))
    }

    /// `POST /certificates:import`, as seen live on 2026-12-24: the
    /// certificate is created from the base64 of its PEM text, a key file
    /// needs a passphrase, and a passphrase of more than 31 characters is
    /// refused. The answer is the stored certificate with HTTP 200.
    fn import_certificate(&mut self, body: &Value) -> Response {
        let text = |key: &str| body.get(key).and_then(Value::as_str);
        let decoded = |key: &str| {
            text(key)
                .and_then(crate::http::base64_decode)
                .and_then(|bytes| String::from_utf8(bytes).ok())
        };
        let Some(pem) = decoded("certificate_file").filter(|p| p.contains("BEGIN CERTIFICATE"))
        else {
            return error(400, "API_I00013", "certificate_file is invalid");
        };
        let key = decoded("key_file");
        match (&key, text("passphrase")) {
            (Some(_), None) => return error(400, "API_I00013", "passphrase is required"),
            (Some(key), Some(p)) if p.len() > 31 || !key.contains("PRIVATE KEY") => {
                return error(400, "API_I00013", "Node can be at most 31 characters")
            }
            _ => {}
        }
        let mut object = Map::new();
        for field in ["name", "folder", "snippet"] {
            if let Some(v) = body.get(field) {
                object.insert(field.to_string(), v.clone());
            }
        }
        object.insert("public_key".to_string(), Value::from(pem.trim()));
        // A name the place has is replaced under its id, with its key when
        // the request holds none (seen live on 2026-12-27).
        let home = match (text("folder"), text("snippet")) {
            (Some(folder), _) => Some(Home::folder(folder)),
            (_, Some(snippet)) => Some(Home::Snippet(snippet.to_string())),
            _ => None,
        };
        let held = self.objects.iter_mut().find(|o| {
            o.path == CERTIFICATES
                && Some(&o.home) == home.as_ref()
                && Some(o.name()) == text("name")
        });
        if let Some(held) = held {
            held.value
                .insert("public_key".to_string(), Value::from(pem.trim()));
            if key.is_some() {
                let id = held.id.clone();
                self.keys.insert(id);
            }
            return answer(200, &Value::Object(Map::new()));
        }
        let mut created = self.create(CERTIFICATES, &[], &Value::Object(object));
        if created.status == 201 {
            created.status = 200;
            let stored = crate::json::parse_bytes(&created.body).ok();
            let id = stored
                .as_ref()
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str);
            if let (Some(id), Some(_)) = (id, key) {
                self.keys.insert(id.to_string());
            }
        }
        created
    }

    /// `POST /certificates/<id>:export`, as seen live: the PEM text of the
    /// certificate, followed by an encrypted private key block when the
    /// certificate holds a key and a passphrase was sent. A key without a
    /// passphrase is refused.
    fn export_certificate(&self, id: &str, body: &Value) -> Response {
        let Some(found) = self
            .objects
            .iter()
            .find(|o| o.path == CERTIFICATES && o.id == id)
        else {
            return error(404, "API_I00013", "Object Not Present");
        };
        let mut pem = found
            .value
            .get("public_key")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if self.keys.contains(id) {
            let Some(passphrase) = body.get("passphrase").and_then(Value::as_str) else {
                return error(400, "API_I00013", "Passphrase is needed to include key");
            };
            // Another text for every passphrase, as an encrypted key is.
            let digest = crate::sha256::hex(&crate::sha256::sha256(&[
                id.as_bytes(),
                passphrase.as_bytes(),
            ]));
            pem.push_str(&format!(
                "\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n{digest}\n-----END ENCRYPTED PRIVATE KEY-----"
            ));
        }
        let mut exported = Map::new();
        exported.insert("certificate".to_string(), Value::from(pem));
        answer(200, &Value::Object(exported))
    }

    /// `GET <path>/<id>`: the stored object. For a local user the answer
    /// holds a password hash where the listing shows a mask (seen live on
    /// 2026-12-23); the model derives one from the object, so the same
    /// user gives the same hash.
    fn read(&self, path: &'static str, id: &str) -> Response {
        let Some(found) = self
            .objects
            .iter()
            .find(|o| o.path == path && o.id == id && !o.marker)
        else {
            return error(404, "API_I00013", "Object Not Present");
        };
        let mut shown = self.render(found, None);
        if path == LOCAL_USERS {
            if let Some(fields) = shown.as_object_mut().filter(|f| f.contains_key("password")) {
                let text = Value::Object(fields.clone()).to_string();
                let digest = crate::sha256::hex(&crate::sha256::sha256(&[text.as_bytes()]));
                let hash = format!("$5$simsalt${}", &digest[..43]);
                fields.insert("password".to_string(), Value::from(hash));
            }
        }
        answer(200, &shown)
    }

    fn delete(&mut self, path: &'static str, id: &str) -> Response {
        let Some(at) = self
            .objects
            .iter()
            .position(|o| o.path == path && o.id == id && !o.marker)
        else {
            return error(404, "API_I00013", "Object Not Present");
        };
        if !is_rule_path(path) && !self.referrers(&self.objects[at]).is_empty() {
            return error(409, "API_I00013", "Reference Not Zero");
        }
        let gone = self.objects.remove(at);
        answer(200, &self.render(&gone, None))
    }

    fn move_rule(&mut self, path: &'static str, id: &str, body: &Value) -> Response {
        if MOVE_MISSING.contains(&path) {
            return error(404, "E404", "Not Found");
        }
        let (Some(destination), Some(rulebase)) =
            (body["destination"].as_str(), body["rulebase"].as_str())
        else {
            return error(
                400,
                "API_I00035",
                "destination and rulebase attributes are required",
            );
        };
        if MOVE_FAILS.contains(&path) {
            return error(500, "E500", "An internal server error occurred");
        }
        let Some(at) = self
            .objects
            .iter()
            .position(|o| o.path == path && o.id == id && !o.marker)
        else {
            return error(404, "API_I00013", "Object Not Present");
        };
        let home = self.objects[at].home.clone();
        let post = self.objects[at].post;
        let whole = matches!(home, Home::Snippet(_));
        if !whole && post != (rulebase == "post") {
            return error(400, "API_I00035", "the rule is not in that rulebase");
        }
        let slots = self.rulebase(path, &home, post);
        let mut order: Vec<Obj> = slots.iter().map(|i| self.objects[*i].clone()).collect();
        let from = order
            .iter()
            .position(|o| o.id == id)
            .expect("the rule is in its rulebase");
        let rule = order.remove(from);
        let anchor = body["destination_rule"]
            .as_str()
            .map(|a| order.iter().position(|o| o.id == a));
        let to = match (destination, anchor) {
            ("top", _) => 0,
            ("bottom", _) => order.len(),
            ("before", Some(Some(a))) => a,
            ("after", Some(Some(a))) => a + 1,
            _ => {
                return error(
                    400,
                    "API_I00035",
                    "the destination rule is not in this rulebase",
                )
            }
        };
        order.insert(to, rule);
        for (slot, o) in slots.into_iter().zip(order) {
            self.objects[slot] = o;
        }
        answer(200, &Value::from(Map::new()))
    }

    fn page(items: Vec<Value>, query: &[(String, String)]) -> Response {
        let number = |key: &str, default: usize| {
            param(query, key)
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(default)
        };
        let (limit, offset) = (number("limit", 200), number("offset", 0));
        let total = items.len();
        let data: Vec<Value> = items.into_iter().skip(offset).take(limit).collect();
        let mut page = Map::new();
        page.insert("data".to_string(), Value::Array(data));
        page.insert("limit".to_string(), Value::from(limit as u64));
        page.insert("offset".to_string(), Value::from(offset as u64));
        page.insert("total".to_string(), Value::from(total as u64));
        answer(200, &Value::from(page))
    }

    fn folder_item(f: &Folder, detail: bool) -> Value {
        let mut item = Map::new();
        item.insert("id".to_string(), Value::from(f.id.as_str()));
        item.insert("name".to_string(), Value::from(f.name.as_str()));
        item.insert("parent".to_string(), Value::from(f.parent.as_str()));
        item.insert("type".to_string(), Value::from("container"));
        if detail {
            item.insert(
                "description".to_string(),
                Value::from(f.description.as_str()),
            );
        }
        if detail || !f.labels.is_empty() {
            item.insert("labels".to_string(), Value::Array(f.labels.clone()));
        }
        if !f.snippets.is_empty() {
            let names = f.snippets.iter().map(|s| Value::from(s.as_str())).collect();
            item.insert("snippets".to_string(), Value::Array(names));
        }
        Value::from(item)
    }

    fn defined(d: &Defined) -> Value {
        let mut item = d.value.clone();
        item.insert("id".to_string(), Value::from(d.id.as_str()));
        Value::from(item)
    }

    fn setup(
        &mut self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Option<Response> {
        let (base, id) = [FOLDERS, SNIPPETS, LABELS].iter().find_map(|base| {
            let rest = path.strip_prefix(base)?;
            match rest.strip_prefix('/') {
                Some(id) => Some((*base, Some(id))),
                None if rest.is_empty() => Some((*base, None)),
                None => None,
            }
        })?;
        let fields = body.and_then(Value::as_object).cloned();
        let text = |fields: &Map, key: &str| {
            fields
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let names = |fields: &Map| -> Vec<String> {
            fields
                .get("snippets")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let labels = |fields: &Map| {
            fields
                .get("labels")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        Some(match (base, method, id, fields) {
            (FOLDERS, Method::Get, None, _) => {
                let items = self
                    .folders
                    .iter()
                    .map(|f| Self::folder_item(f, false))
                    .collect();
                Self::page(items, query)
            }
            (FOLDERS, Method::Get, Some(id), _) => match self.folders.iter().find(|f| f.id == id) {
                Some(f) => answer(200, &Self::folder_item(f, true)),
                None => error(404, "E404", "Not Found"),
            },
            (FOLDERS, Method::Post, None, Some(fields)) => {
                let (name, parent) = (text(&fields, "name"), text(&fields, "parent"));
                let known = self.folders.iter().any(|f| f.name == parent);
                if name.is_empty() || !known || self.folders.iter().any(|f| f.name == name) {
                    return Some(error(400, "API_I00035", "the folder cannot be created"));
                }
                let id = self.new_id();
                self.folders.push(Folder {
                    id,
                    name: name.clone(),
                    parent,
                    description: text(&fields, "description").trim().to_string(),
                    labels: labels(&fields),
                    snippets: Vec::new(),
                });
                self.set_snippets(&name, names(&fields));
                let f = self.folders.last().expect("the new folder");
                answer(201, &Self::folder_item(f, true))
            }
            (FOLDERS, Method::Put, Some(id), Some(fields)) => {
                let Some(at) = self.folders.iter().position(|f| f.id == id) else {
                    return Some(error(404, "E404", "Not Found"));
                };
                let name = self.folders[at].name.clone();
                if text(&fields, "name") != name
                    || text(&fields, "parent") != self.folders[at].parent
                {
                    return Some(error(400, "API_I00035", "the model does not move a folder"));
                }
                // An empty description changes nothing and a blank clears it
                // (seen live).
                let told = text(&fields, "description");
                if !told.is_empty() {
                    self.folders[at].description = told.trim().to_string();
                }
                self.folders[at].labels = labels(&fields);
                self.set_snippets(&name, names(&fields));
                answer(200, &Self::folder_item(&self.folders[at], true))
            }
            (SNIPPETS | LABELS, Method::Get, None, _) => {
                let list = if base == SNIPPETS {
                    &self.snippets
                } else {
                    &self.labels
                };
                Self::page(list.iter().map(Self::defined).collect(), query)
            }
            (SNIPPETS | LABELS, Method::Get, Some(id), _) => {
                let list = if base == SNIPPETS {
                    &self.snippets
                } else {
                    &self.labels
                };
                match list.iter().find(|d| d.id == id) {
                    Some(d) => answer(200, &Self::defined(d)),
                    None => error(404, "E404", "Not Found"),
                }
            }
            (SNIPPETS | LABELS, Method::Post, None, Some(mut fields)) => {
                let name = text(&fields, "name");
                let id = self.new_id();
                let list = if base == SNIPPETS {
                    &mut self.snippets
                } else {
                    &mut self.labels
                };
                if name.is_empty() || list.iter().any(|d| d.value["name"] == name.as_str()) {
                    return Some(error(409, "API_I00013", "Name Not Unique"));
                }
                if base == SNIPPETS {
                    fields
                        .entry("enable_prefix".to_string())
                        .or_insert(Value::from(false));
                }
                list.push(Defined { id, value: fields });
                answer(201, &Self::defined(list.last().expect("the new entry")))
            }
            (SNIPPETS | LABELS, Method::Put, Some(id), Some(mut fields)) => {
                let list = if base == SNIPPETS {
                    &mut self.snippets
                } else {
                    &mut self.labels
                };
                let Some(d) = list.iter_mut().find(|d| d.id == id) else {
                    return Some(error(404, "E404", "Not Found"));
                };
                if base == SNIPPETS {
                    let kept = d
                        .value
                        .get("enable_prefix")
                        .cloned()
                        .unwrap_or(Value::from(false));
                    fields.entry("enable_prefix".to_string()).or_insert(kept);
                }
                d.value = fields;
                answer(200, &Self::defined(d))
            }
            _ => error(405, "E405", "Method Not Allowed"),
        })
    }

    fn respond(&mut self, req: &Request) -> Response {
        let Some(rest) = req.url.strip_prefix(API) else {
            return match req.method {
                Method::Post if req.url.contains("/oauth2/") => Response {
                    status: 200,
                    headers: Vec::new(),
                    body: token_body("sim-token", 900).into_bytes(),
                },
                Method::Get => answer(404, &Value::from("not found")),
                _ => panic!("the model has no such API: {} {}", req.method, req.url),
            };
        };
        let body = match req.body.is_empty() {
            true => None,
            false => Some(json::parse_bytes(&req.body).expect("a request body is JSON")),
        };
        let path = rest.split('?').next().unwrap_or_default();
        let query = query_of(&req.url);
        if let Some(found) = self.setup(req.method, path, &query, body.as_ref()) {
            return found;
        }
        if path == CERTIFICATE_IMPORT && req.method == Method::Post {
            return match body {
                Some(body) => self.import_certificate(&body),
                None => error(400, "API_I00035", "Invalid Request Payload"),
            };
        }
        let (base, id, action) = match client::all_collections().find(|c| c.path == path) {
            Some(c) => (c.path, None, None),
            None => {
                let Some((base, tail)) = path.rsplit_once('/') else {
                    return error(404, "E404", "Not Found");
                };
                let Some(c) = collection_at(base) else {
                    return error(404, "E404", "Not Found");
                };
                match tail.split_once(':') {
                    Some((id, action)) => (c.path, Some(id), Some(action)),
                    None => (c.path, Some(tail), None),
                }
            }
        };
        let c = collection_at(base).expect("a registry path");
        match (req.method, id, action, body) {
            (Method::Get, None, None, _) => match (self.listing(base, &query), c.list.answer) {
                (Err(refusal), _) => refusal,
                (Ok(items), Answer::Paged) => Self::page(items, &query),
                (Ok(items), Answer::Bare) => answer(200, &Value::Array(items)),
                (Ok(items), Answer::Object) => {
                    let one = items.into_iter().next();
                    answer(200, &one.unwrap_or_else(|| Value::from(Map::new())))
                }
            },
            (Method::Get, Some(id), None, _) => self.read(base, id),
            (Method::Post, Some(id), Some("export"), Some(body)) if base == CERTIFICATES => {
                self.export_certificate(id, &body)
            }
            (Method::Post, None, None, Some(body)) => self.create(base, &query, &body),
            (Method::Put, Some(id), None, Some(body)) => self.update(base, id, &body),
            (Method::Put, None, None, Some(body)) => self.update_at_path(c, &query, &body),
            (Method::Delete, None, None, None) => self.delete_at_path(c, &query),
            (Method::Delete, Some(id), None, None) => self.delete(base, id),
            (Method::Post, Some(id), Some("move"), Some(body)) => self.move_rule(base, id, &body),
            _ => error(405, "E405", "Method Not Allowed"),
        }
    }
}

impl Transport for Sim {
    fn send(&self, req: &Request) -> Result<Response, HttpError> {
        let mut state = self.state.borrow_mut();
        let response = state.respond(req);
        if req.method == Method::Get && req.url.starts_with(API) {
            state.asked.push(req.url.clone());
        }
        if req.method != Method::Get && req.url.starts_with(API) {
            let body = match req.body.is_empty() {
                true => None,
                false => json::parse_bytes(&req.body).ok(),
            };
            state.written.push(Written {
                method: req.method,
                url: req.url.clone(),
                body,
                status: response.status,
            });
        }
        Ok(response)
    }
}

impl Sim {
    /// A tenant with these folders, given as `(name, parent)` with every
    /// parent before its children.
    pub fn new(folders: &[(&str, &str)]) -> Sim {
        let sim = Sim::default();
        for (name, parent) in folders {
            sim.add_folder(name, parent);
        }
        sim
    }

    pub fn add_folder(&self, name: &str, parent: &str) {
        let mut state = self.state.borrow_mut();
        let id = state.new_id();
        state.folders.push(Folder {
            id,
            name: name.to_string(),
            parent: parent.to_string(),
            description: String::new(),
            labels: Vec::new(),
            snippets: Vec::new(),
        });
    }

    /// Defines a custom snippet, which the snippets listing shows without
    /// a `type`.
    pub fn add_snippet(&self, name: &str) {
        let mut state = self.state.borrow_mut();
        let id = state.new_id();
        let mut value = Map::new();
        value.insert("name".to_string(), Value::from(name));
        value.insert("description".to_string(), Value::from(""));
        value.insert("enable_prefix".to_string(), Value::from(false));
        state.snippets.push(Defined { id, value });
    }

    /// Defines a snippet SCM ships with, which the snippets listing shows
    /// with `type: predefined` (27 of the 30 snippets of the lab tenant).
    pub fn add_predefined_snippet(&self, name: &str) {
        let mut state = self.state.borrow_mut();
        let id = state.new_id();
        let mut value = Map::new();
        value.insert("name".to_string(), Value::from(name));
        value.insert("type".to_string(), Value::from("predefined"));
        state.snippets.push(Defined { id, value });
    }

    /// Defines a label, as the labels listing shows one.
    pub fn add_label(&self, name: &str) {
        let mut state = self.state.borrow_mut();
        let id = state.new_id();
        let mut value = Map::new();
        value.insert("name".to_string(), Value::from(name));
        state.labels.push(Defined { id, value });
    }

    /// Gives a folder a description and puts a label on it.
    pub fn describe(&self, folder: &str, description: &str, label: &str) {
        let mut state = self.state.borrow_mut();
        let f = state
            .folders
            .iter_mut()
            .find(|f| f.name == folder)
            .expect("the folder exists");
        f.description = description.to_string();
        f.labels.push(Value::from(label));
    }

    /// A folder's description, labels, and attached snippets.
    pub fn definition(&self, folder: &str) -> (String, Vec<Value>, Vec<String>) {
        let state = self.state.borrow();
        let f = state.folders.iter().find(|f| f.name == folder);
        let f = f.expect("the folder exists");
        (f.description.clone(), f.labels.clone(), f.snippets.clone())
    }

    /// The names of the labels.
    pub fn labels(&self) -> Vec<String> {
        let state = self.state.borrow();
        let names = state.labels.iter().filter_map(|l| l.value.get("name"));
        names
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    }

    /// Attaches a snippet to a folder. The markers go below the rules the
    /// folder holds at this moment.
    pub fn attach(&self, folder: &str, snippet: &str) {
        let mut state = self.state.borrow_mut();
        let mut names = state
            .folders
            .iter()
            .find(|f| f.name == folder)
            .expect("the folder exists")
            .snippets
            .clone();
        names.push(snippet.to_string());
        state.set_snippets(folder, names);
    }

    /// Stores an object as a create request would, without the checks:
    /// the server's defaults apply, and a reference is not looked at.
    pub fn seed(&self, collection: &str, home: Home, value: &Value) {
        let (_, c) = client::collection_named(collection).expect("a registry collection");
        let post = c.rulebase() == Some(client::Rulebase::Post);
        let mut state = self.state.borrow_mut();
        let mut value = value.as_object().expect("an object").clone();
        state.normalize(c.path, &mut value);
        let id = state.new_id();
        state.objects.push(Obj {
            id,
            path: c.path,
            home,
            post,
            marker: false,
            value,
        });
    }

    /// Names the model takes for references when it finds them in a
    /// string of an object.
    pub fn know(&self, names: impl IntoIterator<Item = String>) {
        self.state.borrow_mut().universe.extend(names);
    }

    /// A tenant with the same folders, snippets, and attachments (and so
    /// the same markers) that holds no object.
    pub fn emptied(&self) -> Sim {
        let mut state = self.state.borrow().clone();
        state.objects.retain(|o| o.marker);
        state.written.clear();
        state.asked.clear();
        Sim {
            state: Rc::new(RefCell::new(state)),
        }
    }

    /// A tenant that has only the root folders of this one.
    pub fn bare(&self) -> Sim {
        let mut state = self.state.borrow().clone();
        state.folders.retain(|f| f.parent.is_empty());
        for f in &mut state.folders {
            f.snippets.clear();
        }
        state.snippets.clear();
        state.labels.clear();
        state.objects.clear();
        state.written.clear();
        state.asked.clear();
        Sim {
            state: Rc::new(RefCell::new(state)),
        }
    }

    pub fn detach(&self, folder: &str, snippet: &str) {
        let mut state = self.state.borrow_mut();
        let mut names = state
            .folders
            .iter()
            .find(|f| f.name == folder)
            .expect("the folder exists")
            .snippets
            .clone();
        names.retain(|n| n != snippet);
        state.set_snippets(folder, names);
    }

    /// Makes every later create of an object with this name fail with
    /// HTTP 400, as a body the API does not accept would.
    pub fn refuse_creates_of(&self, name: &str) {
        self.state.borrow_mut().refused.insert(name.to_string());
    }

    /// A copy that shares nothing with this tenant.
    pub fn fork(&self) -> Sim {
        let mut state = self.state.borrow().clone();
        state.written.clear();
        state.asked.clear();
        Sim {
            state: Rc::new(RefCell::new(state)),
        }
    }

    pub fn client(&self) -> ScmClient {
        ScmClient::new(Box::new(self.clone()), authenticator(&FakeClock::new()))
    }

    pub fn objects(&self) -> Vec<Obj> {
        self.state.borrow().objects.clone()
    }

    /// Changes the stored objects in place.
    /// Gives every certificate named `name` a private key, as one that was
    /// imported with its key has.
    pub fn give_key(&self, name: &str) {
        let mut state = self.state.borrow_mut();
        let ids: Vec<String> = state
            .objects
            .iter()
            .filter(|o| {
                o.path == CERTIFICATES && o.value.get("name").and_then(Value::as_str) == Some(name)
            })
            .map(|o| o.id.clone())
            .collect();
        state.keys.extend(ids);
    }

    /// True when a certificate named `name` holds a private key.
    pub fn has_key(&self, name: &str) -> bool {
        let state = self.state.borrow();
        state.objects.iter().any(|o| {
            o.path == CERTIFICATES
                && o.value.get("name").and_then(Value::as_str) == Some(name)
                && state.keys.contains(&o.id)
        })
    }

    pub fn edit(&self, change: impl FnOnce(&mut Vec<Obj>)) {
        change(&mut self.state.borrow_mut().objects);
    }

    /// The URLs of the list and read requests the model received.
    pub fn asked(&self) -> Vec<String> {
        self.state.borrow().asked.clone()
    }

    pub fn written(&self) -> Vec<Written> {
        self.state.borrow().written.clone()
    }

    /// The names of the objects that name `id` and would name nothing
    /// without it.
    pub fn referrers_of(&self, id: &str) -> Vec<String> {
        let state = self.state.borrow();
        let target = state
            .objects
            .iter()
            .find(|o| o.id == id)
            .expect("a stored object");
        state
            .referrers(target)
            .iter()
            .map(|o| o.name().to_string())
            .collect()
    }

    /// The objects the rule or object `id` names: every object that is no
    /// rule, that the place of `id` sees, and whose name is a string of it.
    pub fn named_by(&self, id: &str) -> Vec<Obj> {
        let state = self.state.borrow();
        let from = state
            .objects
            .iter()
            .find(|o| o.id == id)
            .expect("a stored object");
        let strings = strings_of(&from.value);
        state
            .objects
            .iter()
            .filter(|o| o.id != id && !o.marker && !is_rule_path(o.path))
            .filter(|o| strings.contains(&o.name()) && state.sees(&from.home, o))
            .cloned()
            .collect()
    }

    /// The folders that list an object defined in `home`.
    pub fn folders_seeing(&self, home: &Home) -> Vec<String> {
        let state = self.state.borrow();
        let probe = Obj {
            id: String::new(),
            path: "",
            home: home.clone(),
            post: false,
            marker: false,
            value: Map::new(),
        };
        state
            .folders
            .iter()
            .filter(|f| state.sees(&Home::folder(&f.name), &probe))
            .map(|f| f.name.clone())
            .collect()
    }

    /// The names of the rules and markers of one rulebase of a folder or
    /// snippet, in order.
    pub fn order(&self, collection: &str, home: &Home) -> Vec<String> {
        let (_, c) = client::collection_named(collection).expect("a registry collection");
        let post = c.rulebase() == Some(client::Rulebase::Post);
        let state = self.state.borrow();
        state
            .rulebase(c.path, home, post)
            .into_iter()
            .map(|i| state.objects[i].name().to_string())
            .collect()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{collection_named, ClientError, Container, MoveTo};
    use crate::json::json;

    fn c(name: &str) -> &'static Collection {
        collection_named(name).expect("a registry collection").1
    }

    fn status(e: ClientError) -> u16 {
        match e {
            ClientError::Status { status, .. } => status,
            other => panic!("not a status error: {other:?}"),
        }
    }

    fn tenant() -> Sim {
        let sim = Sim::new(&[("All", ""), ("Mid", "All"), ("Side", "All")]);
        sim.add_snippet("snip");
        sim.know(["x", "t"].map(String::from));
        sim
    }

    fn rule(name: &str) -> Value {
        json!({"name": name, "action": "allow", "source": ["any"]})
    }

    fn id_of(v: &Value) -> String {
        v["id"].as_str().expect("an id").to_string()
    }

    /// rev60 security review: the model files a whole-object `PUT` and a
    /// by-name `PUT` without a folder under the bound folder whatever the
    /// query says, so a request that carries another folder (or none where
    /// the API wants one) looks applied. The listing of these collections
    /// refuses every folder but the bound one ("Item 19 API facts").
    #[test]
    fn rev60_sec_the_model_refuses_a_put_for_a_folder_the_collection_is_not_bound_to() {
        let sim = Sim::new(&[
            ("All", ""),
            ("Mobile Users", "All"),
            ("Remote Networks", "All"),
        ]);
        let put = |query: &str| {
            let url = format!("{API}/config/mobile-agent/v1/locations{query}");
            let body = json!({"region": ["us-east-1"]});
            sim.send(&Request::put(url).json(&body)).unwrap().status
        };
        assert_eq!(put("?folder=Mobile%20Users"), 200);
        assert_ne!(put("?folder=Remote%20Networks"), 200, "another folder");
        assert_ne!(put(""), 200, "no folder");
    }

    /// "Item 20 API facts": a create lands below the folder's last item,
    /// marker included, and `top` puts a rule above the folder's own marker.
    #[test]
    fn a_created_rule_lands_below_the_marker_and_top_puts_it_above() {
        let sim = tenant();
        let mut client = sim.client();
        let rules = c("security-rules");
        client.create(rules, "Mid", &rule("a")).unwrap();
        sim.attach("Mid", "snip");
        let b = client.create(rules, "Mid", &rule("b")).unwrap();
        let home = Home::folder("Mid");
        assert_eq!(sim.order("security-rules", &home), ["a", "snip", "b"]);
        client.move_rule(rules, &id_of(&b), &MoveTo::Top).unwrap();
        assert_eq!(sim.order("security-rules", &home), ["b", "a", "snip"]);
        let marker = sim
            .objects()
            .into_iter()
            .find(|o| o.marker && o.path == rules.path)
            .unwrap();
        client
            .move_rule(rules, &id_of(&b), &MoveTo::After(marker.id.clone()))
            .unwrap();
        assert_eq!(sim.order("security-rules", &home), ["a", "snip", "b"]);
    }

    /// The marker is in the pre listing only, and a post rule is not in it.
    #[test]
    fn a_listing_holds_one_rulebase_and_the_markers_only_in_pre() {
        let sim = tenant();
        sim.attach("Mid", "snip");
        let mut client = sim.client();
        client
            .create(c("security-rules"), "Mid", &rule("pre"))
            .unwrap();
        client
            .create(c("security-rules-post"), "Mid", &rule("post"))
            .unwrap();
        let names = |collection: &str| -> Vec<String> {
            sim.client()
                .list_collection(c(collection), "Mid")
                .unwrap()
                .iter()
                .map(|v| v["name"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(names("security-rules"), ["snip", "pre"]);
        assert_eq!(names("security-rules-post"), ["post"]);
    }

    /// "Item 18 API facts": HTTP 500 for a NAT move and HTTP 404 for a DoS
    /// protection move. The client refuses both itself, so the request is
    /// sent by hand.
    #[test]
    fn a_move_in_a_rulebase_without_a_move_request_fails_as_the_lab_tenant_did() {
        let sim = tenant();
        for (path, wanted) in [
            ("/config/network/v1/nat-rules", 500),
            ("/config/network/v1/pbf-rules", 500),
            ("/config/security/v1/dos-protection-rules", 404),
            ("/config/network/v1/sdwan-rules", 404),
            ("/config/network/v1/network_packet_broker_rules", 404),
        ] {
            let url = format!("{API}{path}/00000001-0000-4000-8000-000000000000:move");
            let body = json!({"destination": "top", "rulebase": "pre"});
            let req = Request::post(&url).json(&body);
            assert_eq!(sim.send(&req).unwrap().status, wanted, "{path}");
        }
    }

    /// "Item 20 API facts": a create that names no object answers HTTP 400.
    #[test]
    fn a_write_that_names_a_missing_object_is_refused_with_400() {
        let sim = tenant();
        let mut client = sim.client();
        let named = json!({"name": "a", "fqdn": "a.example", "tag": ["t"]});
        let e = client.create(c("addresses"), "Mid", &named).unwrap_err();
        assert_eq!(status(e), 400);
        assert!(sim.objects().is_empty());
        // A tag in a folder next to it does not help, one above does.
        sim.seed("tags", Home::folder("Side"), &json!({"name": "t"}));
        assert_eq!(
            status(client.create(c("addresses"), "Mid", &named).unwrap_err()),
            400
        );
        sim.seed("tags", Home::folder("All"), &json!({"name": "t"}));
        let stored = client.create(c("addresses"), "Mid", &named).unwrap();
        // An object of a snippet names only objects of that snippet (an
        // assumption of the model, listed in the module comment).
        let e = client
            .create_in(c("addresses"), Container::Snippet("snip"), &named)
            .unwrap_err();
        assert_eq!(status(e), 400);
        // An update is checked like a create.
        let dangling = json!({"name": "a", "fqdn": "a.example", "tag": ["x"]});
        let e = client
            .update(c("addresses"), &id_of(&stored), "Mid", &dangling)
            .unwrap_err();
        assert_eq!(status(e), 400);
    }

    /// "Item 20 API facts": HTTP 409 `Reference Not Zero` for a delete of
    /// an object that another object names.
    #[test]
    fn a_delete_of_a_named_object_is_refused_with_409() {
        let sim = tenant();
        let mut client = sim.client();
        let tag = client
            .create(c("tags"), "All", &json!({"name": "t"}))
            .unwrap();
        let address = client
            .create(
                c("addresses"),
                "Mid",
                &json!({"name": "a", "fqdn": "a.example", "tag": ["t"]}),
            )
            .unwrap();
        let e = client.delete(c("tags"), &id_of(&tag)).unwrap_err();
        assert_eq!(status(e), 409);
        assert_eq!(sim.objects().len(), 2);
        client.delete(c("addresses"), &id_of(&address)).unwrap();
        client.delete(c("tags"), &id_of(&tag)).unwrap();
        assert!(sim.objects().is_empty());
    }

    /// "Item 17 API facts" and "Item 21 findings": a PUT replaces the
    /// object, so a field left out of the body is gone.
    #[test]
    fn a_put_replaces_the_object() {
        let sim = tenant();
        let mut client = sim.client();
        let stored = client
            .create(
                c("addresses"),
                "Mid",
                &json!({"name": "a", "fqdn": "a.example", "description": "d"}),
            )
            .unwrap();
        let after = client
            .update(
                c("addresses"),
                &id_of(&stored),
                "Mid",
                &json!({"name": "a", "ip_netmask": "192.0.2.1/32"}),
            )
            .unwrap();
        assert_eq!(after.get("description"), None);
        assert_eq!(after.get("fqdn"), None);
        let listed = client.list_collection(c("addresses"), "Mid").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].get("description"), None);
        assert_eq!(listed[0]["ip_netmask"], "192.0.2.1/32");
        assert_eq!(listed[0]["id"], stored["id"]);
    }

    /// "Item 21 findings": a create under an existing name answers HTTP
    /// 400 and changes nothing, for the same collection, for the other
    /// rulebase of a rule path, and for an address group under the name of
    /// an address. Another folder is another set of names.
    #[test]
    fn a_create_under_a_name_that_is_in_use_is_refused_with_400() {
        let sim = tenant();
        let mut client = sim.client();
        let a = json!({"name": "x", "fqdn": "a.example"});
        client.create(c("addresses"), "Mid", &a).unwrap();
        assert_eq!(
            status(client.create(c("addresses"), "Mid", &a).unwrap_err()),
            400
        );
        let group = json!({"name": "x", "dynamic": {"filter": "'no-tag'"}});
        assert_eq!(
            status(
                client
                    .create(c("address-groups"), "Mid", &group)
                    .unwrap_err()
            ),
            400
        );
        client.create(c("address-groups"), "Side", &group).unwrap();
        client
            .create(c("security-rules"), "Mid", &rule("r"))
            .unwrap();
        let e = client
            .create(c("security-rules-post"), "Mid", &rule("r"))
            .unwrap_err();
        assert_eq!(status(e), 400);
        assert_eq!(sim.objects().len(), 3);
        // A service may share the name: only `SHARED_NAMES` share.
        client
            .create(
                c("services"),
                "Mid",
                &json!({"name": "x", "protocol": {"tcp": {"port": "80"}}}),
            )
            .unwrap();
    }

    /// "Item 29 facts": the create of an ethernet interface on a port that
    /// an interface of a folder above holds under another name is refused
    /// with HTTP 400. Another port, and a folder beside it, are free.
    #[test]
    fn a_port_is_taken_once_along_a_folders_line() {
        let sim = tenant();
        let mut client = sim.client();
        let e = c("ethernet-interfaces");
        let on = |name: &str, port: &str| json!({"name": name, "default_value": port});
        client
            .create(e, "All", &on("$eth-internet", "ethernet1/1"))
            .unwrap();
        let refused = client
            .create(e, "Mid", &on("$ethernet1_1", "ethernet1/1"))
            .unwrap_err();
        assert_eq!(status(refused), 400);
        client
            .create(e, "Mid", &on("$ethernet1_2", "ethernet1/2"))
            .unwrap();
        client
            .create(e, "Side", &on("$other", "ethernet1/2"))
            .unwrap();
        assert_eq!(sim.objects().len(), 3);
    }

    /// "Item 20 API facts": a folder lists the objects of the folders
    /// above it and of an attached snippet, the latter with `folder` and
    /// `snippet`; the snippet's own listing has no `folder`.
    #[test]
    fn a_folder_lists_inherited_and_snippet_objects() {
        let sim = tenant();
        sim.attach("All", "snip");
        let mut client = sim.client();
        client
            .create(c("tags"), "All", &json!({"name": "up"}))
            .unwrap();
        client
            .create_in(c("tags"), Container::Snippet("snip"), &json!({"name": "s"}))
            .unwrap();
        client
            .create(c("tags"), "Side", &json!({"name": "side"}))
            .unwrap();
        let listed = client.list_collection(c("tags"), "Mid").unwrap();
        let brief: Vec<(&str, &str, Option<&str>)> = listed
            .iter()
            .map(|v| {
                (
                    v["name"].as_str().unwrap(),
                    v["folder"].as_str().unwrap(),
                    v.get("snippet").and_then(Value::as_str),
                )
            })
            .collect();
        assert_eq!(brief, [("up", "All", None), ("s", "All", Some("snip"))]);
        let own = client
            .list_in(c("tags"), Container::Snippet("snip"))
            .unwrap();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].get("folder"), None);
        assert_eq!(own[0]["snippet"], "snip");
    }

    /// "Item 21 findings", server defaults.
    #[test]
    fn the_server_defaults_are_added_on_create_and_on_put() {
        let sim = tenant();
        let mut client = sim.client();
        let stored = client
            .create(c("security-rules"), "Mid", &rule("r"))
            .unwrap();
        for v in [
            stored.clone(),
            client
                .update(c("security-rules"), &id_of(&stored), "Mid", &rule("r"))
                .unwrap(),
        ] {
            assert_eq!(v["log_end"], true);
            assert_eq!(v["log_setting"], "Cortex Data Lake");
            assert_eq!(v["policy_type"], "Security");
        }
        let auth = client
            .create(
                c("authentication-rules"),
                "Mid",
                &json!({"name": "a", "source": ["any"]}),
            )
            .unwrap();
        assert_eq!(
            auth["authentication_enforcement"],
            "default-no-captive-portal"
        );
    }

    /// "Item 61": the settings a folder names are replaced only where the
    /// folder holds settings of its own (HTTP 404 otherwise, and nothing
    /// is stored), a `PUT` without a folder in its body is refused, and a
    /// `DELETE` removes the settings of the folder its query names and no
    /// other.
    #[test]
    fn rev61_mut_the_settings_of_a_folder_answer_as_the_lab_tenant_did() {
        let sim = tenant();
        let mut client = sim.client();
        let ssl = c("ssl-decryption-settings");
        let own = |sim: &Sim| -> Vec<(String, Value)> {
            let mut all: Vec<(String, Value)> = sim
                .objects()
                .into_iter()
                .filter(|o| o.path == ssl.path)
                .map(|o| match o.home {
                    Home::Folder(f) | Home::Snippet(f) => (f, Value::Object(o.value)),
                })
                .collect();
            all.sort_by(|a, b| a.0.cmp(&b.0));
            all
        };
        let settings = |flag: bool| json!({"ssl_decrypt": {"tcp_use_ts": flag}});
        sim.seed(ssl.name, Home::folder("All"), &settings(false));

        // Mid inherits its settings: there is nothing to delete.
        assert_eq!(own(&sim), [("All".to_string(), settings(false))]);
        let e = client.delete_in_folder(ssl, "Mid").unwrap_err();
        assert_eq!(status(e), 404);
        assert_eq!(own(&sim).len(), 1);

        // A body that names no folder is refused.
        let url = format!("{API}{}", ssl.path);
        let bare = Request::put(url.clone()).json(&settings(true));
        assert_eq!(sim.send(&bare).unwrap().status, 400);
        assert_eq!(own(&sim), [("All".to_string(), settings(false))]);
        assert_eq!(sim.send(&Request::delete(url)).unwrap().status, 400);

        // With settings of its own, Mid is replaced and All stays.
        sim.seed(ssl.name, Home::folder("Mid"), &settings(false));
        client.put_in_folder(ssl, "Mid", &settings(true)).unwrap();
        assert_eq!(
            own(&sim),
            [
                ("All".to_string(), settings(false)),
                ("Mid".to_string(), settings(true)),
            ]
        );

        // The delete takes the settings of the named folder alone.
        client.delete_in_folder(ssl, "Mid").unwrap();
        assert_eq!(own(&sim), [("All".to_string(), settings(false))]);
        let e = client.delete_in_folder(ssl, "Mid").unwrap_err();
        assert_eq!(status(e), 404);
        assert_eq!(own(&sim).len(), 1);
    }

    /// Seen live on 2026-12-24 (item 61): for the autoscale settings a
    /// `PUT {folder}` answers 200 also when the folder has none of its
    /// own, and creates them. Only the decryption settings answer 404.
    #[test]
    fn rev61_bug_a_put_of_autoscale_settings_creates_them_as_the_lab_tenant_did() {
        let sim = tenant();
        let mut client = sim.client();
        // The model answers 404 to the `PUT`, and the client then creates
        // the settings with a `POST` (since item 69).
        client
            .put_in_folder(
                c("ssl-decryption-settings"),
                "Mid",
                &json!({"ssl_decrypt": {}}),
            )
            .unwrap();
        let sent: Vec<(Method, u16)> = sim.written().iter().map(|w| (w.method, w.status)).collect();
        assert_eq!(sent, [(Method::Put, 404), (Method::Post, 201)]);
        client
            .put_in_folder(c("autoscale"), "Mid", &json!({"virtualization": {}}))
            .expect("the lab tenant answered 200 and created the settings");
        let listed = client.list_collection(c("autoscale"), "Mid").unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        // The lab tenant lists autoscale settings with an id.
        assert!(listed[0].get("id").is_some(), "{listed:?}");
    }

    /// The planner gives settings of a snippet a note, because the API
    /// changes them by folder. The client is the second line and must
    /// refuse such a create before anything is sent, as `import::send`
    /// refuses the update and the delete.
    #[test]
    fn rev61_bug_the_client_refuses_a_create_of_folder_settings_in_a_snippet() {
        let sim = tenant();
        let mut client = sim.client();
        let result = client.create_in(
            c("ssl-decryption-settings"),
            Container::Snippet("snip"),
            &json!({"ssl_decrypt": {}}),
        );
        assert!(
            matches!(result, Err(ClientError::BadArgument(_))),
            "{result:?}"
        );
        assert!(sim.written().is_empty(), "a request was sent");
    }
}
