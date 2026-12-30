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

mod collection;
mod follow;
mod list;
mod registry;
mod send;
mod tenant;
mod write;

pub use collection::*;
use follow::Follower;
pub use follow::Following;
use list::*;
pub use registry::*;
use send::*;
pub use tenant::*;
pub use write::*;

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
    /// Settings were created with the server's own content, and the request
    /// that stores the sent content failed.
    HalfCreated(Box<ClientError>),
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
            ClientError::HalfCreated(inner) => write!(
                f,
                "{inner}; the settings were created before that, with the server's own \
                 content (run the import again to send the rest)"
            )?,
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
            ClientError::KeyRefused(_)
            | ClientError::NotReplaced(_)
            | ClientError::HalfCreated(_) => WriteOutcome::Unknown,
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
pub type TransportFactory = Box<dyn Fn() -> Result<Box<dyn Transport>, HttpError> + Send + Sync>;

/// List requests `ScmClient::prefetch` sends at the same time unless
/// `--jobs` says otherwise.
/// How many parents in a row may refuse the listing of a collection below
/// them, from the first one on, before the collection counts as not served
/// (see `ScmClient::list_within`).
pub const REFUSALS_IN_A_ROW: usize = 3;

pub const DEFAULT_JOBS: usize = 4;

/// How many answers are fetched ahead in one call beyond the first pages
/// of a folder or snippet (`ScmClient::prefetch_more`): the later pages of
/// one listing, and the first pages of the collections of a tenant-level
/// API. It bounds the answers that wait in memory.
pub const AHEAD_AT_ONCE: usize = 16;

/// Upper bound of `--jobs`. The API's rate limit is not documented.
pub const MAX_JOBS: usize = 8;

pub struct ScmClient {
    transport: Box<dyn Transport>,
    auth: Authenticator,
    /// `None` for a client that sends everything in order, as every test
    /// client does.
    workers: Option<std::sync::Arc<TransportFactory>>,
    jobs: usize,
    /// Answers to the first page of list requests, by URL, fetched ahead
    /// by `prefetch`. `send_to` takes an answer from here once.
    prefetched: std::collections::HashMap<String, Result<Response, HttpError>>,
    /// The worker that reads cursor listings ahead (`follow_ahead`), with
    /// the answers it kept. `send_to` takes those like the ones above.
    follower: Option<Follower>,
    /// The size of the predefined catalog of each collection that has one
    /// (`Collection::catalog`), asked once per run.
    catalogs: std::collections::HashMap<&'static str, usize>,
    /// Whether this tenant serves a collection that it may not serve
    /// (`Collection::unserved`), as `serves` found out once in this run.
    served: BTreeMap<&'static str, bool>,
    /// True when a listing since the last `took_unset_answer` was answered
    /// with one of its collection's `unset_statuses`.
    unset_answer: bool,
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
        client.workers = Some(std::sync::Arc::new(Box::new(|| {
            worker_transport().map(|t| Box::new(t) as Box<dyn Transport>)
        })));
        client.interrupt = crate::interrupt::Interrupt::of_the_process();
        Ok(client)
    }

    /// A client whose `prefetch` gets its worker transports from `factory`,
    /// for tests outside this module.
    #[cfg(test)]
    pub fn with_workers(mut self, factory: TransportFactory, jobs: usize) -> Self {
        self.workers = Some(std::sync::Arc::new(factory));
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

    /// The key of the digests in a snapshot's record of the secrets that
    /// were sent to this tenant (`sent-secrets.yaml`), derived from its
    /// client secret, so that the record alone does not let anyone check
    /// a guess of a secret.
    pub fn sent_key(&self) -> [u8; 32] {
        self.auth.derived_key("scmuggler sent secrets v1")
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
            follower: None,
            catalogs: std::collections::HashMap::new(),
            served: BTreeMap::new(),
            unset_answer: false,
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

    /// Fetches a new token unconditionally.
    pub fn authenticate(&mut self) -> Result<TokenInfo, ClientError> {
        Ok(self.auth.fetch(self.transport.as_ref())?)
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
    match c.list.answer {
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
    match c.list.answer {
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
    for c in ON_REQUEST_PATHS.iter().filter(|c| c.list.catalog.is_some()) {
        match refusal {
            Some(body) => t.respond_catalog(400, body),
            None => t.respond_catalog(200, &answer_of(c, &[])),
        };
    }
}

#[cfg(test)]
mod revrf;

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

/// Answers fetched ahead beyond the first pages of folder listings.
#[cfg(test)]
mod pages;

/// Review of the answers fetched ahead beyond first pages.
#[cfg(test)]
mod revpages;

/// Cursor listings that a worker follows ahead.
#[cfg(test)]
mod follows;

/// Review of the listings followed ahead (rel5a).
#[cfg(test)]
mod rev5a;
#[cfg(test)]
mod rev6a;

/// Review of the migration fixes of 2026-12-29.
#[cfg(test)]
mod revmig;

/// Second review of the write requests of items 60 to 72 (2c).
#[cfg(test)]
mod rev2c;

/// Review of the split of what a write leaves out (release review 5).
#[cfg(test)]
mod rev5b;
