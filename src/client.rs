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
use crate::scope::{Paging, TenantApi, TenantCollection};
use std::fmt;

const BASE_URL: &str = "https://api.strata.paloaltonetworks.com";

pub const FOLDERS_PATH: &str = "/config/setup/v1/folders";

/// Documented default page size for SCM list calls.
const PAGE_SIZE: usize = 200;

/// Upper bound on pages per listing, so a server that ignores `offset` or
/// reports an inflated `total` cannot keep `list_all` requesting forever.
const MAX_PAGES: usize = 10_000;

/// One exported collection: snapshot file name, API path, and query pairs that
/// select it (besides `folder` and paging).
#[derive(Debug)]
pub struct Collection {
    /// Snapshot file name; keep it filesystem-safe.
    pub name: &'static str,
    pub path: &'static str,
    pub query: &'static [(&'static str, &'static str)],
    /// True when the order of the listing is part of the config (a
    /// rulebase). The snapshot then keeps the server's order instead of
    /// sorting by name, and `diff` reports a change of order.
    pub ordered: bool,
    /// Top-level keys removed from each item besides `snapshot::STRIP_KEYS`.
    pub strip: &'static [&'static str],
    /// Paths of the arrays that are sets: the snapshot sorts their members.
    /// A path is the keys from the item down, joined with `.`; an array on
    /// the way adds nothing to it. Every other array keeps the server's
    /// order.
    pub sets: &'static [&'static str],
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

const fn collection(name: &'static str, path: &'static str) -> Collection {
    Collection {
        name,
        path,
        query: &[],
        ordered: false,
        strip: &[],
        sets: &[],
    }
}

/// Config collections exported per snapshot, in dependency order (objects
/// before the policies that reference them). Security rules are split by
/// `position` because the API lists the pre and post rulebases separately,
/// and both are `ordered`: a rulebase is evaluated top to bottom.
pub const EXPORT_PATHS: &[Collection] = &[
    collection("addresses", "/config/objects/v1/addresses"),
    collection("address-groups", "/config/objects/v1/address-groups"),
    collection("services", "/config/objects/v1/services"),
    collection("service-groups", "/config/objects/v1/service-groups"),
    collection("tags", "/config/objects/v1/tags"),
    Collection {
        name: "security-rules",
        path: SECURITY_RULES,
        query: &[("position", "pre")],
        ordered: true,
        strip: RULE_STRIP,
        sets: RULE_SETS,
    },
    Collection {
        name: "security-rules-post",
        path: SECURITY_RULES,
        query: &[("position", "post")],
        ordered: true,
        strip: RULE_STRIP,
        sets: RULE_SETS,
    },
];

/// The security rules a snippet holds, listed with `snippet=<name>`. A
/// snippet answers `position=pre` and `position=post` with the same rules
/// (seen live), so one request and one file cover it. The file keeps the
/// server's order.
pub const SNIPPET_RULES: Collection = Collection {
    name: "security-rules",
    path: SECURITY_RULES,
    query: &[("position", "pre")],
    ordered: true,
    strip: RULE_STRIP,
    sets: RULE_SETS,
};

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
        body: String,
    },
    /// A list request named a snippet the API does not know (see
    /// `is_snippet_refusal`).
    SnippetUnavailable {
        path: String,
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
    /// The caller passed something that cannot be sent. Nothing reached the
    /// network.
    BadArgument(String),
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
            ClientError::FolderUnavailable { path, body } => write!(
                f,
                "GET {path}: HTTP 400: the API does not list this collection for the folder. \
                 Server said: {body}"
            )?,
            ClientError::SnippetUnavailable { path, body } => write!(
                f,
                "GET {path}: HTTP 400: the API does not list this collection for the snippet. \
                 Server said: {body}"
            )?,
            ClientError::TenantApiUnavailable { path, status, body } => write!(
                f,
                "GET {path}: HTTP {status}: the API does not serve this collection for the \
                 tenant (the product may not be licensed, or the service account may lack a \
                 role for it). Server said: {body}"
            )?,
            ClientError::BadArgument(msg) => write!(f, "request not sent: {msg}")?,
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
fn production_transport() -> Result<RetryTransport<ReqwestTransport>, HttpError> {
    Ok(RetryTransport::new(ReqwestTransport::new()?))
}

pub struct ScmClient {
    transport: Box<dyn Transport>,
    auth: Authenticator,
    page_size: usize,
    max_pages: usize,
    /// Page size for tenant-level APIs in place of `TenantApi::page_size`.
    tenant_page_size: Option<usize>,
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
        Ok(Self::new(Box::new(transport), auth))
    }

    /// Builds a client and fetches a token, so bad credentials fail early.
    pub fn connect(tenant: &Tenant) -> error::Result<Self> {
        let mut client = Self::for_tenant(tenant)?;
        client.authenticate()?;
        Ok(client)
    }

    pub fn new(transport: Box<dyn Transport>, auth: Authenticator) -> Self {
        Self {
            transport,
            auth,
            page_size: PAGE_SIZE,
            max_pages: MAX_PAGES,
            tenant_page_size: None,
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

    /// Lists the items of `path` that the snippet `snippet` holds, with the
    /// same paging checks as `list_all`. `extra` query pairs go between
    /// `snippet` and the paging parameters.
    pub fn list_snippet(
        &mut self,
        path: &str,
        snippet: &str,
        extra: &[(&str, &str)],
    ) -> Result<Vec<Value>, ClientError> {
        let mut query = vec![("snippet", snippet)];
        query.extend_from_slice(extra);
        self.list_paged(path, &query)
    }

    /// Lists every folder the setup API returns, devices included (they are
    /// `on-prem` entries), with the same paging checks as `list_all`. The
    /// request takes no `folder` parameter.
    pub fn list_folders(&mut self) -> Result<Vec<Value>, ClientError> {
        self.list_paged(FOLDERS_PATH, &[])
    }

    /// Pages through `path` with `limit` and `offset` appended to `base`.
    fn list_paged(&mut self, path: &str, base: &[(&str, &str)]) -> Result<Vec<Value>, ClientError> {
        let fail = |msg: String| ClientError::Pagination {
            path: path.to_string(),
            msg,
        };
        let mut items = Vec::new();
        let mut prev: Vec<Value> = Vec::new();
        let mut first_total: Option<u64> = None;
        let mut seen_ids = std::collections::HashSet::new();
        for _ in 0..self.max_pages {
            let offset = items.len();
            let limit = self.page_size.to_string();
            let off = offset.to_string();
            let mut query = base.to_vec();
            query.extend([("limit", limit.as_str()), ("offset", off.as_str())]);
            let mut body = self.get_json(path, &query)?;
            let total = body.get("total").and_then(Value::as_u64);
            match (first_total, total) {
                (None, Some(t)) => first_total = Some(t),
                (Some(first), Some(t)) if first != t => {
                    return Err(fail(format!(
                        "total changed from {first} to {t} during the listing; the collection \
                         changed while it was being read, so retry"
                    )))
                }
                _ => {}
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
            let done = match total {
                Some(total) => items.len() as u64 >= total,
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

    /// GET one URL and parse the body as JSON, without pagination.
    pub fn get_json(&mut self, path: &str, query: &[(&str, &str)]) -> Result<Value, ClientError> {
        let resp = self.send(Method::Get, path, query, None)?;
        parse_body(Method::Get, path, &resp)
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
    pub fn create(
        &mut self,
        collection: &Collection,
        folder: &str,
        object: &Value,
    ) -> Result<Value, ClientError> {
        let body = write_body(folder, object)?;
        let resp = self.send(Method::Post, collection.path, collection.query, Some(&body))?;
        parse_object(Method::Post, collection.path, &resp)
    }

    /// Replaces the object `id` with `object` and returns the stored object.
    ///
    /// `PUT <collection path>/<id>` with no query (the spec lists none, also
    /// for security rules). The body is built as for `create`.
    pub fn update(
        &mut self,
        collection: &Collection,
        id: &str,
        folder: &str,
        object: &Value,
    ) -> Result<Value, ClientError> {
        let path = item_path(collection.path, id)?;
        let body = write_body(folder, object)?;
        let resp = self.send(Method::Put, &path, &[], Some(&body))?;
        parse_object(Method::Put, &path, &resp)
    }

    /// Deletes the object `id`: `DELETE <collection path>/<id>` with no query
    /// and no body. The spec describes the 200 answer without content, so
    /// the body is ignored. An object that is still referenced is a 409.
    pub fn delete(&mut self, collection: &Collection, id: &str) -> Result<(), ClientError> {
        let path = item_path(collection.path, id)?;
        self.send(Method::Delete, &path, &[], None)?;
        Ok(())
    }

    /// Moves the security rule `id` inside `rulebase`:
    /// `POST /config/security/v1/security-rules/<id>:move` with a body of
    /// `destination`, `rulebase`, and for before/after `destination_rule`.
    pub fn move_security_rule(
        &mut self,
        id: &str,
        rulebase: Rulebase,
        to: &MoveTo,
    ) -> Result<(), ClientError> {
        let path = format!("{}:move", item_path(SECURITY_RULES, id)?);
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
    /// HTTP 403 and 404 on the first page become
    /// `ClientError::TenantApiUnavailable`; on a later page they are an
    /// ordinary error, because the API answered before.
    pub fn list_tenant(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<Value>, ClientError> {
        let Paging::OffsetWithTotalItems = api.paging;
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
            let query = [("offset", off.as_str()), ("limit", limit.as_str())];
            let resp = match self.send_to(api.base_url, Method::Get, path, &query, None) {
                // Only the first page can say that the API is not there.
                Err(ClientError::Status {
                    status: status @ (403 | 404),
                    body,
                    ..
                }) if offset == 0 => {
                    return Err(ClientError::TenantApiUnavailable {
                        path: path.to_string(),
                        status,
                        body,
                    })
                }
                other => other?,
            };
            let mut body = parse_body(Method::Get, path, &resp)?;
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

    /// Creates an object in a tenant-level collection and returns the
    /// object the server stored, which carries the new id.
    /// `POST <create_path>` with `body` as it is; the caller builds it with
    /// `TenantCollection::write_body`. Sent once.
    pub fn tenant_create(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        body: &Value,
    ) -> Result<Value, ClientError> {
        tenant_body(body)?;
        let resp = self.send_to(api.base_url, Method::Post, c.create_path, &[], Some(body))?;
        parse_object(Method::Post, c.create_path, &resp)
    }

    /// Replaces the object `id` of a tenant-level collection and returns
    /// the stored object: `PUT <update_path>/<id>`. Sent once.
    pub fn tenant_update(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        id: &str,
        body: &Value,
    ) -> Result<Value, ClientError> {
        let path = item_path(c.update_path, id)?;
        tenant_body(body)?;
        let resp = self.send_to(api.base_url, Method::Put, &path, &[], Some(body))?;
        parse_object(Method::Put, &path, &resp)
    }

    /// Deletes the object `id` of a tenant-level collection:
    /// `DELETE <delete_path>/<id>` with no query and no body. The answer's
    /// body is ignored. Sent once.
    pub fn tenant_delete(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        id: &str,
    ) -> Result<(), ClientError> {
        let path = item_path(c.delete_path, id)?;
        self.send_to(api.base_url, Method::Delete, &path, &[], None)?;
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
        let url = if query.is_empty() {
            format!("{base}{path}")
        } else {
            format!("{base}{path}?{}", http::encode_pairs(query))
        };
        let mut retried = false;
        loop {
            let token = self.auth.token(self.transport.as_ref())?;
            let req = match method {
                Method::Get => Request::get(&url),
                Method::Post => Request::post(&url),
                Method::Put => Request::put(&url),
                Method::Delete => Request::delete(&url),
            };
            let req = req.header("Authorization", format!("Bearer {token}"));
            let req = match body {
                Some(body) => req.json(body),
                None => req,
            };
            let resp = self
                .transport
                .send(&req)
                .map_err(|source| ClientError::Network {
                    method,
                    path: path.to_string(),
                    source,
                })?;
            match resp.status {
                401 if !retried => {
                    self.auth.invalidate();
                    retried = true;
                }
                401 => {
                    return Err(ClientError::Unauthorized {
                        method,
                        path: path.to_string(),
                        body: resp.body_snippet(),
                    })
                }
                _ if resp.is_success() => return Ok(resp),
                400 if method == Method::Get
                    && query.iter().any(|(k, _)| *k == "folder")
                    && is_folder_refusal(&resp.body) =>
                {
                    return Err(ClientError::FolderUnavailable {
                        path: path.to_string(),
                        body: resp.body_snippet(),
                    })
                }
                400 if method == Method::Get
                    && query.iter().any(|(k, _)| *k == "snippet")
                    && is_snippet_refusal(&resp.body) =>
                {
                    return Err(ClientError::SnippetUnavailable {
                        path: path.to_string(),
                        body: resp.body_snippet(),
                    })
                }
                status => {
                    return Err(ClientError::Status {
                        method,
                        path: path.to_string(),
                        status,
                        body: resp.body_snippet(),
                    })
                }
            }
        }
    }
}

/// True for the HTTP 400 body the live API sends when a list request names a
/// `snippet` it does not know: `API_I00013` with `details.message`
/// "Snippet <name> doesn't exist. ...". Any other 400 stays an ordinary
/// error.
fn is_snippet_refusal(body: &[u8]) -> bool {
    let Ok(body) = json::parse_bytes(body) else {
        return false;
    };
    let errors = body.get("_errors").and_then(Value::as_array);
    errors.into_iter().flatten().any(|e| {
        e.get("code").and_then(Value::as_str) == Some("API_I00013")
            && e.get("details")
                .and_then(|d| d.get("message"))
                .and_then(Value::as_str)
                .is_some_and(|m| m.starts_with("Snippet ") && m.contains("doesn't exist"))
    })
}

/// True for the two HTTP 400 bodies the live API sends when a folder from
/// the folders listing cannot be used as the `folder` of a list request:
///
/// - `API_I00013` with `details.message` "Folder <name> doesn't exist. ..."
///   (seen for `Colo Connect`, and for a name that is in no listing)
/// - `API_I00035` with a `details` list whose text starts with `"folder"`
///   (seen for security rules in `Service Connections`, which the API
///   excludes by a pattern on the parameter)
///
/// Any other 400 stays an ordinary error, so a request that is wrong for
/// another reason is never taken for an unavailable folder.
fn is_folder_refusal(body: &[u8]) -> bool {
    let Ok(body) = json::parse_bytes(body) else {
        return false;
    };
    let Some(errors) = body.get("_errors").and_then(Value::as_array) else {
        return false;
    };
    errors.iter().any(|e| {
        let details = e.get("details");
        match e.get("code").and_then(Value::as_str) {
            Some("API_I00013") => details
                .and_then(|d| d.get("message"))
                .and_then(Value::as_str)
                .is_some_and(|m| m.starts_with("Folder ") && m.contains("doesn't exist")),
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

fn tenant_body(body: &Value) -> Result<(), ClientError> {
    match body.as_object() {
        Some(_) => Ok(()),
        None => Err(ClientError::BadArgument(
            "the object to write must be a JSON object".to_string(),
        )),
    }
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

/// Builds the body of a create or update: `object` with `folder` set and
/// without `id`, which the spec marks read-only.
///
/// The spec requires exactly one of `folder`, `snippet`, and `device` in the
/// body, so an object that names a snippet or a device is refused, and so is
/// one whose own `folder` differs from the target, because writing it
/// elsewhere would be a silent move. Messages never quote the object.
fn write_body(folder: &str, object: &Value) -> Result<Value, ClientError> {
    let bad = |msg: &str| Err(ClientError::BadArgument(msg.to_string()));
    let Some(map) = object.as_object() else {
        return bad("the object to write must be a JSON object");
    };
    if folder.is_empty() {
        return bad("the folder name is empty");
    }
    if map.contains_key("snippet") || map.contains_key("device") {
        return bad("the object is defined in a snippet or on a device, not in a folder");
    }
    match map.get("folder") {
        None => {}
        Some(Value::String(own)) if own == folder => {}
        Some(_) => return bad("the object's folder field does not name the target folder"),
    }
    let mut map = map.clone();
    map.remove("id");
    map.insert("folder".to_string(), Value::from(folder));
    Ok(Value::from(map))
}

/// Why `create` or `update` would refuse to send `object` to `folder`, so
/// the import planner can leave such an object out before anything is sent.
pub fn write_refusal(folder: &str, object: &Value) -> Option<String> {
    match write_body(folder, object) {
        Err(ClientError::BadArgument(msg)) => Some(msg),
        _ => None,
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
        let _: &ReqwestTransport = transport.inner();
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
        for c in EXPORT_PATHS {
            let (name, path) = (c.name, c.path);
            let body = fixture_for(name);
            let fixture = json::parse(&body).unwrap();
            let total = fixture["total"].as_u64().unwrap() as usize;

            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900))
                .respond(200, &body);
            let items = client(&t, 200).list_all(path, "Shared", c.query).unwrap();

            assert_eq!(items.len(), total, "{name}");
            assert!(
                items.iter().all(|i| i["name"].as_str().is_some()),
                "{name}: every item has a name"
            );
            assert_eq!(t.requests().len(), 2, "{name}: one page is enough");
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
    fn only_the_two_rulebases_are_ordered_collections() {
        let ordered: Vec<&str> = EXPORT_PATHS
            .iter()
            .filter(|c| c.ordered)
            .map(|c| c.name)
            .collect();
        assert_eq!(ordered, ["security-rules", "security-rules-post"]);
    }

    #[test]
    fn only_the_rulebases_declare_sets_and_strip_position() {
        for c in EXPORT_PATHS {
            if c.ordered {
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
            } else {
                assert!(c.strip.is_empty() && c.sets.is_empty(), "{}", c.name);
            }
        }
    }

    #[test]
    fn write_urls_for_every_export_collection() {
        for c in EXPORT_PATHS {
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
            let position = match c.name {
                "security-rules" => "?position=pre",
                "security-rules-post" => "?position=post",
                _ => "",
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
                .move_security_rule(ID, rulebase, &to)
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
            let err = c.move_security_rule(ID, Rulebase::Pre, &to).unwrap_err();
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
                c.move_security_rule(id, Rulebase::Pre, &MoveTo::Top)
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
                |c| c.move_security_rule(ID, Rulebase::Pre, &MoveTo::Top),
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

    #[test]
    fn a_400_that_refuses_the_folder_is_folder_unavailable() {
        for body in [FOLDER_MISSING, FOLDER_PATTERN] {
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
            .list_snippet(SNIPPET_RULES.path, "example snippet", SNIPPET_RULES.query)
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

    #[test]
    fn a_400_that_refuses_the_snippet_is_snippet_unavailable() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900))
            .respond(400, SNIPPET_MISSING);
        let err = client(&t, 200)
            .list_snippet(SNIPPET_RULES.path, "example-unused", SNIPPET_RULES.query)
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
                .list_snippet(SNIPPET_RULES.path, "x", SNIPPET_RULES.query)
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
            c.tenant_update(&AIRS, profiles(), ID, &body).unwrap();
            c.tenant_delete(&AIRS, profiles(), ID).unwrap();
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
                c.tenant_update(&AIRS, profiles(), "x/../y", &body)
                    .unwrap_err(),
                c.tenant_delete(&AIRS, profiles(), "").unwrap_err(),
                c.tenant_create(&AIRS, profiles(), &json!([1])).unwrap_err(),
                c.tenant_update(&AIRS, profiles(), ID, &json!("p"))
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
            let e = c.tenant_delete(&AIRS, topics(), ID).unwrap_err();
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
}
