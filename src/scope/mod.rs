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

mod apis;
mod canonical;
mod collection;
mod locks;
mod paths;
mod ranks;
mod refs;
mod request;
mod urls;

pub use apis::*;
pub use collection::*;
pub use paths::*;
pub use urls::*;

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

#[cfg(test)]
mod tests;

/// The fixtures of the collections of the product APIs of item 26, in the
/// order a pull lists them.
#[cfg(test)]
pub mod fixtures;

#[cfg(test)]
mod revrel1;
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

/// Review of the fix pass (release review 2).
#[cfg(test)]
mod revrel;

/// Final review of the fix pass before 1.0.0-rc1.
#[cfg(test)]
mod revfin;

/// Review of the fixes after release reviews 4 and 5.
#[cfg(test)]
mod rev6b;
