use super::pull::{PullCx, PullOut, Working};
use super::{first_names, warn, RefusedParents};
use crate::client::{self, ClientError, ScmClient};
use crate::error::{bail, Context, Error, Result};
use crate::json::Value;
use crate::scope;
use crate::snapshot::{self, IdMap, Manifest, TenantEntry};
use std::collections::{BTreeMap, BTreeSet};

/// The definitions of the snippets `names` holds, from the raw listing of
/// the tenant's snippets, as the one file a pull limited with `--snippet`
/// has of the tenant level. The ids of those definitions go into `ids`.
pub(super) fn named_definitions(
    mut raw: Vec<Value>,
    names: &[String],
    tsg: &str,
    files: &mut Vec<(String, &'static str, Vec<Value>)>,
    ids: &mut IdMap,
) -> Result<TenantEntry> {
    let api = &scope::SETUP;
    let c = api
        .collection(scope::SETUP_SNIPPETS)
        .context("the setup API has no snippet definitions")?;
    raw.retain(|item| {
        c.name_of(item)
            .is_some_and(|n| names.iter().any(|w| w == n))
    });
    c.own_tenant(&mut raw, tsg);
    for listed in raw.iter().filter_map(|item| c.listed(item)) {
        ids.record_tenant(api.name, c.name, listed);
    }
    let current = c
        .current(raw)
        .map_err(|msg| format!("the listing of tenant {}/{}: {msg}", api.name, c.name))
        .map_err(Error::msg)?;
    files.push((
        snapshot::tenant_dir(api.name),
        c.name,
        c.canonicalize(current),
    ));
    Ok(TenantEntry {
        api: api.name.to_string(),
        collections: vec![c.name.to_string()],
        unavailable: Vec::new(),
    })
}

/// True for a failure of a listing that says nothing certain about the
/// tenant: a status other than 401 and 429, or an answer that is no listing.
pub(super) fn is_soft(e: &ClientError) -> bool {
    match e {
        ClientError::Status { status, .. } => !matches!(status, 401 | 429),
        ClientError::InvalidJson { .. } | ClientError::Pagination { .. } => true,
        _ => false,
    }
}

/// The warning for a collection of an unseen API that is left out.
fn unusable(api: &scope::TenantApi, c: &scope::TenantCollection, why: &str) -> String {
    if !api.unseen {
        return format!(
            "warning: tenant {}/{} is left out of this snapshot: {why}. No tenant was seen to \
             answer this collection of the {} API, which is built from the spec alone, so \
             this may be an answer scmuggler does not know",
            api.name, c.name, api.title
        );
    }
    format!(
        "warning: tenant {}/{} is left out of this snapshot: {why}. No tenant was seen to \
         answer the {} API, so this may be an answer scmuggler does not know, a product the \
         tenant does not have, or a service that is down",
        api.name, c.name, api.title
    )
}

/// Lists a collection that is read only for the ids and names of its
/// objects (`TenantCollection::lookup`) and records them in `ids`. A name
/// that two objects share is recorded for neither, so an id of such an
/// object stays an id in the snapshot. When the API does not serve the
/// listing, or gives an answer that is no whole listing, the references to
/// its objects stay ids as well, with a warning: the collection is no part
/// of the snapshot, so it must not stop the export of what is. A server
/// error, a refused token, and a transport error still end the pull.
fn pull_lookup(
    client: &mut ScmClient,
    api: &scope::TenantApi,
    c: &scope::TenantCollection,
    ids: &mut IdMap,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let raw = match client.list_tenant(api, c) {
        Ok(raw) => raw.into_iter().filter(|v| c.holds(v)).collect::<Vec<_>>(),
        Err(
            e @ (ClientError::TenantApiUnavailable { .. }
            | ClientError::InvalidJson { .. }
            | ClientError::Pagination { .. }),
        ) => {
            eprintln!("not available");
            warn(
                warnings,
                format!(
                    "warning: {e}. The objects of tenant {}/{} are named by their ids in this \
                     snapshot, and an import writes no object that names one",
                    api.name, c.name
                ),
            );
            return Ok(());
        }
        Err(e) => {
            eprintln!("failed");
            return Err(e.into());
        }
    };
    let mut times: BTreeMap<String, usize> = BTreeMap::new();
    for key in raw.iter().filter_map(|item| c.key_of(item)) {
        *times.entry(key).or_default() += 1;
    }
    let mut recorded = 0usize;
    for listed in raw.iter().filter_map(|item| c.listed(item)) {
        if times.get(&listed.name) == Some(&1) && !listed.id.is_empty() {
            ids.record_tenant(api.name, c.name, listed);
            recorded += 1;
        }
    }
    eprintln!("{recorded} name(s)");
    let twice = times.values().filter(|n| **n > 1).count();
    if twice > 0 {
        warn(
            warnings,
            format!(
                "warning: {twice} name(s) of tenant {}/{} are held by more than one object; an \
                 object that names one of them holds its id in this snapshot, and an import does \
                 not write such an object",
                api.name, c.name
            ),
        );
    }
    Ok(())
}

/// Lists every collection of every tenant-level API. A collection the API
/// answers with HTTP 403 or 404 gets no file and is recorded as unavailable,
/// with a warning that holds the server's text; any other failure ends the
/// pull. When the snapshot an export replaces (`previous`) holds that
/// collection, the refusal ends the export instead, because a passing
/// authorization failure must not remove exported config. Every listed revision goes into `ids`; the files hold the current
/// revision of each object in canonical form.
pub(super) fn pull_tenant(
    client: &mut ScmClient,
    cx: &PullCx,
    out: &mut PullOut,
    work: &mut Working,
    licensed: Option<&BTreeSet<String>>,
) -> Result<Vec<TenantEntry>> {
    let mut entries = Vec::new();
    for api in scope::TENANT_APIS {
        if let Some(entry) = read_api(client, cx, out, work, licensed, api)? {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// One tenant-level API while its collections are read.
struct ApiRead {
    api: &'static scope::TenantApi,
    /// The manifest entry of the API.
    entry: TenantEntry,
    /// The directory of the API in the snapshot.
    dir: String,
    /// The locked objects of each collection read so far, by collection:
    /// an object below one of them is shipped content too.
    locked: BTreeMap<&'static str, BTreeSet<String>>,
    /// An API that was never seen to answer is asked once: when its
    /// first listing says the tenant does not have the product, the
    /// other collections are not asked.
    absent: bool,
    /// Whether a listing of this API answered: after that, a refused
    /// token says nothing about the product and fails the pull.
    answered: bool,
    /// Raw listings that a later collection uses again.
    again: BTreeMap<&'static str, Vec<Value>>,
    /// The names a later listing asks for, as the API gave them.
    told: BTreeMap<&'static str, BTreeSet<String>>,
    /// The index behind the last collection whose first page was handed
    /// to the workers, and the URLs that were asked for.
    ahead_until: usize,
    ahead: Vec<String>,
}

/// What a failed read of the API's config is called in an error.
fn what(api: &scope::TenantApi) -> String {
    format!("export the tenant-level {} config", api.title)
}

/// True when the snapshot an export replaces holds a directory of the API.
fn held_any(previous: Option<&Manifest>, api: &scope::TenantApi) -> bool {
    previous
        .and_then(|p| p.tenant_entry(api.name))
        .is_some_and(|t| t.has_dir())
}

/// True when the snapshot an export replaces holds the collection.
fn held(previous: Option<&Manifest>, api: &scope::TenantApi, c: &scope::TenantCollection) -> bool {
    previous
        .and_then(|p| p.tenant_entry(api.name))
        .is_some_and(|t| t.holds(c.name))
}

/// Whether one tenant-level API is read by this pull.
enum Gate {
    /// The API is read.
    Read,
    /// The API is not read and gets no manifest entry.
    Skip,
    /// The subscription lists none of the API's products: it is not asked,
    /// and its collections are recorded as not available.
    Unlicensed,
}

/// Decides whether an API is read: one the other side does not hold or
/// `--tenant-api` leaves out is skipped, and one the subscription does not
/// list is not asked. It fails when the previous snapshot holds an API
/// that would be left out.
fn gate_of(
    cx: &PullCx,
    licensed: Option<&BTreeSet<String>>,
    api: &scope::TenantApi,
) -> Result<Gate> {
    let named = cx.named_apis.as_slice();
    // An API the snapshot of the other side does not hold is not read
    // and gets no entry, as one `--tenant-api` leaves out.
    let compared = cx.compared_apis.as_deref();
    if api.name != scope::SETUP.name
        && compared.is_some_and(|held| !held.iter().any(|n| n == api.name))
    {
        return Ok(Gate::Skip);
    }
    // `--tenant-api` names the APIs to read; the setup API is always read,
    // because the folder and snippet definitions are in it.
    let forced = named.iter().any(|n| n == api.name);
    if !named.is_empty() && !forced && api.name != scope::SETUP.name {
        if held_any(cx.previous, api) {
            bail!(
                "the snapshot in --out holds the tenant-level {} config ({}), which \
                 --tenant-api leaves out; name it with --tenant-api too, or export to another \
                 directory",
                api.title,
                api.name
            );
        }
        return Ok(Gate::Skip);
    }
    // A product the subscription shows the tenant does not have is not
    // asked. Its collections are recorded as not available, so a
    // comparison prints `?` lines and never adds or deletes for them.
    let unlicensed = !forced
        && !api.licensed_by.is_empty()
        && licensed.is_some_and(|apps| !api.licensed_by.iter().any(|id| apps.contains(*id)));
    if unlicensed {
        if held_any(cx.previous, api) {
            bail!(
                "export the tenant-level {} config: the snapshot in --out holds it, and the \
                 tenant's subscription lists none of {} now; the export stops and the \
                 previous snapshot is unchanged (name it with --tenant-api to ask it anyway, \
                 or export to another directory)",
                api.title,
                api.licensed_by.join(", ")
            );
        }
        return Ok(Gate::Unlicensed);
    }
    Ok(Gate::Read)
}

/// Reads the collections of one tenant-level API and gives its manifest
/// entry, or `None` for an API this pull does not read.
fn read_api(
    client: &mut ScmClient,
    cx: &PullCx,
    out: &mut PullOut,
    work: &mut Working,
    licensed: Option<&BTreeSet<String>>,
    api: &'static scope::TenantApi,
) -> Result<Option<TenantEntry>> {
    let mut entry = TenantEntry {
        api: api.name.to_string(),
        collections: Vec::new(),
        unavailable: Vec::new(),
    };
    match gate_of(cx, licensed, api)? {
        Gate::Skip => return Ok(None),
        Gate::Unlicensed => {
            let names: Vec<String> = api
                .collections
                .iter()
                .filter(|c| !c.list.lookup)
                .map(|c| c.name.to_string())
                .collect();
            entry.collections = names.clone();
            entry.unavailable = names;
            warn(
                &mut out.tenant_warnings,
                format!(
                    "warning: the tenant-level {} config ({}) is not asked: the tenant's \
                     subscription lists none of {} (name it with --tenant-api to ask it anyway)",
                    api.title,
                    api.name,
                    api.licensed_by.join(", ")
                ),
            );
            return Ok(Some(entry));
        }
        Gate::Read => {}
    }
    let mut st = ApiRead {
        api,
        entry,
        dir: snapshot::tenant_dir(api.name),
        locked: BTreeMap::new(),
        absent: false,
        answered: false,
        again: BTreeMap::new(),
        told: BTreeMap::new(),
        ahead_until: 0,
        ahead: Vec::new(),
    };
    let read = api.collections.iter().enumerate().try_for_each(|(at, c)| {
        fetch_first_pages_ahead(client, work, &mut st, at)?;
        read_tenant_collection(client, cx, out, work, &mut st, at, c)
    });
    // What was fetched ahead and not taken does not stay for the run.
    client.forget_ahead(&st.ahead);
    read?;
    warn_unavailable(&mut out.tenant_warnings, api, &st.entry);
    Ok(Some(st.entry))
}

/// Hands the first page of the next collections of the API to the worker
/// threads, at most `client::AHEAD_AT_ONCE` at a time, so that their
/// listings do not wait for one another.
///
/// Nothing is sent ahead before a listing of the API answered: until then
/// the tenant may not have the product, or the token may be refused, and
/// such a tenant costs the one request that says so. After that every
/// collection from `at` on is asked, with these exceptions, which are left
/// to be read in order: a collection below a parent, one that asks for the
/// names of another, one that uses the listing of another or is a second
/// view of one, and one that was listed before the folders.
fn fetch_first_pages_ahead(
    client: &mut ScmClient,
    work: &Working,
    st: &mut ApiRead,
    at: usize,
) -> Result<()> {
    let api = st.api;
    if !st.answered || st.absent || at < st.ahead_until {
        return Ok(());
    }
    let next: Vec<(usize, &scope::TenantCollection)> = api
        .collections
        .iter()
        .enumerate()
        .skip(at)
        .filter(|(_, c)| listed_alone(work, api, c))
        .take(client::AHEAD_AT_ONCE)
        .collect();
    st.ahead_until = match next.len() < client::AHEAD_AT_ONCE {
        true => api.collections.len(),
        false => next.last().map_or(api.collections.len(), |(i, _)| i + 1),
    };
    let collections: Vec<&scope::TenantCollection> = next.into_iter().map(|(_, c)| c).collect();
    let asked = client
        .prefetch_tenant(api, &collections)
        .with_context(|| what(api))?;
    st.ahead.extend(asked);
    Ok(())
}

/// True for a collection whose listing is one plain request chain of its
/// own: not below a parent, not a second view or a reuse of another
/// listing, not asked by the names of another, and not read before the
/// folders.
fn listed_alone(work: &Working, api: &scope::TenantApi, c: &scope::TenantCollection) -> bool {
    c.within.is_none()
        && c.links.view_of.is_none()
        && c.list.reuse.is_none()
        && c.list.asks_for.is_none()
        && !work.listed_ahead.contains_key(&(api.name, c.name))
}

/// Starts the worker that reads the cursor listings of the tenant level
/// ahead (`ScmClient::follow_ahead`), before the folders are read. A
/// cursor listing gives each page's cursor with the page before, so its
/// pages cannot be fetched side by side, and a long one is read while
/// the main thread reads the folders and snippets.
///
/// Only an API this pull reads is followed (`gate_of`), and of it only
/// what a complete run lists anyway: the first collection of the API is
/// asked first, and the others only when it answers, because a refusal
/// there can end the asking of the API (`asked_once`, a refused token).
/// An API no tenant was seen to answer is not followed, because an
/// answer of its first collection that cannot be used ends its asking
/// too.
pub(super) fn follow_listings_ahead(
    client: &mut ScmClient,
    cx: &PullCx,
    work: &Working,
    licensed: Option<&BTreeSet<String>>,
) -> Result<()> {
    if !cx.reads_tenant_level() {
        return Ok(());
    }
    let mut listings = Vec::new();
    for api in scope::TENANT_APIS.iter().filter(|api| !api.unseen) {
        if !matches!(gate_of(cx, licensed, api), Ok(Gate::Read)) {
            continue;
        }
        let Some(gate) = api
            .collections
            .first()
            .filter(|c| !c.list.lookup && listed_alone(work, api, c))
        else {
            continue;
        };
        let collections = api
            .collections
            .iter()
            .filter(|c| listed_alone(work, api, c))
            .collect();
        listings.push(client::Following {
            api,
            gate,
            collections,
        });
    }
    client
        .follow_ahead(&listings)
        .context("read the tenant-level listings ahead")
}

/// Warns once about the collections of an API that the tenant does not
/// have: about the whole API when none was served, or about the ones named.
fn warn_unavailable(warnings: &mut Vec<String>, api: &scope::TenantApi, entry: &TenantEntry) {
    let all = api.collections.iter().filter(|c| !c.list.lookup).count();
    let none = entry.unavailable.len() == all;
    if none && entry.unavailable.len() > 3 {
        warn(
            warnings,
            format!(
                "warning: the tenant-level {} config is not in this snapshot: the API does \
                 not serve any of its {} collections for this tenant",
                api.title, all
            ),
        );
    } else if !entry.unavailable.is_empty() {
        warn(
            warnings,
            format!(
                "warning: the tenant-level {} config has no {}: the API does not list {} \
                 for this tenant",
                api.title,
                entry.unavailable.join(", "),
                if entry.unavailable.len() == 1 {
                    "it"
                } else {
                    "them"
                }
            ),
        );
    }
}

/// Reads one collection of a tenant-level API: a lookup collection for its
/// ids alone, and any other into its file, or into the unavailable list of
/// the API's entry when the tenant does not have it. `at` is the index of
/// the collection in the API.
fn read_tenant_collection(
    client: &mut ScmClient,
    cx: &PullCx,
    out: &mut PullOut,
    work: &mut Working,
    st: &mut ApiRead,
    at: usize,
    c: &'static scope::TenantCollection,
) -> Result<()> {
    let api = st.api;
    let verb = cx.verb();
    if c.list.lookup {
        if !st.absent {
            eprint!("{verb} tenant {}/{} ... ", api.name, c.name);
            pull_lookup(client, api, c, &mut out.ids, &mut out.tenant_warnings)
                .with_context(|| what(api))?;
        }
        return Ok(());
    }
    st.entry.collections.push(c.name.to_string());
    // The objects of a collection that belong to objects of another
    // one cannot be listed when that one was not, and a second view
    // of a listing the API does not serve is not asked for.
    let parent_gone = c
        .within
        .map(|within| within.parent)
        .or(c.links.view_of)
        .or(c.list.reuse)
        .or(c.list.asks_for.map(|(_, of)| of))
        .filter(|parent| st.entry.unavailable.iter().any(|u| u == parent));
    let gone = match st.absent {
        true => Some(api.collections[0].name),
        false => parent_gone,
    };
    if let Some(gone) = gone {
        if held(cx.previous, api, c) {
            bail!(
                "{}: the snapshot in --out holds the tenant-level {}/{} config, and the \
                 API does not serve {} for this tenant now; a passing failure gives the \
                 same answer, so the export stops and the previous snapshot is unchanged \
                 (export to another directory if the tenant no longer has the product)",
                what(api),
                api.name,
                c.name,
                gone
            );
        }
        st.entry.unavailable.push(c.name.to_string());
        return Ok(());
    }
    eprint!("{verb} tenant {}/{} ... ", api.name, c.name);
    match list_tenant_collection(client, out, work, st, c) {
        Ok(raw) => keep_tenant_listing(cx, out, st, at, c, raw),
        Err(e) => tenant_listing_failed(cx, out, st, at, c, e),
    }
}

/// The parents of a collection that answered its listing with a refusal.
struct SilentParents {
    /// How the items of the collection name their parent.
    within: scope::Within,
    /// How many parents were asked.
    asked: usize,
    names: Vec<String>,
}

/// The raw answer to the listing of one collection, with what the request
/// could not cover.
struct RawListing {
    listed: std::result::Result<Vec<Value>, ClientError>,
    /// The parents that answered the listing with a refusal while others
    /// answered it.
    gave_nothing: Option<SilentParents>,
    /// The note about names the API could not be asked about.
    unasked_note: Option<String>,
}

/// Gets the raw listing of one collection: the one read ahead, the one an
/// earlier collection of the API read, one request per name or per parent
/// object, or the plain listing.
fn list_raw(
    client: &mut ScmClient,
    out: &PullOut,
    work: &mut Working,
    st: &mut ApiRead,
    c: &'static scope::TenantCollection,
) -> RawListing {
    let api = st.api;
    let mut gave_nothing = None;
    let mut unasked_note = None;
    let listed = match (work.listed_ahead.remove(&(api.name, c.name)), c.within) {
        (Some(raw), _) => Ok(raw),
        (None, None) => match (
            c.list.reuse.and_then(|of| st.again.get(of)),
            c.list.asks_for,
        ) {
            (Some(raw), _) => Ok(raw.clone()),
            (None, Some((param, of))) => {
                let names = st.told.remove(of).unwrap_or_default();
                client
                    .list_named(api, c, param, &names)
                    .map(|(raw, unasked)| {
                        if !unasked.is_empty() {
                            let shown: Vec<String> =
                                unasked.iter().map(|n| crate::text::printable(n)).collect();
                            let listed = first_names(&shown, "");
                            unasked_note = Some(format!(
                                "the API gives no values for {} of the {} name(s) of {of} ({listed}): a \
                                 name that is empty, or that holds a comma and is refused in the path, \
                                 cannot be asked about; the snapshot holds no value of them",
                                shown.len(),
                                names.len()
                            ));
                        }
                        raw
                    })
            }
            (None, None) => client.list_tenant(api, c),
        },
        // One listing for each object the items can belong to.
        (None, Some(within)) => {
            let parents: Vec<(String, String)> = out
                .ids
                .tenant_objects(api.name, within.parent)
                .filter_map(|(name, revisions)| {
                    let id = &revisions.last()?.id;
                    (!id.is_empty()).then(|| (id.clone(), name.to_string()))
                })
                .collect();
            client.list_within(api, c, &parents).map(|(raw, silent)| {
                if !silent.is_empty() {
                    gave_nothing = Some(SilentParents {
                        within,
                        asked: parents.len(),
                        names: silent,
                    });
                }
                raw
            })
        }
    };
    RawListing {
        listed,
        gave_nothing,
        unasked_note,
    }
}

/// Lists one collection and reads the details of its objects, with the
/// warnings about what the listing could not cover. It keeps the raw
/// listing and the names a later collection of the API uses.
fn list_tenant_collection(
    client: &mut ScmClient,
    out: &mut PullOut,
    work: &mut Working,
    st: &mut ApiRead,
    c: &'static scope::TenantCollection,
) -> std::result::Result<Vec<Value>, ClientError> {
    let api = st.api;
    let mut partial: Vec<String> = Vec::new();
    let RawListing {
        listed,
        gave_nothing,
        unasked_note,
    } = list_raw(client, out, work, st, c);
    if let Some(silent) = gave_nothing {
        record_silent_parents(out, api, c, silent);
    }
    let listed = listed
        .and_then(|raw| keep_for_later(st, c, raw))
        .and_then(|raw| read_details(client, api, c, raw, &mut partial));
    let warnings = &mut out.tenant_warnings;
    if let Some(note) = unasked_note {
        warn(
            warnings,
            format!("warning: tenant {}/{}: {note}", api.name, c.name),
        );
    }
    // A list inside an object that could not be read to its end is
    // in the snapshot with its total, and the export says so.
    for line in partial {
        warn(
            warnings,
            format!(
                "warning: tenant {}/{}: {line}; the snapshot holds what was read next \
                 to the total, and a comparison sees only that part",
                api.name, c.name
            ),
        );
    }
    listed
}

/// Warns about the parents that answered the listing with a refusal while
/// others answered it, and records them: their names are in the warning,
/// and the export checks them against the snapshot it replaces.
fn record_silent_parents(
    out: &mut PullOut,
    api: &scope::TenantApi,
    c: &'static scope::TenantCollection,
    silent: SilentParents,
) {
    let SilentParents {
        within,
        asked,
        names: silent,
    } = silent;
    let shown: Vec<String> = silent.iter().map(|n| crate::text::printable(n)).collect();
    let names = first_names(&shown, "");
    warn(
        &mut out.tenant_warnings,
        format!(
            "warning: tenant {}/{}: {} of the {asked} objects of {} answered this \
             listing with a refusal ({names}); the snapshot holds nothing of them \
             for this collection, which may mean that they have none or that the \
             listing failed for them",
            api.name,
            c.name,
            silent.len(),
            crate::diff::tenant_subject(api.name, Some(within.parent)),
        ),
    );
    out.refused_parents.push(RefusedParents {
        dir: snapshot::tenant_dir(api.name),
        collection: c.name,
        key: within.key,
        parents: silent,
    });
}

/// Keeps what a later collection of the API uses of a raw listing: the
/// listing itself for one that reads it again, and, once the listing is
/// gathered into items, their names for one that asks by them.
fn keep_for_later(
    st: &mut ApiRead,
    c: &'static scope::TenantCollection,
    raw: Vec<Value>,
) -> std::result::Result<Vec<Value>, ClientError> {
    let api = st.api;
    if api.collections.iter().any(|d| d.list.reuse == Some(c.name)) {
        st.again.insert(c.name, raw.clone());
    }
    let raw = match c.list.gather {
        Some(gather) => gather(raw).map_err(|msg| ClientError::InvalidJson {
            method: crate::http::Method::Get,
            path: c.list_path.to_string(),
            msg,
        })?,
        None => raw,
    };
    let of = |d: &scope::TenantCollection| d.list.asks_for.is_some_and(|(_, of)| of == c.name);
    if api.collections.iter().any(of) {
        let names = raw.iter().filter_map(|item| c.key_of(item));
        st.told.insert(c.name, names.collect());
    }
    Ok(raw)
}

/// Leaves out the items that are no objects of the collection and reads
/// the details of the others. `partial` gets a line for each list inside an
/// object that could not be read to its end.
fn read_details(
    client: &mut ScmClient,
    api: &scope::TenantApi,
    c: &scope::TenantCollection,
    mut raw: Vec<Value>,
    partial: &mut Vec<String>,
) -> std::result::Result<Vec<Value>, ClientError> {
    let archived = |item: &Value| c.list.archived.is_some_and(|gone| gone(item));
    raw.retain(|item| c.holds(item) && !archived(item));
    if !c.detail.keys.is_empty() || c.detail.download.is_some() {
        let short = client.tenant_details(api, c, &mut raw)?;
        partial.extend(short);
    }
    Ok(raw)
}

/// Records the ids of a listing and shapes it into the current objects of
/// the collection: ids become names, copies are numbered, and the current
/// revision of each object is kept. The error says why the listing cannot
/// be shaped.
fn shape_tenant_listing(
    cx: &PullCx,
    out: &mut PullOut,
    api: &scope::TenantApi,
    c: &scope::TenantCollection,
    mut raw: Vec<Value>,
) -> std::result::Result<Vec<Value>, String> {
    let ids = &mut out.ids;
    c.own_tenant(&mut raw, cx.tsg_id);
    for listed in raw.iter().filter_map(|item| c.listed(item)) {
        ids.record_tenant(api.name, c.name, listed);
    }
    let own = |home: &str, from: &str| home == api.name && from == c.name;
    let named = |ids: &IdMap, from: &str, id: &str, mine: bool| {
        let (home, from) = scope::home_of(api.name, from);
        let found = ids
            .tenant_objects(home, from)
            .find(|(_, revisions)| revisions.iter().any(|l| l.id == id));
        found
            .filter(|_| own(home, from) == mine)
            .map(|(name, _)| name.to_string())
    };
    let holds_name = |ids: &IdMap, from: &str, name: &str| {
        let (home, from) = scope::home_of(api.name, from);
        !ids.revisions(home, from, name).is_empty()
    };
    // An id of the collection's own objects waits until the copies have
    // their numbers, so that it becomes the name of the copy it means.
    let renumbered = !c.identity.every_revision_listed;
    let shaped = c
        .localize_with(
            &mut raw,
            &|from, id| {
                let own = || named(ids, from, id, true).filter(|_| !renumbered);
                named(ids, from, id, false).or_else(own)
            },
            &|from, name| holds_name(ids, from, name),
        )
        .map_err(|msg| format!("the listing of tenant {}/{}: {msg}", api.name, c.name));
    // Copies are numbered once every id is a name, so that
    // equal config gets equal numbers in two tenants. An
    // object told by another it names (a prefix of a site)
    // goes by that name now, and no more by its id. The ids of the
    // collection's own objects are read as the plain names for the
    // numbering, and become the names of the copies after it.
    let names_own = c.refs.iter().any(|r| {
        let mut homes = r.targets().map(|to| scope::home_of(api.name, to));
        r.swaps() && homes.any(|(home, from)| own(home, from))
    });
    let seen = (renumbered && names_own && shaped.is_ok()).then(|| {
        let mut seen = raw.clone();
        let named = c.name_refs(
            &mut seen,
            &|from, id| named(ids, from, id, true),
            &|from, name| holds_name(ids, from, name),
        );
        named.is_ok().then_some(seen)
    });
    c.number_copies_as(&mut raw, seen.flatten().as_deref());
    let mut shaped = shaped;
    if renumbered {
        ids.forget_tenant(api.name, c.name);
        for listed in raw.iter().filter_map(|item| c.listed(item)) {
            ids.record_tenant(api.name, c.name, listed);
        }
        let ids = &*ids;
        let own_names = c
            .name_refs(
                &mut raw,
                &|from, id| named(ids, from, id, true),
                &|from, name| holds_name(ids, from, name),
            )
            .map_err(|msg| format!("the listing of tenant {}/{}: {msg}", api.name, c.name));
        shaped = shaped.and(own_names);
    }
    // A name that two collections of a reference hold says
    // nothing, so the listed id stays in the snapshot.
    let unresolved = raw
        .iter()
        .filter(|item| !c.unresolved_ids(item).is_empty())
        .count();
    if shaped.is_ok() && unresolved > 0 {
        warn(
            &mut out.tenant_warnings,
            format!(
                "warning: {unresolved} object(s) of tenant {}/{} name an object \
                 by an id that scmuggler cannot turn into a name, because two \
                 collections hold an object of that name; the id of this tenant \
                 stays in the snapshot, and such an object is written only into \
                 this tenant",
                api.name, c.name
            ),
        );
    }
    shaped.and_then(|()| {
        c.current(raw).map_err(|msg| {
            format!(
                "the listing of tenant {}/{} does not say which object is \
                     current: {msg} (scmuggler tells the objects of this \
                     collection apart by {}, so two with one value cannot be \
                     exported)",
                api.name,
                c.name,
                c.key_names()
            )
        })
    })
}

/// Turns the answered listing of one collection into its file. A listing
/// of an API or collection no tenant was seen to answer that cannot be
/// shaped is left out with a warning; any other such listing ends the pull.
fn keep_tenant_listing(
    cx: &PullCx,
    out: &mut PullOut,
    st: &mut ApiRead,
    at: usize,
    c: &'static scope::TenantCollection,
    raw: Vec<Value>,
) -> Result<()> {
    let api = st.api;
    st.answered = true;
    let current = match shape_tenant_listing(cx, out, api, c, raw) {
        Ok(current) => current,
        // A listing of an API no tenant was seen to answer
        // that scmuggler cannot read is left out, like one
        // the API did not give.
        Err(msg) if (api.unseen || c.list.unseen) && !held(cx.previous, api, c) => {
            eprintln!("not usable");
            st.absent = api.unseen && at == 0;
            warn(&mut out.tenant_warnings, unusable(api, c, &msg));
            st.entry.unavailable.push(c.name.to_string());
            return Ok(());
        }
        Err(msg) => {
            eprintln!("failed");
            bail!("{}: {msg}", what(api));
        }
    };
    let mut items = c.canonicalize_keeping(current, cx.keep_secrets);
    st.locked.insert(c.name, c.locked_names(&items));
    if cx.records_left_out() {
        let none = BTreeSet::new();
        let parents = c.within.and_then(|w| st.locked.get(w.parent));
        let parents = parents.unwrap_or(&none);
        let (shipped, kept): (Vec<Value>, Vec<Value>) =
            items.into_iter().partition(|item| c.ships(item, parents));
        items = kept;
        let keys = out.left_out.entry(api.name.to_string()).or_default();
        let keys = keys.entry(c.name.to_string()).or_default();
        keys.extend(shipped.iter().filter_map(|item| c.key_of(item)));
    }
    eprintln!("{}", items.len());
    out.files.push((st.dir.clone(), c.name, items));
    Ok(())
}

/// Handles a failed listing of one collection. A refusal that says the
/// tenant does not have the product, and a soft failure of an API no tenant
/// was seen to answer, record the collection as unavailable with a warning;
/// they end the export when the previous snapshot holds the collection.
/// Any other failure ends the pull.
fn tenant_listing_failed(
    cx: &PullCx,
    out: &mut PullOut,
    st: &mut ApiRead,
    at: usize,
    c: &'static scope::TenantCollection,
    e: ClientError,
) -> Result<()> {
    let api = st.api;
    match e {
        e @ (ClientError::TenantApiUnavailable { .. }
        | ClientError::TenantApiUnconfigured { .. }) => tenant_api_refused(cx, out, st, at, c, e),
        // An API no tenant was seen to answer: an answer that is no
        // listing, or a status after the first page, is no reason to
        // fail an export of everything else. A transport error, a
        // 429, and a 401 after the first request of the API still
        // are (a refused token on the first request is
        // `TenantApiUnavailable` from the client).
        e if (api.unseen || c.list.unseen) && is_soft(&e) && !held(cx.previous, api, c) => {
            eprintln!("not usable");
            st.absent = api.unseen && at == 0;
            warn(&mut out.tenant_warnings, unusable(api, c, &e.to_string()));
            st.entry.unavailable.push(c.name.to_string());
            Ok(())
        }
        e => {
            eprintln!("failed");
            Err(e).with_context(|| what(api))
        }
    }
}

/// Handles a listing the API refused as a whole, or was not configured
/// for: the collection is recorded as unavailable, with a warning for the
/// first one of the API, and for every later one of an API no tenant was
/// seen to answer. It ends the export when the previous snapshot
/// holds the collection, and the pull when the token is refused after the
/// API answered.
fn tenant_api_refused(
    cx: &PullCx,
    out: &mut PullOut,
    st: &mut ApiRead,
    at: usize,
    c: &'static scope::TenantCollection,
    e: ClientError,
) -> Result<()> {
    let api = st.api;
    let was_held = held(cx.previous, api, c);
    eprintln!("not available");
    // When the first collection answers for the product,
    // the others are not asked (`TenantApi::asked_once`). A
    // refused token answers for the whole product too.
    let refused = matches!(e, ClientError::TenantApiUnavailable { status: 401, .. });
    if refused && st.answered {
        eprintln!("failed");
        return Err(e).with_context(|| what(api));
    }
    st.absent = refused || (api.asked_once && at == 0);
    if let (true, ClientError::TenantApiUnconfigured { .. }) = (was_held, &e) {
        return Err(e).with_context(|| {
            format!(
                "the snapshot in --out holds the tenant-level {}/{} config, \
                 which was exported with a `region` for this tenant in the \
                 config file; put `region` back, or export to another directory",
                api.name, c.name
            )
        });
    }
    if was_held {
        return Err(e).with_context(|| {
            format!(
                "the snapshot in --out holds the tenant-level {}/{} config, and \
                 the API does not list it now; a passing authorization failure \
                 gives the same answer, so the export stops and the previous \
                 snapshot is unchanged (export to another directory if the \
                 tenant no longer has the product)",
                api.name, c.name
            )
        });
    }
    if st.entry.unavailable.is_empty() || (api.unseen && at > 0) {
        warn(
            &mut out.tenant_warnings,
            refusal_warning(api, at, &e, refused),
        );
    }
    st.entry.unavailable.push(c.name.to_string());
    Ok(())
}

/// The warning for the refusal `e` of the collection at index `at` of an
/// API. `refused` says that the API refused the token.
fn refusal_warning(api: &scope::TenantApi, at: usize, e: &ClientError, refused: bool) -> String {
    let down = match (api.unseen, e) {
        (true, ClientError::TenantApiUnavailable { .. }) => {
            " No tenant was seen to answer this API, so the service may \
             also be down."
        }
        _ => "",
    };
    let hint = match (at, api.refusal_hint) {
        (0, hint) if !hint.is_empty() => format!(" {hint}"),
        _ => String::new(),
    };
    let down = match refused {
        true => {
            " The API refused a fresh token that the config API takes, so \
             the service account has no role for it or the tenant does not \
             have the product."
        }
        false => down,
    };
    format!("warning: {e}{down}{hint}")
}
