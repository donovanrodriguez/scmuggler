use super::{warn, PullCx, PullOut, RefusedParents};
use crate::client::{ClientError, ScmClient};
use crate::error::{bail, Context, Error, Result};
use crate::json::Value;
use crate::scope;
use crate::snapshot::{self, IdMap, TenantEntry};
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
    licensed: Option<&BTreeSet<String>>,
    record_left_out: bool,
) -> Result<Vec<TenantEntry>> {
    let (tsg, verb, previous) = (cx.tsg_id, cx.verb, cx.previous);
    let named = cx.named_apis.as_slice();
    let PullOut {
        listed_ahead,
        files,
        ids,
        tenant_warnings: warnings,
        refused_parents: refused,
        left_out,
        ..
    } = out;
    let mut left_out = record_left_out.then_some(left_out);
    let mut entries = Vec::new();
    for api in scope::TENANT_APIS {
        // The locked objects of each collection read so far, by collection:
        // an object below one of them is shipped content too.
        let mut locked: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        let mut entry = TenantEntry {
            api: api.name.to_string(),
            collections: Vec::new(),
            unavailable: Vec::new(),
        };
        let dir = snapshot::tenant_dir(api.name);
        let held_any = || {
            previous
                .and_then(|p| p.tenant_entry(api.name))
                .is_some_and(|t| t.has_dir())
        };
        // An API the snapshot of the other side does not hold is not read
        // and gets no entry, as one `--tenant-api` leaves out.
        let compared = client.compared_apis();
        if api.name != scope::SETUP.name
            && compared.is_some_and(|held| !held.iter().any(|n| n == api.name))
        {
            continue;
        }
        // `--tenant-api` names the APIs to read; the setup API is always read,
        // because the folder and snippet definitions are in it.
        let forced = named.iter().any(|n| n == api.name);
        if !named.is_empty() && !forced && api.name != scope::SETUP.name {
            if held_any() {
                bail!(
                    "the snapshot in --out holds the tenant-level {} config ({}), which \
                     --tenant-api leaves out; name it with --tenant-api too, or export to another \
                     directory",
                    api.title,
                    api.name
                );
            }
            continue;
        }
        // A product the subscription shows the tenant does not have is not
        // asked. Its collections are recorded as not available, so a
        // comparison prints `?` lines and never adds or deletes for them.
        let unlicensed = !forced
            && !api.licensed_by.is_empty()
            && licensed.is_some_and(|apps| !api.licensed_by.iter().any(|id| apps.contains(*id)));
        if unlicensed {
            if held_any() {
                bail!(
                    "export the tenant-level {} config: the snapshot in --out holds it, and the \
                     tenant's subscription lists none of {} now; the export stops and the \
                     previous snapshot is unchanged (name it with --tenant-api to ask it anyway, \
                     or export to another directory)",
                    api.title,
                    api.licensed_by.join(", ")
                );
            }
            let names: Vec<String> = api
                .collections
                .iter()
                .filter(|c| !c.lookup)
                .map(|c| c.name.to_string())
                .collect();
            entry.collections = names.clone();
            entry.unavailable = names;
            warn(
                warnings,
                format!(
                    "warning: the tenant-level {} config ({}) is not asked: the tenant's \
                     subscription lists none of {} (name it with --tenant-api to ask it anyway)",
                    api.title,
                    api.name,
                    api.licensed_by.join(", ")
                ),
            );
            entries.push(entry);
            continue;
        }
        // An API that was never seen to answer is asked once: when its
        // first listing says the tenant does not have the product, the
        // other collections are not asked.
        let mut absent = false;
        // Whether a listing of this API answered: after that, a refused
        // token says nothing about the product and fails the pull.
        let mut answered = false;
        // Raw listings that a later collection uses again.
        let mut again: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
        // The names a later listing asks for, as the API gave them.
        let mut told: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for (at, c) in api.collections.iter().enumerate() {
            let what = || format!("export the tenant-level {} config", api.title);
            let held = || {
                previous
                    .and_then(|p| p.tenant_entry(api.name))
                    .is_some_and(|t| t.holds(c.name))
            };
            if c.lookup {
                if !absent {
                    eprint!("{verb} tenant {}/{} ... ", api.name, c.name);
                    pull_lookup(client, api, c, ids, warnings).with_context(what)?;
                }
                continue;
            }
            entry.collections.push(c.name.to_string());
            // The objects of a collection that belong to objects of another
            // one cannot be listed when that one was not, and a second view
            // of a listing the API does not serve is not asked for.
            let parent_gone = c
                .within
                .map(|within| within.parent)
                .or(c.view_of)
                .or(c.reuse)
                .or(c.asks_for.map(|(_, of)| of))
                .filter(|parent| entry.unavailable.iter().any(|u| u == parent));
            let gone = match absent {
                true => Some(api.collections[0].name),
                false => parent_gone,
            };
            if let Some(gone) = gone {
                if held() {
                    bail!(
                        "{}: the snapshot in --out holds the tenant-level {}/{} config, and the \
                         API does not serve {} for this tenant now; a passing failure gives the \
                         same answer, so the export stops and the previous snapshot is unchanged \
                         (export to another directory if the tenant no longer has the product)",
                        what(),
                        api.name,
                        c.name,
                        gone
                    );
                }
                entry.unavailable.push(c.name.to_string());
                continue;
            }
            eprint!("{verb} tenant {}/{} ... ", api.name, c.name);
            let mut partial: Vec<String> = Vec::new();
            let mut gave_nothing = None;
            let mut unasked_note = None;
            let listed = match (listed_ahead.remove(&(api.name, c.name)), c.within) {
                (Some(raw), _) => Ok(raw),
                (None, None) => match (c.reuse.and_then(|of| again.get(of)), c.asks_for) {
                    (Some(raw), _) => Ok(raw.clone()),
                    (None, Some((param, of))) => {
                        let names = told.remove(of).unwrap_or_default();
                        client.list_named(api, c, param, &names).map(|(raw, unasked)| {
                            if !unasked.is_empty() {
                                let shown: Vec<String> =
                                    unasked.iter().map(|n| crate::text::printable(n)).collect();
                                let listed = match shown.len() {
                                    0..=5 => shown.join(", "),
                                    n => format!("{}, and {} more", shown[..3].join(", "), n - 3),
                                };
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
                    let parents: Vec<(String, String)> = ids
                        .tenant_objects(api.name, within.parent)
                        .filter_map(|(name, revisions)| {
                            let id = &revisions.last()?.id;
                            (!id.is_empty()).then(|| (id.clone(), name.to_string()))
                        })
                        .collect();
                    client.list_within(api, c, &parents).map(|(raw, silent)| {
                        if !silent.is_empty() {
                            gave_nothing = Some((within, parents.len(), silent));
                        }
                        raw
                    })
                }
            };
            // The parents that answered the listing with a refusal while
            // others answered it. Their names are in the warning, and the
            // caller checks them against the snapshot it replaces.
            if let Some((within, asked, silent)) = gave_nothing {
                let shown: Vec<String> = silent.iter().map(|n| crate::text::printable(n)).collect();
                let names = match shown.len() {
                    0..=5 => shown.join(", "),
                    n => format!("{}, and {} more", shown[..3].join(", "), n - 3),
                };
                warn(
                    warnings,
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
                refused.push(RefusedParents {
                    dir: snapshot::tenant_dir(api.name),
                    collection: c.name,
                    key: within.key,
                    parents: silent,
                });
            }
            if let Ok(raw) = &listed {
                if api.collections.iter().any(|d| d.reuse == Some(c.name)) {
                    again.insert(c.name, raw.clone());
                }
            }
            let listed = listed.and_then(|raw| match c.gather {
                Some(gather) => gather(raw).map_err(|msg| ClientError::InvalidJson {
                    method: crate::http::Method::Get,
                    path: c.list_path.to_string(),
                    msg,
                }),
                None => Ok(raw),
            });
            if let Ok(raw) = &listed {
                let of =
                    |d: &scope::TenantCollection| d.asks_for.is_some_and(|(_, of)| of == c.name);
                if api.collections.iter().any(of) {
                    let names = raw.iter().filter_map(|item| c.key_of(item));
                    told.insert(c.name, names.collect());
                }
            }
            let listed = listed.and_then(|mut raw| {
                let archived = |item: &Value| c.archived.is_some_and(|gone| gone(item));
                raw.retain(|item| c.holds(item) && !archived(item));
                if !c.detail.is_empty() || c.download.is_some() {
                    let short = client.tenant_details(api, c, &mut raw)?;
                    partial.extend(short);
                }
                Ok(raw)
            });
            if let Some(note) = unasked_note {
                warn(
                    warnings,
                    format!("warning: tenant {}/{}: {note}", api.name, c.name),
                );
            }
            // A list inside an object that could not be read to its end is
            // in the snapshot with its total, and the export says so.
            for line in partial.drain(..) {
                warn(
                    warnings,
                    format!(
                        "warning: tenant {}/{}: {line}; the snapshot holds what was read next \
                         to the total, and a comparison sees only that part",
                        api.name, c.name
                    ),
                );
            }
            match listed {
                Ok(mut raw) => {
                    answered = true;
                    c.own_tenant(&mut raw, tsg);
                    for listed in raw.iter().filter_map(|item| c.listed(item)) {
                        ids.record_tenant(api.name, c.name, listed);
                    }
                    let name_of = |from: &str, id: &str| {
                        let (home, from) = scope::home_of(api.name, from);
                        ids.tenant_objects(home, from)
                            .find(|(_, revisions)| revisions.iter().any(|l| l.id == id))
                            .map(|(name, _)| name.to_string())
                    };
                    let has_name = |from: &str, name: &str| {
                        let (home, from) = scope::home_of(api.name, from);
                        !ids.revisions(home, from, name).is_empty()
                    };
                    let shaped = c
                        .localize_with(&mut raw, &name_of, &has_name)
                        .map_err(|msg| {
                            format!("the listing of tenant {}/{}: {msg}", api.name, c.name)
                        });
                    // Copies are numbered once every id is a name, so that
                    // equal config gets equal numbers in two tenants. An
                    // object told by another it names (a prefix of a site)
                    // goes by that name now, and no more by its id.
                    c.number_copies(&mut raw);
                    if !c.every_revision_listed {
                        ids.forget_tenant(api.name, c.name);
                        for listed in raw.iter().filter_map(|item| c.listed(item)) {
                            ids.record_tenant(api.name, c.name, listed);
                        }
                    }
                    // A name that two collections of a reference hold says
                    // nothing, so the listed id stays in the snapshot.
                    let unresolved = raw
                        .iter()
                        .filter(|item| !c.unresolved_ids(item).is_empty())
                        .count();
                    if shaped.is_ok() && unresolved > 0 {
                        warn(
                            warnings,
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
                    let shaped = shaped.and_then(|()| {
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
                    });
                    let current = match shaped {
                        Ok(current) => current,
                        // A listing of an API no tenant was seen to answer
                        // that scmuggler cannot read is left out, like one
                        // the API did not give.
                        Err(msg) if (api.unseen || c.unseen) && !held() => {
                            eprintln!("not usable");
                            absent = api.unseen && at == 0;
                            warn(warnings, unusable(api, c, &msg));
                            entry.unavailable.push(c.name.to_string());
                            continue;
                        }
                        Err(msg) => {
                            eprintln!("failed");
                            bail!("{}: {msg}", what());
                        }
                    };
                    let mut items = c.canonicalize_keeping(current, client.stored_secrets());
                    locked.insert(c.name, c.locked_names(&items));
                    if let Some(left_out) = left_out.as_deref_mut() {
                        let none = BTreeSet::new();
                        let parents = c.within.and_then(|w| locked.get(w.parent));
                        let parents = parents.unwrap_or(&none);
                        let (shipped, kept): (Vec<Value>, Vec<Value>) =
                            items.into_iter().partition(|item| c.ships(item, parents));
                        items = kept;
                        let keys = left_out.entry(api.name.to_string()).or_default();
                        let keys = keys.entry(c.name.to_string()).or_default();
                        keys.extend(shipped.iter().filter_map(|item| c.key_of(item)));
                    }
                    eprintln!("{}", items.len());
                    files.push((dir.clone(), c.name, items));
                }
                Err(
                    e @ (ClientError::TenantApiUnavailable { .. }
                    | ClientError::TenantApiUnconfigured { .. }),
                ) => {
                    eprintln!("not available");
                    // When the first collection answers for the product,
                    // the others are not asked (`TenantApi::asked_once`). A
                    // refused token answers for the whole product too.
                    let refused =
                        matches!(e, ClientError::TenantApiUnavailable { status: 401, .. });
                    if refused && answered {
                        eprintln!("failed");
                        return Err(e).with_context(what);
                    }
                    absent = refused || (api.asked_once && at == 0);
                    if let (true, ClientError::TenantApiUnconfigured { .. }) = (held(), &e) {
                        return Err(e).with_context(|| {
                            format!(
                                "the snapshot in --out holds the tenant-level {}/{} config, \
                                 which was exported with a `region` for this tenant in the \
                                 config file; put `region` back, or export to another directory",
                                api.name, c.name
                            )
                        });
                    }
                    if held() {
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
                    if entry.unavailable.is_empty() || (api.unseen && at > 0) {
                        let down = match (api.unseen, &e) {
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
                        warn(warnings, format!("warning: {e}{down}{hint}"));
                    }
                    entry.unavailable.push(c.name.to_string());
                }
                // An API no tenant was seen to answer: an answer that is no
                // listing, or a status after the first page, is no reason to
                // fail an export of everything else. A transport error, a
                // 429, and a 401 after the first request of the API still
                // are (a refused token on the first request is
                // `TenantApiUnavailable` from the client).
                Err(e) if (api.unseen || c.unseen) && is_soft(&e) && !held() => {
                    eprintln!("not usable");
                    absent = api.unseen && at == 0;
                    warn(warnings, unusable(api, c, &e.to_string()));
                    entry.unavailable.push(c.name.to_string());
                }
                Err(e) => {
                    eprintln!("failed");
                    return Err(e).with_context(what);
                }
            }
        }
        let all = api.collections.iter().filter(|c| !c.lookup).count();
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
        entries.push(entry);
    }
    Ok(entries)
}
