use super::*;

impl ScmClient {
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
                c.list.catalog.is_none()
                    || matches!(container, Container::Snippet(_))
                    || self.catalogs.contains_key(c.name)
            })
            .map(|(c, container)| {
                let size = c.list.page_size.unwrap_or(self.page_size).to_string();
                let mut query = vec![container.pair()];
                query.extend_from_slice(c.list.query);
                let from = match (c.list.catalog, container) {
                    (Some(_), Container::Folder(_)) => self
                        .catalogs
                        .get(c.name)
                        .copied()
                        .unwrap_or(0)
                        .saturating_sub(1),
                    _ => 0,
                }
                .to_string();
                if c.list.answer == Answer::Paged {
                    query.extend([("limit", size.as_str()), ("offset", from.as_str())]);
                }
                request_url(BASE_URL, c.path, &query)
            })
            .collect();
        let answers = fetch_ahead(factory, self.jobs, &token, &urls, &self.interrupt);
        self.prefetched.clear();
        self.prefetched.extend(answers);
        Ok(())
    }

    /// Sends a GET for each of `urls` on the worker threads and adds the
    /// answers to the ones that are kept, where `prefetch` replaces them.
    /// A URL whose answer is kept already is not asked again. Nothing is
    /// sent for fewer than two new URLs, by a client without workers, or
    /// once a stop was requested. The result is the URLs that were asked
    /// for, so the caller can drop what it did not use (`forget_ahead`).
    pub(super) fn keep_ahead(&mut self, urls: Vec<String>) -> Result<Vec<String>, ClientError> {
        let Some(factory) = &self.workers else {
            return Ok(Vec::new());
        };
        // Nothing is fetched ahead for a run that was asked to stop.
        if self.interrupt.requested() {
            return Ok(Vec::new());
        }
        let mut wanted: Vec<String> = Vec::new();
        let mut taken = std::collections::HashSet::new();
        for url in urls {
            if !self.prefetched.contains_key(&url) && taken.insert(url.clone()) {
                wanted.push(url);
            }
        }
        if wanted.len() < 2 {
            return Ok(Vec::new());
        }
        let token = self.auth.token(self.transport.as_ref())?;
        // The token can be a new one since the caller's guard looked: a
        // request of an API with a session call goes ahead only with the
        // token that call was made with.
        let sessions = &self.sessions;
        wanted.retain(|url| {
            crate::scope::TENANT_APIS.iter().all(|api| {
                api.session_path.is_none()
                    || !url.starts_with(&format!("{}{}/", api.base_url, api.prefix))
                    || sessions.get(api.name) == Some(&token)
            })
        });
        if wanted.len() < 2 {
            return Ok(Vec::new());
        }
        let answers = fetch_ahead(factory, self.jobs, &token, &wanted, &self.interrupt);
        self.prefetched.extend(answers);
        Ok(wanted)
    }

    /// `keep_ahead` for the pages of one listing: at most `AHEAD_AT_ONCE`
    /// of `urls`, from the first one on, are asked for, so the answers
    /// that wait in memory are bounded. The caller asks again when it
    /// reaches a page that is not kept.
    pub(super) fn prefetch_more(
        &mut self,
        mut urls: Vec<String>,
    ) -> Result<Vec<String>, ClientError> {
        urls.truncate(AHEAD_AT_ONCE);
        self.keep_ahead(urls)
    }

    /// Drops the kept answers of `urls` that nothing took, so that what a
    /// listing fetched ahead and did not need does not stay for the run.
    pub fn forget_ahead(&mut self, urls: &[String]) {
        for url in urls {
            self.prefetched.remove(url);
        }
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
        if collection.list.answer != Answer::Paged {
            return self.list_unpaged(collection, container, &unavailable);
        }
        if !self.serves(collection)? {
            return not_served(collection, container);
        }
        let usual = self.page_size;
        if let Some(size) = collection.list.page_size {
            self.page_size = size;
        }
        let mut query = vec![container.pair()];
        query.extend_from_slice(collection.list.query);
        let listed = match (collection.list.catalog, container) {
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
        if !collection.list.unserved {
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

    /// Whether a listing since the last call was answered with a status
    /// that is read as "the folder has none" (`Listing::unset_statuses`).
    /// Such a status can also be a failure that passes, so an export does
    /// not let it empty a file the snapshot it replaces holds.
    pub fn took_unset_answer(&mut self) -> bool {
        std::mem::take(&mut self.unset_answer)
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
        query.extend_from_slice(collection.list.query);
        let resp = match self.send(Method::Get, path, &query, None) {
            Err(ClientError::Status { status, .. })
                if collection.list.unset_statuses.contains(&status) =>
            {
                self.unset_answer = true;
                return Ok(Vec::new());
            }
            other => other?,
        };
        // A tenant without the settings object answers HTTP 204 with no body
        // (seen live on 2026-12-18 for `auto-vpn-settings` in `All`), where
        // another answers an empty object: the folder has none.
        if collection.list.answer == Answer::Object && resp.status == 204 && resp.body.is_empty() {
            return Ok(Vec::new());
        }
        let body = parse_body(Method::Get, path, &resp)?;
        match (collection.list.answer, body) {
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
    pub(super) fn list_paged_in(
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
    ///
    /// Once a page gave the total, the pages after a full page are fetched
    /// ahead on the worker threads (`pages_ahead`), and each goes through
    /// the checks here when its turn comes. A listing that reads every
    /// page asks for the same URLs as one that is read in order. One that
    /// fails or ends before its total (a paging error, an empty or short
    /// page) may have asked for up to `AHEAD_AT_ONCE - 1` later pages that
    /// it never reads; their answers are dropped when the listing returns.
    pub(super) fn list_paged_from(
        &mut self,
        path: &str,
        base: &[(&str, &str)],
        absent: &dyn Fn(u16) -> bool,
        start: usize,
    ) -> Result<Vec<Value>, ClientError> {
        let mut ahead = Vec::new();
        let listed = self.list_paged_ahead(path, base, absent, start, &mut ahead);
        self.forget_ahead(&ahead);
        listed
    }

    /// Fetches ahead the page at `offset` and the pages after it, when the
    /// page at `offset` is not kept: at most `AHEAD_AT_ONCE` pages, at most
    /// `left` (the pages the listing may still read), and none at or past
    /// `total`. The URLs it asked for go into `ahead`.
    fn pages_ahead(
        &mut self,
        path: &str,
        base: &[(&str, &str)],
        (offset, total, left): (usize, u64, usize),
        ahead: &mut Vec<String>,
    ) -> Result<(), ClientError> {
        if self.workers.is_none() {
            return Ok(());
        }
        let limit = self.page_size.to_string();
        let url_at = |offset: usize| {
            let off = offset.to_string();
            request_url(BASE_URL, path, &paged_pairs(base, &limit, &off))
        };
        if self.prefetched.contains_key(&url_at(offset)) {
            return Ok(());
        }
        let urls: Vec<String> = (0..left.min(AHEAD_AT_ONCE))
            .map(|k| offset.saturating_add(k.saturating_mul(self.page_size)))
            .take_while(|at| (*at as u64) < total)
            .map(url_at)
            .collect();
        if urls.len() < 2 || !self.may_go_ahead(None, BASE_URL, path)? {
            return Ok(());
        }
        ahead.extend(self.prefetch_more(urls)?);
        Ok(())
    }

    /// The loop of `list_paged_from`, which drops what is left of `ahead`.
    fn list_paged_ahead(
        &mut self,
        path: &str,
        base: &[(&str, &str)],
        absent: &dyn Fn(u16) -> bool,
        start: usize,
        ahead: &mut Vec<String>,
    ) -> Result<Vec<Value>, ClientError> {
        let mut items = Vec::new();
        let mut prev: Vec<Value> = Vec::new();
        let mut first_total: Option<u64> = None;
        let mut seen_ids = std::collections::HashSet::new();
        // Whether the page before held as many items as were asked for:
        // only then is it known where the next pages start.
        let mut full = false;
        for turn in 0..self.max_pages {
            let offset = start.saturating_add(items.len());
            if let (true, Some(total)) = (full, first_total) {
                let left = self.max_pages - turn;
                self.pages_ahead(path, base, (offset, total, left), ahead)?;
            }
            let mut body = self.page_at(path, base, absent, offset)?;
            let total = page_total(path, &body, &mut first_total, (start, offset))?;
            let page = page_data(path, &mut body)?;
            if page.is_empty() {
                return match total {
                    Some(t) if (offset as u64) < t => Err(pagination(
                        path,
                        format!("server returned an empty page after {offset} of {t} items"),
                    )),
                    _ => Ok(items),
                };
            }
            check_page(path, &page, &prev, &mut seen_ids, offset)?;
            let got = page.len();
            items.extend_from_slice(&page);
            let held = start.saturating_add(items.len());
            if let Some(t) = total.filter(|t| held as u64 > *t) {
                return Err(pagination(
                    path,
                    format!(
                        "{held} items arrived by offset {offset}, more than the total of {t}; the \
                         count is stale and more pages may exist, so retry"
                    ),
                ));
            }
            let done = match total {
                Some(total) => held as u64 >= total,
                None => got < self.page_size,
            };
            if done {
                return Ok(items);
            }
            full = got == self.page_size;
            prev = page;
        }
        Err(pagination(
            path,
            format!(
                "stopped after {} pages and {} items without reaching the end",
                self.max_pages,
                items.len()
            ),
        ))
    }

    /// The answer to the request for the page at `offset`. A status of
    /// `absent` on the page at offset 0 is the product the tenant does
    /// not have.
    fn page_at(
        &mut self,
        path: &str,
        base: &[(&str, &str)],
        absent: &dyn Fn(u16) -> bool,
        offset: usize,
    ) -> Result<Value, ClientError> {
        let limit = self.page_size.to_string();
        let off = offset.to_string();
        let query = paged_pairs(base, &limit, &off);
        match self.get_json(path, &query) {
            Err(ClientError::Status { status, body, .. }) if offset == 0 && absent(status) => {
                Err(ClientError::TenantApiUnavailable {
                    path: path.to_string(),
                    status,
                    body,
                })
            }
            // `absent(401)` is asked only for a refused fresh token,
            // which comes as `Unauthorized` and never as a status.
            Err(ClientError::Unauthorized { body, .. }) if offset == 0 && absent(401) => {
                Err(ClientError::TenantApiUnavailable {
                    path: path.to_string(),
                    status: 401,
                    body,
                })
            }
            other => other,
        }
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
            .secret
            .by_id
            .iter()
            .filter_map(|key| match answer.get(key) {
                None | Some(Value::Null) => None,
                Some(v) => Some((*key, v.clone())),
            })
            .collect())
    }
}

fn pagination(path: &str, msg: String) -> ClientError {
    ClientError::Pagination {
        path: path.to_string(),
        msg,
    }
}

/// The total a page of a paged listing states, checked against the total
/// of the first page (`first_total`), the offset the listing started at,
/// and the offset the page was asked for.
fn page_total(
    path: &str,
    body: &Value,
    first_total: &mut Option<u64>,
    (start, offset): (usize, usize),
) -> Result<Option<u64>, ClientError> {
    let fail = |msg: String| pagination(path, msg);
    let total = body.get("total").and_then(Value::as_u64);
    match (*first_total, total) {
        (None, Some(t)) => *first_total = Some(t),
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
    Ok(total)
}

/// The items of one page of a paged listing, taken out of its answer.
fn page_data(path: &str, body: &mut Value) -> Result<Vec<Value>, ClientError> {
    match body.get_mut("data").map(Value::take) {
        Some(Value::Array(page)) => Ok(page),
        _ => Err(ClientError::InvalidJson {
            method: Method::Get,
            path: path.to_string(),
            msg: "response has no \"data\" array".to_string(),
        }),
    }
}

/// The checks of a page that holds items: it does not repeat the page
/// before it, none of its ids was seen, and every item is an object.
fn check_page(
    path: &str,
    page: &[Value],
    prev: &[Value],
    seen_ids: &mut std::collections::HashSet<String>,
    offset: usize,
) -> Result<(), ClientError> {
    if page == prev {
        return Err(pagination(
            path,
            format!(
                "page at offset {offset} repeats the previous page; the server may be \
                 ignoring offset"
            ),
        ));
    }
    for id in page
        .iter()
        .filter_map(|i| i.get("id").and_then(Value::as_str))
    {
        if !seen_ids.insert(id.to_string()) {
            return Err(pagination(
                path,
                format!(
                    "an item id appeared more than once by offset {offset}; the collection \
                     changed while it was being read, so retry"
                ),
            ));
        }
    }
    if let Some(i) = page.iter().position(|v| v.as_object().is_none()) {
        return Err(ClientError::InvalidJson {
            method: Method::Get,
            path: path.to_string(),
            msg: format!("item {} in \"data\" is not an object", offset + i),
        });
    }
    Ok(())
}

/// The query of one page of a listing with `limit` and `offset`: `base`
/// and the two paging parameters. The listing and the pages it fetches
/// ahead both build their query here, so their URLs are the same.
pub(super) fn paged_pairs<'a>(
    base: &[(&'a str, &'a str)],
    limit: &'a str,
    offset: &'a str,
) -> Vec<(&'a str, &'a str)> {
    let mut query = base.to_vec();
    query.extend([("limit", limit), ("offset", offset)]);
    query
}

/// Sends a GET with `token` for each URL on up to `jobs` threads, each with
/// a transport of its own from `factory`, and returns the answers by URL.
pub(super) fn fetch_ahead(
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
pub(super) fn is_count_only(items: &[Value]) -> bool {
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
pub(super) fn is_snippet_refusal(body: &[u8]) -> bool {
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
pub(super) fn is_folder_refusal(body: &[u8]) -> bool {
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
