use super::*;

impl ScmClient {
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
        let mut ahead = Vec::new();
        let listed = self.list_within_ahead(api, c, parents, &mut ahead);
        // What was fetched ahead and not taken (a listing that failed or
        // ended at the first refusals) does not stay for the run.
        self.forget_ahead(&ahead);
        listed
    }

    /// `list_within`, which drops what is left of `ahead` afterwards.
    fn list_within_ahead(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        parents: &[(String, String)],
        ahead: &mut Vec<String>,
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
        ahead.extend(self.prefetch_within(api, c, &parents[..probe])?);
        for (at, (id, name)) in parents.iter().enumerate() {
            if at == probe {
                ahead.extend(self.prefetch_within(api, c, &parents[probe..])?);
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
                ) if c.list.unseen => {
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
    ) -> Result<Vec<String>, ClientError> {
        if self.workers.is_none() || parents.len() < 2 {
            return Ok(Vec::new());
        }
        let size = self.tenant_page_size.unwrap_or(api.page_size).to_string();
        let paging = c.paging.unwrap_or(api.paging);
        let known = matches!(
            paging,
            Paging::Whole
                | Paging::Object
                | Paging::Single { .. }
                | Paging::Skip
                | Paging::Offset { .. }
        );
        if !known {
            return Ok(Vec::new());
        }
        let query = tenant_page_query(c, paging, &size, "0", "");
        let mut urls = Vec::new();
        for (id, _) in parents {
            let path = placed(api, c, c.list_path, Some(id))?;
            if !self.may_go_ahead(Some((api, c)), api.base_url, &path)? {
                return Ok(Vec::new());
            }
            urls.push(request_url(api.base_url, &path, &query));
        }
        self.keep_ahead(urls)
    }

    /// The URL of the first request `list_tenant` sends for `c`, a
    /// collection without a parent: the first page of its list shape. The
    /// list shape of the config API is asked on the config API's host.
    pub(super) fn first_page_url(&self, api: &TenantApi, c: &TenantCollection) -> String {
        let paging = c.paging.unwrap_or(api.paging);
        let size = self.tenant_page_size.unwrap_or(api.page_size).to_string();
        let sort = format!("{},asc", c.id_key);
        let base = match paging {
            Paging::OffsetWithTotal => BASE_URL,
            _ => api.base_url,
        };
        let query = tenant_page_query(c, paging, &size, "0", &sort);
        request_url(base, c.list_path, &query)
    }

    /// Sends the first request of the listing of each of `collections` of
    /// `api` on the worker threads (at most `AHEAD_AT_ONCE` of them) and
    /// keeps the answers for the `list_tenant` calls that follow, which
    /// handle a kept answer like one they just received: a status that
    /// says the tenant lacks the product, a 401 (a new token, the request
    /// again in order, the other kept answers dropped), and every paging
    /// check. A collection below a parent is left out, and so is one whose
    /// request a worker may not send (`may_go_ahead`). The result is the
    /// URLs that were asked for; the caller drops what is left of them
    /// with `forget_ahead` once the collections were read.
    ///
    /// The caller decides which collections will be asked at all: a
    /// request sent here for a collection that is then not listed is one
    /// the run would not have made.
    pub fn prefetch_tenant(
        &mut self,
        api: &TenantApi,
        collections: &[&TenantCollection],
    ) -> Result<Vec<String>, ClientError> {
        if self.workers.is_none() || collections.len() < 2 {
            return Ok(Vec::new());
        }
        let mut urls = Vec::new();
        for c in collections.iter().filter(|c| c.within.is_none()) {
            // The first page of a cursor listing holds the cursor of the
            // second, and how long a cursor lives was never seen, so such
            // a page is asked for when it is read.
            if matches!(c.paging.unwrap_or(api.paging), Paging::Cursor) {
                continue;
            }
            let base = match c.paging.unwrap_or(api.paging) {
                Paging::OffsetWithTotal => BASE_URL,
                _ => api.base_url,
            };
            if self.may_go_ahead(Some((api, c)), base, c.list_path)? {
                urls.push(self.first_page_url(api, c));
            }
        }
        self.prefetch_more(urls)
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
                let listed = self.list_paged_in(&path, c.list.query, &absent);
                self.page_size = usual;
                listed
            }
            Paging::OffsetWithTotalItems => self.list_total_items(api, c),
            Paging::Single { size: param, count } => self.list_single(api, c, param, count, false),
            Paging::Whole => self.list_single(api, c, None, Some("count"), true),
            Paging::SpringPage => self.list_spring(api, c),
            paging @ (Paging::Offset { .. } | Paging::Skip) => self.list_offset(api, c, paging),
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
                let body = self.tenant_page(api, c, c.list.query, false);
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
                let mut query = c.list.query.to_vec();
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
        let query = tenant_page_query(c, Paging::Object, "", "", "");
        let body = self.tenant_page(api, c, &query, true)?;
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
        size: Option<&'static str>,
        count: Option<&'static str>,
        whole: bool,
    ) -> Result<Vec<Value>, ClientError> {
        let path = c.list_path;
        let limit = self.tenant_page_size.unwrap_or(api.page_size);
        let shown = limit.to_string();
        let shape = Paging::Single { size, count };
        let query = tenant_page_query(c, shape, &shown, "", "");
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
    ///
    /// Once the first page gave the total, the pages after a full page are
    /// fetched ahead on the worker threads (`spring_ahead`), under the
    /// conditions of `may_go_ahead`, and each goes through the checks here
    /// when its turn comes. A listing that reads every page asks for the
    /// same URLs as one read in order; one that fails or ends early may
    /// have asked for up to `AHEAD_AT_ONCE - 1` later pages it never
    /// reads, whose answers are dropped when the listing returns.
    fn list_spring(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<Value>, ClientError> {
        let mut ahead = Vec::new();
        let listed = self.list_spring_ahead(api, c, &mut ahead);
        self.forget_ahead(&ahead);
        listed
    }

    /// Fetches ahead the Spring pages `pages` when the first of them is
    /// not kept: at most `AHEAD_AT_ONCE`, and none when a worker may not
    /// send the request. The URLs it asked for go into `ahead`.
    fn spring_ahead(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        pages: std::ops::Range<usize>,
        (size, sort): (&str, &str),
        ahead: &mut Vec<String>,
    ) -> Result<(), ClientError> {
        if self.workers.is_none() {
            return Ok(());
        }
        let path = self.list_path_of(c);
        let url_at = |page: usize| {
            let shown = page.to_string();
            let query = tenant_page_query(c, Paging::SpringPage, size, &shown, sort);
            request_url(api.base_url, &path, &query)
        };
        if self.prefetched.contains_key(&url_at(pages.start)) {
            return Ok(());
        }
        let urls: Vec<String> = pages.take(AHEAD_AT_ONCE).map(url_at).collect();
        if urls.len() < 2 || !self.may_go_ahead(Some((api, c)), api.base_url, &path)? {
            return Ok(());
        }
        ahead.extend(self.prefetch_more(urls)?);
        Ok(())
    }

    /// The loop of `list_spring`, which drops what is left of `ahead`.
    fn list_spring_ahead(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        ahead: &mut Vec<String>,
    ) -> Result<Vec<Value>, ClientError> {
        let fail = |msg: String| spring_failure(c, msg);
        let size = self.tenant_page_size.unwrap_or(api.page_size).to_string();
        let sort = format!("{},asc", c.id_key);
        let mut seen = SpringSeen::default();
        // Where the listing ends, once a full page said how many items a
        // page holds: only then are the pages that follow known.
        let mut end: Option<usize> = None;
        for page_number in 0..self.max_pages {
            if let Some(end) = end {
                let pages = page_number..end.min(self.max_pages);
                self.spring_ahead(api, c, pages, (&size, &sort), ahead)?;
            }
            let shown = page_number.to_string();
            let query = tenant_page_query(c, Paging::SpringPage, &size, &shown, &sort);
            let mut body = self.tenant_page(api, c, &query, page_number == 0)?;
            let total = seen.total_of(c, &body, page_number)?;
            let page = tenant_items(&mut body, c, seen.items.len())?;
            check_objects(&page, c, seen.items.len())?;
            if page.is_empty() {
                return match (seen.items.len() as u64) < total {
                    true => Err(fail(format!(
                        "server returned an empty page after {} of {total} items",
                        seen.items.len()
                    ))),
                    false => Ok(seen.items),
                };
            }
            let echoed = seen.take_page(c, &body, &page, page_number)?;
            let got = seen.items.len() as u64;
            if got > total {
                return Err(fail(format!(
                    "{got} items arrived, but the response says total_elements {total}"
                )));
            }
            if got == total {
                return Ok(seen.items);
            }
            if let Some(echoed) = echoed.filter(|e| (page.len() as u64) < *e) {
                return Err(fail(format!(
                    "page {page_number} holds {} items before the end, but the response says \
                     size {echoed}",
                    page.len()
                )));
            }
            // The size the server says it pages by, or else the size that
            // was asked for; a page that holds another number of items
            // does not say where the next ones start.
            let per = echoed.or_else(|| size.parse().ok()).unwrap_or(0);
            end = (per > 0 && page.len() as u64 == per)
                .then(|| usize::try_from(total.div_ceil(per)).unwrap_or(usize::MAX));
            seen.prev = page;
        }
        Err(fail(format!(
            "stopped after {} pages and {} items without reaching the end",
            self.max_pages,
            seen.items.len()
        )))
    }

    /// `Paging::Offset`: `offset` and the page size under `limit`, until a
    /// page holds fewer items than were asked for. A page identical to the
    /// one before and an id seen twice are errors. When the answer has a
    /// numeric `total`, it must stay the same on every page and equal the
    /// number of items at the end; an answer without one is taken as it is.
    ///
    /// Once a full first page gave a total for the whole listing, the
    /// pages below that total are fetched ahead on the worker threads
    /// (`offset_ahead`), under the conditions of `may_go_ahead`, and each
    /// goes through the checks here when its turn comes. A listing that
    /// is read to its end asks for the same URLs as one read in order.
    fn list_offset(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        paging: Paging,
    ) -> Result<Vec<Value>, ClientError> {
        let mut ahead = Vec::new();
        let listed = self.list_offset_ahead(api, c, paging, &mut ahead);
        self.forget_ahead(&ahead);
        listed
    }

    /// Fetches ahead the page at `offset` and the pages after it that
    /// start below `total`, when the page at `offset` is not kept: at
    /// most `AHEAD_AT_ONCE` pages and at most `left`. The URLs it asked
    /// for go into `ahead`.
    fn offset_ahead(
        &mut self,
        (api, c, paging): (&TenantApi, &TenantCollection, Paging),
        (offset, total, left): (usize, u64, usize),
        ahead: &mut Vec<String>,
    ) -> Result<(), ClientError> {
        if self.workers.is_none() {
            return Ok(());
        }
        let size = self.tenant_page_size.unwrap_or(api.page_size);
        let shown = size.to_string();
        let path = self.list_path_of(c);
        let url_at = |offset: usize| {
            let off = offset.to_string();
            let query = tenant_page_query(c, paging, &shown, &off, "");
            request_url(api.base_url, &path, &query)
        };
        if self.prefetched.contains_key(&url_at(offset)) {
            return Ok(());
        }
        let urls: Vec<String> = (0..left.min(AHEAD_AT_ONCE))
            .map(|k| offset.saturating_add(k.saturating_mul(size)))
            .take_while(|at| (*at as u64) < total)
            .map(url_at)
            .collect();
        if urls.len() < 2 || !self.may_go_ahead(Some((api, c)), api.base_url, &path)? {
            return Ok(());
        }
        ahead.extend(self.prefetch_more(urls)?);
        Ok(())
    }

    /// The loop of `list_offset`, which drops what is left of `ahead`.
    fn list_offset_ahead(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        paging: Paging,
        ahead: &mut Vec<String>,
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
        for turn in 0..self.max_pages {
            let offset = items.len();
            // Every page so far was full, so the next ones start where
            // the count says. A total that counts each page is no more
            // than what was read, so nothing lies below it.
            if let Some(total) = first_total {
                let left = self.max_pages - turn;
                self.offset_ahead((api, c, paging), (offset, total, left), ahead)?;
            }
            let off = offset.to_string();
            let query = tenant_page_query(c, paging, &shown, &off, "");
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
                    per_page = c.list.page_total && page.len() == size && total == counted;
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
    ///
    /// The pages may have been read ahead by a worker (`follow_ahead`);
    /// each goes through the checks here all the same. A listing that
    /// fails for another reason than a product the tenant lacks ends the
    /// worker, so that nothing it kept stays behind.
    fn list_cursor(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<Value>, ClientError> {
        let listed = self.list_cursor_pages(api, c);
        if let Err(e) = &listed {
            if !matches!(e, ClientError::TenantApiUnavailable { .. }) {
                self.stop_following();
            }
        }
        listed
    }

    /// The loop of `list_cursor`.
    fn list_cursor_pages(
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
            let mut query = tenant_page_query(c, Paging::Cursor, &size, "", "");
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
            let query = tenant_page_query(c, Paging::OffsetWithTotalItems, &limit, &off, "");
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
        let mut ahead = Vec::new();
        let read = self.tenant_details_ahead(api, c, items, &mut ahead);
        self.forget_ahead(&ahead);
        read
    }

    /// `tenant_details`, which drops what is left of `ahead` afterwards.
    fn tenant_details_ahead(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        items: &mut [Value],
        ahead: &mut Vec<String>,
    ) -> Result<Vec<String>, ClientError> {
        self.download_details(api, c, items)?;
        if c.detail.keys.is_empty() {
            return Ok(Vec::new());
        }
        let first_query: Vec<(&str, String)> = match c.detail.pages {
            Some(pages) => vec![
                (pages.limit.0, pages.limit.1.to_string()),
                (pages.offset, "0".to_string()),
            ],
            None => Vec::new(),
        };
        let first_query: Vec<(&str, &str)> =
            first_query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let paths = detail_paths(c, items)?;
        let urls: Vec<String> = paths
            .iter()
            .flatten()
            .map(|path| request_url(api.base_url, path, &first_query))
            .collect();
        ahead.extend(self.keep_ahead(urls)?);
        let mut partial = Vec::new();
        for (item, path) in items.iter_mut().zip(&paths) {
            let Some(path) = path else { continue };
            let resp = self.send_to(api.base_url, Method::Get, path, &first_query, None)?;
            let detail = parse_body(Method::Get, path, &resp)?;
            c.merge_detail(item, detail)
                .map_err(|reason| unreadable_detail(path, reason))?;
            if let Some(pages) = c.detail.pages {
                partial.extend(self.later_detail_pages(api, c, pages, item, path)?);
            }
        }
        Ok(partial)
    }

    /// The text each item has behind `GET <list_path>/<id>/<segment>`
    /// (`DetailSpec::download`), put under its key.
    fn download_details(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        items: &mut [Value],
    ) -> Result<(), ClientError> {
        let Some((segment, key)) = c.detail.download else {
            return Ok(());
        };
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
        Ok(())
    }

    /// Reads the pages of a list inside `item` after the first, which the
    /// item holds, until the list has as many entries as its total. The
    /// result is the line about a list that could not be read to its end.
    fn later_detail_pages(
        &mut self,
        api: &TenantApi,
        c: &TenantCollection,
        pages: crate::scope::DetailPages,
        item: &mut Value,
        path: &str,
    ) -> Result<Option<String>, ClientError> {
        let Some((mut read, total)) = detail_page_of(pages, item) else {
            return Err(unreadable_detail(
                path,
                format!(
                    "`{}` is no page with `{}` and a numeric `{}`",
                    pages.key, pages.items, pages.total
                ),
            ));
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
            match add_detail_page(c, pages, item, next, (read, total), &mut prev) {
                Ok(entries) => read += entries,
                Err(reason) => why = Some(reason),
            }
        }
        Ok(why.map(|why| {
            format!(
                "`{}` of {} `{}` holds {read} of {total} entries, because a later page could \
                 not be read ({})",
                pages.key,
                c.noun,
                crate::text::printable(&name),
                crate::text::printable(&why)
            )
        }))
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
        if !c.allow.creates || c.create_path.is_empty() {
            return Err(never(api, c, "creates"));
        }
        tenant_body(c, body, true)?;
        let path = placed(api, c, c.create_path, parent)?;
        let mut body = body.clone();
        let mut path = kinded(c, &path, Some(&mut body), "")?;
        if let (Some(key), Some(fields)) = (c.request.path_name, body.as_object_mut()) {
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
            for key in c.body.create_nulls {
                fields.entry(key.to_string()).or_insert(Value::Null);
            }
        }
        if c.request.whole_schema {
            self.fill_schema(api, c, parent, &mut body)?;
        }
        self.decode_given(c, &mut body);
        // A secret scmuggler made goes out in the encoding the request
        // wants; the plan and the passwords file hold the secret itself.
        if let Some(new) = c.secret.new.filter(|new| new.base64) {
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
        let trained = c.request.upload.is_some_and(|u| u.training.is_some());
        // What is there before the create is never cleaned up after it.
        let before = match trained {
            true => self.ids_of(api, c, parent)?,
            false => BTreeSet::new(),
        };
        self.uploading = c.request.upload;
        let method = method_of(c.request.create_verb);
        let resp = self.send_with(
            base,
            method,
            &path,
            c.request.write_query,
            Some(&sent),
            &headers,
        );
        self.uploading = None;
        if trained && matches!(&resp, Err(ClientError::Status { status: 400, .. })) {
            self.drop_half_made(api, c, parent, &sent, &before);
        }
        tenant_reply(c, c.request.create_reply, method, &path, &resp?)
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
        crate::snapshot::each_secret_mut(body, c.secret.paths, &[], &mut |_, value| {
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
                &[],
            ));
        }
        // The texts, and the credential parts of a URL among them.
        if given {
            self.also_hidden.extend(crate::snapshot::secrets_to_hide(
                body,
                c.secret.paths,
                c.secret.listed,
            ));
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
            if c.links.id_keys.contains(&key.as_str()) || c.has_secret(&Value::Object(probe)) {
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
        if !c.allow.changes || c.update_path.is_empty() {
            return Err(never(api, c, "updates"));
        }
        tenant_body(c, body, false)?;
        let update_path = placed(api, c, c.update_path, parent)?;
        let list_path = placed(api, c, c.list_path, parent)?;
        let mut body = body.clone();
        let update_path = kinded(c, &update_path, Some(&mut body), name)?;
        let (path, query, extra) = addressed(c, c.request.update_at, &update_path, id, name)?;
        if let (Some(extra), Some(fields)) = (extra, body.as_object_mut()) {
            fields.extend(extra);
        }
        if let (Some(key), Some(parent), Some(fields)) =
            (c.request.parent_in_body, parent, body.as_object_mut())
        {
            fields.insert(key.to_string(), Value::from(parent));
        }
        if !c.body.carried.is_empty() {
            let listed = self.list_tenant_in(api, c, parent)?;
            let own = listed.iter().find(|v| {
                c.paging == Some(scope::Paging::Object)
                    || v.get(c.id_key).and_then(Value::as_str) == Some(id)
            });
            let Some(own) = own else {
                return Err(ClientError::BadArgument(format!(
                    "the tenant no longer lists this {}, and the request needs its `{}`",
                    c.noun,
                    c.body.carried.join("`, `")
                )));
            };
            if let Some(fields) = body.as_object_mut() {
                for key in c.body.carried {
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
        if let Some(key) = c.request.body_etag {
            let read = match c.request.update_at {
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
            for name in c.body.update_sends.or(c.sends).into_iter().flatten() {
                merged.remove(*name);
            }
            c.carry_stripped(&stored, &mut body);
            if let Some(fields) = body.as_object() {
                merged.extend(fields.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
            merged.insert(key.to_string(), tag.clone());
            // An object named by its path has the id it was read with.
            if c.request.update_at != At::Path {
                merged.insert(c.id_key.to_string(), Value::from(id));
            }
            for (key, added) in c.body.update_adds {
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
        if let Some(header) = c.request.etag {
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
        query.extend(c.request.write_query);
        let method = method_of(c.request.update_verb);
        self.uploading = c.request.upload.filter(|u| u.training.is_none());
        let resp = self.send_with(api.base_url, method, &path, &query, Some(&sent), &headers);
        self.uploading = None;
        tenant_reply(c, c.request.update_reply, method, &path, &resp?)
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
        if !c.allow.deletes || c.delete_path.is_empty() {
            return Err(never(api, c, "deletes"));
        }
        let delete_path = placed(api, c, c.delete_path, parent)?;
        let delete_path = kinded(c, &delete_path, None, name)?;
        if let Some(body_of) = c.request.delete_put {
            let body = body_of(id_segment(c, id)?);
            let headers = self.headers_of(api, c)?;
            let base = api.base_url;
            self.send_with(base, Method::Put, &delete_path, &[], Some(&body), &headers)?;
            return Ok(());
        }
        let (path, query, body) = addressed(c, c.request.delete_at, &delete_path, id, name)?;
        let query: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let body = body.map(Value::Object);
        let headers = self.headers_of(api, c)?;
        let base = api.base_url;
        self.send_with(base, Method::Delete, &path, &query, body.as_ref(), &headers)?;
        Ok(())
    }
}

/// Refuses a tenant-level write body that is not a JSON object or that
/// has a value at one of the collection's secret paths.
pub(super) fn tenant_body(
    c: &TenantCollection,
    body: &Value,
    create: bool,
) -> Result<(), ClientError> {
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
pub(super) fn never(api: &TenantApi, c: &TenantCollection, verb: &str) -> ClientError {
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
/// The query of one page of a tenant-level listing of `c` with the list
/// shape `paging`: the collection's fixed query and the paging parameters
/// of the shape, with the page size `size` and the offset or page number
/// `at` (and `sort` for a Spring page). A cursor page adds its cursor
/// itself. Every list function and every page that is fetched ahead
/// builds its query here, so that their URLs are the same.
pub(super) fn tenant_page_query<'a>(
    c: &'a TenantCollection,
    paging: Paging,
    size: &'a str,
    at: &'a str,
    sort: &'a str,
) -> Vec<(&'a str, &'a str)> {
    let mut query = c.list.query.to_vec();
    match paging {
        Paging::OffsetWithTotal => return super::list::paged_pairs(c.list.query, size, at),
        Paging::OffsetWithTotalItems => query.extend([("offset", at), ("limit", size)]),
        Paging::Single {
            size: Some(param), ..
        } => query.push((param, size)),
        Paging::Single { size: None, .. } | Paging::Whole | Paging::Object => {}
        Paging::SpringPage => {
            query.extend([("page", at), ("size", size)]);
            if !c.id_key.is_empty() {
                query.push(("sort", sort));
            }
        }
        Paging::Offset { limit } => query.extend([("offset", at), (limit, size)]),
        Paging::Skip => query.extend([("skip", at), ("limit", size)]),
        Paging::Cursor => query.push(("limit", size)),
    }
    query
}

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
    let Some(kind) = c.request.kind else {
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
pub(super) fn form_of(upload: scope::Upload, body: &Value) -> Result<(String, Vec<u8>), String> {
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
pub(super) const MAX_TRAINING_BYTES: u64 = 64 * 1024 * 1024;

/// A training file as it is now: its real path (a link is followed once,
/// here, so the plan names the file that is read), its bytes, and their
/// digest, which the plan holds and the request is checked against.
#[cfg_attr(test, derive(Debug))]
pub struct TrainingFile {
    pub path: String,
    pub(super) name: String,
    pub(super) bytes: Vec<u8>,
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
    match c.request.wrap {
        true => Value::Array(vec![body]),
        false => body,
    }
}

/// `id` as a path segment or body value, when it has the collection's
/// id shape.
fn id_segment<'a>(c: &TenantCollection, id: &'a str) -> Result<&'a str, ClientError> {
    let good = match c.identity.id_shape {
        IdShape::Uuid => is_uuid(id),
        IdShape::Token => scope::is_token(id),
    };
    match good {
        true => Ok(id),
        false => Err(ClientError::BadArgument(match c.identity.id_shape {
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

fn spring_failure(c: &TenantCollection, msg: String) -> ClientError {
    ClientError::Pagination {
        path: c.list_path.to_string(),
        msg,
    }
}

/// What a Spring listing read so far, to check each page against the
/// pages before it.
#[derive(Default)]
struct SpringSeen {
    items: Vec<Value>,
    prev: Vec<Value>,
    first_total: Option<u64>,
    first_size: Option<u64>,
    ids: std::collections::HashSet<String>,
}

impl SpringSeen {
    /// The total the page states, which must be the total of the first
    /// page, on the page that was asked for.
    fn total_of(
        &mut self,
        c: &TenantCollection,
        body: &Value,
        page_number: usize,
    ) -> Result<u64, ClientError> {
        let fail = |msg: String| spring_failure(c, msg);
        let total = ["total_elements", "totalElements"]
            .iter()
            .find_map(|k| body.get(k).and_then(Value::as_u64))
            .ok_or_else(|| fail("the response has no total_elements".to_string()))?;
        match self.first_total {
            None => self.first_total = Some(total),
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
        Ok(total)
    }

    /// Checks a page that holds items against the pages before it and the
    /// size the server says it pages by, and adds its items. The result is
    /// that size, when the answer has one.
    fn take_page(
        &mut self,
        c: &TenantCollection,
        body: &Value,
        page: &[Value],
        page_number: usize,
    ) -> Result<Option<u64>, ClientError> {
        let fail = |msg: String| spring_failure(c, msg);
        if page == self.prev {
            return Err(fail(format!(
                "page {page_number} repeats the previous page; the server may be ignoring \
                 the page number"
            )));
        }
        check_ids(page, c, &mut self.ids).map_err(fail)?;
        let echoed = body.get("size").and_then(Value::as_u64);
        if let Some(echoed) = echoed {
            match self.first_size {
                None => self.first_size = Some(echoed),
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
        self.items.extend_from_slice(page);
        Ok(echoed)
    }
}

fn unreadable_detail(path: &str, reason: String) -> ClientError {
    ClientError::InvalidJson {
        method: Method::Get,
        path: path.to_string(),
        msg: reason,
    }
}

/// The path each item is read by id from, or `None` for an item that is
/// not read by id.
fn detail_paths(c: &TenantCollection, items: &[Value]) -> Result<Vec<Option<String>>, ClientError> {
    items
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
            if id.is_none() && c.identity.is_folders {
                return Ok(None);
            }
            let id = id.ok_or_else(|| ClientError::InvalidJson {
                method: Method::Get,
                path: c.list_path.to_string(),
                msg: format!(
                    "item {i} has no `{}` of the form the collection's ids have, so it \
                             cannot be read by id for {}",
                    c.id_key,
                    c.detail.keys.join(", ")
                ),
            })?;
            let below = match c.detail.path {
                "" => c.list_path,
                path => path,
            };
            Ok(Some(format!("{below}/{id}")))
        })
        .collect()
}

/// How many entries the paged list of `item` holds, and its total.
fn detail_page_of(pages: crate::scope::DetailPages, item: &Value) -> Option<(usize, u64)> {
    let list = item.get(pages.key)?;
    let entries = list.get(pages.items)?.as_array()?.len();
    Some((entries, list.get(pages.total)?.as_u64()?))
}

/// Adds the entries of the later page `next` to the list of `item`, which
/// holds `read` of `total` entries, and gives their number; or says why
/// the page does not fit the pages before it.
fn add_detail_page(
    c: &TenantCollection,
    pages: crate::scope::DetailPages,
    item: &mut Value,
    next: Value,
    (read, total): (usize, u64),
    prev: &mut Option<Value>,
) -> Result<usize, String> {
    let mut page = Value::Object(json::Map::new());
    let more = c
        .merge_detail(&mut page, next)
        .ok()
        .and_then(|()| detail_page_of(pages, &page));
    match more {
        Some((0, _)) => Err("a page before the total was empty".to_string()),
        Some((_, other)) if other != total => {
            Err(format!("the total changed from {total} to {other}"))
        }
        Some((entries, _)) if (read + entries) as u64 > total => {
            Err("the pages hold more entries than the total".to_string())
        }
        Some((_, _))
            if page.get(pages.key).and_then(|list| list.get(pages.items)) == prev.as_ref() =>
        {
            Err("a page repeats the one before it".to_string())
        }
        Some((entries, _)) => {
            let added = page
                .get_mut(pages.key)
                .and_then(|list| list.get_mut(pages.items))
                .map(Value::take);
            *prev = added.clone();
            let held = item
                .get_mut(pages.key)
                .and_then(|list| list.get_mut(pages.items));
            if let (Some(Value::Array(held)), Some(Value::Array(mut added))) = (held, added) {
                held.append(&mut added);
            }
            Ok(entries)
        }
        None => Err("a page had another shape".to_string()),
    }
}

/// Review of the fixes of 2026-12-29.
#[cfg(test)]
mod revrel;
