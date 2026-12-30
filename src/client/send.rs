use super::*;

impl ScmClient {
    /// The headers of a request for `c`: the API's and the collection's.
    pub(super) fn headers_of(
        &self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Vec<(&'static str, String)>, ClientError> {
        let mut headers = self.api_headers(api)?;
        headers.extend(
            c.list
                .headers
                .iter()
                .map(|(name, value)| (*name, value.to_string())),
        );
        Ok(headers)
    }

    /// Whether a GET of `path` on `base` may be sent ahead by a worker,
    /// which sends `Authorization` and no other header: not a request of
    /// an API that takes the tenant's region in a header, not one of a
    /// collection with headers of its own (`of` names the API and the
    /// collection of a tenant-level request), and not one of an API with
    /// a session call before that call was made with the present token,
    /// because the session call must come first.
    pub(super) fn may_go_ahead(
        &mut self,
        of: Option<(&TenantApi, &TenantCollection)>,
        base: &str,
        path: &str,
    ) -> Result<bool, ClientError> {
        if of.is_some_and(|(api, c)| api.region_header.is_some() || !c.list.headers.is_empty()) {
            return Ok(false);
        }
        // A run that was asked to stop fetches nothing ahead, and asks
        // for no token to find that out.
        if self.interrupt.requested() {
            return Ok(false);
        }
        if let Some((name, _)) = session_of(base, path) {
            let token = self.auth.token(self.transport.as_ref())?;
            if self.sessions.get(name) != Some(&token) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The headers every request of `api` carries. An API that needs the
    /// tenant's region is not asked without one.
    pub(super) fn api_headers(
        &self,
        api: &TenantApi,
    ) -> Result<Vec<(&'static str, String)>, ClientError> {
        match (api.region_header, &self.region) {
            (None, _) => Ok(Vec::new()),
            (Some(header), Some(region)) => Ok(vec![(header, region.clone())]),
            (Some(header), None) => Err(ClientError::TenantApiUnconfigured {
                title: api.title,
                header,
            }),
        }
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

    /// Sends one authenticated request to the SCM config API.
    pub(super) fn send(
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
    pub(super) fn send_to(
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
    pub(super) fn send_with(
        &mut self,
        base: &str,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
        headers: &[(&str, String)],
    ) -> Result<Response, ClientError> {
        let url = request_url(base, path, query);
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
                        plain_texts.extend(crate::snapshot::secrets_to_hide(
                            &wire,
                            c.secret.paths,
                            c.secret.listed,
                        ));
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
                Method::Get => self.prefetched.remove(&url).or_else(|| {
                    let followed = self.follower.as_ref()?.take(&url)?;
                    Some(Ok(followed))
                }),
                _ => None,
            };
            let was_ahead = ahead.is_some();
            // A wait for an answer that a worker then did not keep can
            // end after a stop was asked for.
            if !was_ahead && method == Method::Get && self.interrupt.requested() {
                return Err(ClientError::Interrupted {
                    method,
                    path: path.to_string(),
                });
            }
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
                        self.stop_following();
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

/// The URL of a request: every request the client sends gets its URL
/// here, and so does every URL that is fetched ahead for one, because a
/// kept answer is found by its URL.
pub(super) fn request_url(base: &str, path: &str, query: &[(&str, &str)]) -> String {
    match query.is_empty() {
        true => format!("{base}{path}"),
        false => format!("{base}{path}?{}", http::encode_pairs(query)),
    }
}

/// How often one request may make the session call of its API before the
/// client gives up: each call is made with a new token, and a token service
/// whose tokens change with every request would loop it without end.
pub(super) const MAX_SESSION_CALLS: usize = 3;

/// The API whose session call must come before a request to `path` on
/// `base` (`TenantApi::session_path`), with that call's path. The session
/// call itself needs none.
pub(super) fn session_of(base: &str, path: &str) -> Option<(&'static str, &'static str)> {
    scope::TENANT_APIS.iter().find_map(|api| {
        let session = api.session_path?;
        let under = path
            .strip_prefix(api.prefix)
            .is_some_and(|rest| rest.starts_with('/'));
        (base == api.base_url && under && path != session).then_some((api.name, session))
    })
}

pub(super) fn parse_body(
    method: Method,
    path: &str,
    resp: &Response,
) -> Result<Value, ClientError> {
    json::parse_bytes(&resp.body).map_err(|e| ClientError::InvalidJson {
        method,
        path: path.to_string(),
        msg: e.to_string(),
    })
}

/// Parses the answer to a create or update, which is the stored object.
pub(super) fn parse_object(
    method: Method,
    path: &str,
    resp: &Response,
) -> Result<Value, ClientError> {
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
pub(super) fn parse_stored(
    collection: &Collection,
    method: Method,
    resp: &Response,
    sent: Option<&str>,
) -> Result<Value, ClientError> {
    if collection.write.address != Address::Name {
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
