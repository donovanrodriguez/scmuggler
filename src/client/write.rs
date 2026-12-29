use super::*;

impl ScmClient {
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
        let Some(keyed) = collection.secret.keyed else {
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
        if collection.write.address == Address::Whole
            || collection.shape.server_named
            || collection.write.no_create.is_some()
        {
            return Err(no_request(collection, "create"));
        }
        // Settings that their folder names have no request for a snippet.
        if collection.write.address == Address::Folder && matches!(container, Container::Snippet(_))
        {
            return Err(no_request(collection, "create for a snippet"));
        }
        self.may_send(collection, object)?;
        let body = write_body_in(collection, container, object)?;
        if let Some(keyed) = collection.secret.keyed {
            return self.import_keyed(collection, keyed, &body);
        }
        if collection.write.address == Address::Name {
            named(body.get("name").and_then(Value::as_str))?;
        }
        let mut query = collection.list.query.to_vec();
        if collection.write.folder_in == FolderIn::Query {
            query.push(container.pair());
        }
        let resp = self.send(Method::Post, collection.path, &query, Some(&body))?;
        let stored = parse_stored(
            collection,
            Method::Post,
            &resp,
            body.get("name").and_then(Value::as_str),
        )?;
        // Settings that their folder names can come into being with the
        // server's content and not the request's (seen live on 2026-12-29
        // for the forward trust certificates of decryption settings: the
        // `POST` answered 201 without them, and a `PUT` of the same body
        // stored them). What the answer does not hold as sent is sent
        // again as a replace.
        if collection.write.address == Address::Folder && !holds_sent(&stored, &body) {
            self.send(Method::Put, collection.path, &[], Some(&body))
                .map_err(|e| ClientError::HalfCreated(Box::new(e)))?;
        }
        Ok(stored)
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
        if collection.write.no_update.is_some() {
            return Err(no_request(collection, "update"));
        }
        if collection.write.address != Address::Id {
            return Err(no_request(collection, "update by id"));
        }
        // An import under a name the folder has replaces the certificate
        // in place: it keeps its id and what names it, a key in the request
        // is added, and without one the old key stays (seen live).
        if let Some(keyed) = collection.secret.keyed {
            self.may_send(collection, object)?;
            let body = write_body_in(collection, container, object)?;
            return self.import_keyed(collection, keyed, &body);
        }
        if collection.write.recreated {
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
        if let Some(key) = collection.secret.new_secret {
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
        if collection.write.no_update.is_some() {
            return Err(no_request(collection, "update"));
        }
        if collection.write.address != Address::Name {
            return Err(no_request(collection, "update by name"));
        }
        outside_binding(collection, folder)?;
        self.may_send(collection, object)?;
        let body = write_body(collection, folder, object)?;
        named(body.get("name").and_then(Value::as_str))?;
        // A collection that takes no folder names its object by name alone.
        let query: &[(&str, &str)] = match collection.write.folder_in {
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
        if collection.write.address != Address::Name || collection.write.delete_by_id {
            return Err(no_request(collection, "delete by name"));
        }
        if collection.write.no_delete.is_some() {
            return Err(no_request(collection, "delete"));
        }
        if folder.is_empty() {
            return Err(ClientError::BadArgument(
                "the folder name is empty".to_string(),
            ));
        }
        named(Some(name))?;
        let mut query = vec![("name", name.to_string())];
        if collection.write.folder_in == FolderIn::Query || collection.write.server_kept.is_empty()
        {
            query.push(("folder", folder.to_string()));
        }
        // What the server keeps with the object goes into the request, as
        // the tenant lists it now.
        if !collection.write.server_kept.is_empty() {
            let listed = self.list_collection(collection, folder)?;
            let own = listed
                .iter()
                .find(|v| v.get("name").and_then(Value::as_str) == Some(name));
            let Some(own) = own else {
                return Err(ClientError::BadArgument(format!(
                    "the tenant no longer lists `{}` in {}, so the delete cannot name what \
                     the server keeps with it",
                    crate::text::printable(name),
                    collection.name
                )));
            };
            for key in collection.write.server_kept {
                let held = own.get(key).and_then(Value::as_array);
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
        if collection.write.address != Address::Whole {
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
        let query: &[(&str, &str)] = match collection.write.folder_in {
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
        if collection.write.address != Address::Folder {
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
                let resp = self.send(
                    Method::Post,
                    collection.path,
                    collection.list.query,
                    Some(&body),
                )?;
                // Such a create can store the server's own content (see
                // `create_in`), so what it did not keep is sent again.
                let kept = crate::json::parse_bytes(&resp.body)
                    .is_ok_and(|stored| holds_sent(&stored, &body));
                if !kept {
                    self.send(Method::Put, collection.path, &[], Some(&body))
                        .map_err(|e| ClientError::HalfCreated(Box::new(e)))?;
                }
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
        if collection.write.address != Address::Folder {
            return Err(no_request(collection, "delete by folder"));
        }
        if collection.write.no_delete.is_some() {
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
        if collection.write.no_delete.is_some() {
            return Err(no_request(collection, "delete"));
        }
        if collection.write.address != Address::Id && !collection.write.delete_by_id {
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
        let rulebase = match (collection.is_movable(), collection.rulebase()) {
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
    match collection.write.folder_in == FolderIn::Query && !collection.serves(folder) {
        true => Err(ClientError::BadArgument(format!(
            "{} does not exist in that folder",
            collection.name
        ))),
        false => Ok(()),
    }
}

fn never_written(collection: &Collection) -> Result<(), ClientError> {
    match collection.write.writes {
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
pub(super) fn stored_secrets_anywhere(v: &Value, out: &mut Vec<String>) {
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
                || collection.write.folder_in != FolderIn::Body
                || collection.write.address == Address::Name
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
    if crate::snapshot::plain_outside_secrets(object, collection.secret.paths) {
        return bad("the object has a secret in the plain form outside a secret field");
    }
    if let Some(keyed) = collection.secret.keyed {
        if let Some(why) = keyed.refusal(object) {
            return bad(why);
        }
    }
    let mut map = map.clone();
    map.remove("id");
    if !collection.write.only_sends.is_empty() {
        // Only these keys are the user's; each goes out under the name
        // the request wants.
        let mut sent = std::collections::BTreeMap::new();
        for (listed, wire) in collection.write.only_sends {
            if let Some(value) = map.get(*listed) {
                sent.insert(wire.to_string(), value.clone());
            }
        }
        if let Some(own) = map.get(own_key) {
            sent.insert(own_key.to_string(), own.clone());
        }
        map = sent;
    }
    match (collection.write.folder_in, container) {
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

/// True when the stored object `stored` holds every key of the request
/// body `sent` as it was sent, the `folder` aside.
fn holds_sent(stored: &Value, sent: &Value) -> bool {
    sent.as_object().is_some_and(|o| {
        o.iter()
            .all(|(key, v)| key == "folder" || stored.get(key).is_some_and(|got| holds(got, v)))
    })
}

/// True when `got` holds everything `sent` holds: every key of an object
/// with a value that holds the sent one, and any other value as it was
/// sent. The server may add keys of its own.
fn holds(got: &Value, sent: &Value) -> bool {
    match (got, sent) {
        (Value::Object(got), Value::Object(sent)) => sent
            .iter()
            .all(|(k, v)| got.get(k).is_some_and(|g| holds(g, v))),
        _ => got == sent,
    }
}
