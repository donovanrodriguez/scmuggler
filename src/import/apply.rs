use super::*;

/// The folder or snippet a write names. For a folder it is the name in
/// the planned body, which is the folder's listed name for a collection
/// that knows it by that name, and otherwise the target folder.
pub(super) fn sent_to<'a>(at: &'a Target, body: &'a Value) -> Container<'a> {
    match snippet_of(&at.folder) {
        Some(snippet) => Container::Snippet(snippet),
        None => Container::Folder(
            body.get("folder")
                .and_then(Value::as_str)
                .unwrap_or(&at.folder),
        ),
    }
}

/// Why an operation of an applied plan stopped the run.
#[derive(Debug)]
pub struct Failure {
    /// Index into `Plan::ops` of the operation that failed.
    pub index: usize,
    /// What the failed request left behind in the tenant.
    pub outcome: WriteOutcome,
    pub message: String,
}

/// What sending a plan did: the first `applied` operations took effect, and
/// when `failure` is set the operations after the failed one were not sent.
#[derive(Debug)]
pub struct Applied {
    pub applied: usize,
    pub failure: Option<Failure>,
}

/// The id a created object got.
pub(super) type Created = BTreeMap<ObjectAt, String>;

/// Whether a request of the API names an object of `c` by its id.
pub(super) fn is_named_by_id(api: &scope::TenantApi, c: &scope::TenantCollection) -> bool {
    api.collections.iter().any(|other| {
        let by_ref = |r: &scope::IdRef| r.targets().any(|to| to == c.name);
        other.within.is_some_and(|w| w.parent == c.name) || other.refs.iter().any(by_ref)
    })
}

/// The key of a listed object, whose listing does not say which object it
/// belongs to.
pub(super) fn within_named(
    c: &scope::TenantCollection,
    within: Option<&str>,
    v: &Value,
) -> Option<String> {
    let mut v = v.clone();
    if let (Some(at), Some(name), Some(fields)) = (c.within, within, v.as_object_mut()) {
        fields.insert(at.key.to_string(), Value::from(name));
    }
    c.key_of(&v)
}

/// Sends one operation on a tenant-level object. The body gets the id and
/// revision of every object it names from `known`, and the answer of a
/// create or update replaces the entry of the written object there.
pub(super) fn send_tenant(
    client: &mut ScmClient,
    op: &Op,
    tenant: &TenantAt,
    known: &mut TenantIds,
) -> Result<(), ClientError> {
    let at = at_of(op);
    let found = scope::api(tenant.api).and_then(|api| Some((api, api.collection(at.collection)?)));
    let Some((api, c)) = found else {
        return Err(ClientError::BadArgument(
            "the plan names a tenant-level collection this version does not know".to_string(),
        ));
    };
    let lookup = |known: &TenantIds, collection: &str, name: &str| {
        let (home, collection) = scope::home_of(api.name, collection);
        let home = scope::api(home)?;
        let to = home.collection(collection)?;
        known.get(&(home.name, to.name, name.to_string())).cloned()
    };
    let record = |known: &mut TenantIds, stored: &Value| {
        let key = (api.name, c.name, at.name.clone());
        let revision = c
            .identity
            .revision_key
            .and_then(|k| stored.get(k))
            .and_then(Value::as_u64);
        // An answer without an id leaves what the tenant listed in place.
        if let Some(id) = stored.get(c.id_key).and_then(Value::as_str) {
            known.insert(key, (id.to_string(), revision));
        }
    };
    // The id of the object this one needs: the one it belongs to, or the
    // one it is a view of. A create of this plan may have given it.
    let id_of = |known: &TenantIds, collection: &str, name: &str| {
        lookup(known, collection, name)
            .map(|(id, _)| id)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                ClientError::BadArgument(format!(
                    "the id of `{}` of {} is not known, and the request needs it",
                    printable(name),
                    diff::tenant_subject(api.name, Some(collection))
                ))
            })
    };
    let parent = match (c.within, &tenant.within) {
        (None, _) => None,
        (Some(within), Some(name)) => Some(id_of(known, within.parent, name)?),
        (Some(within), None) => {
            return Err(ClientError::BadArgument(format!(
                "the plan does not say which object of {} this one belongs to",
                diff::tenant_subject(api.name, Some(within.parent))
            )))
        }
    };
    let parent = parent.as_deref();
    match op {
        Op::Create { body, .. } => {
            let files = body.get(scope::TRAINING).cloned();
            let mut body = c
                .write_body(body, &|collection, name| lookup(known, collection, name))
                .map_err(ClientError::BadArgument)?;
            if let (Some(files), Some(fields)) = (files, body.as_object_mut()) {
                fields.insert(scope::TRAINING.to_string(), files);
            }
            // The server may have made an object of this name together with
            // the one it belongs to: then that one is changed.
            if c.plan.server_made {
                let flagged = |v: &Value| {
                    c.plan
                        .first
                        .is_some_and(|key| v.get(key) == Some(&Value::Bool(true)))
                };
                let listed = client.list_tenant_in(api, c, parent)?;
                let same_flag = flagged(&body)
                    .then(|| listed.iter().find(|v| flagged(v)).cloned())
                    .flatten();
                let same_name = listed.into_iter().find(|v| {
                    let key = within_named(c, tenant.within.as_deref(), v);
                    key.as_deref() == Some(at.name.as_str())
                });
                // The default one is that one under any name.
                if let Some(made) = same_name.or(same_flag) {
                    if c.is_locked(&made) {
                        return Err(ClientError::BadArgument(format!(
                            "the tenant has a predefined or default {} of this name, which \
                             scmuggler never changes",
                            c.noun
                        )));
                    }
                    let id = made
                        .get(c.id_key)
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let body = c.sent_for(true, &body);
                    client.tenant_update_in(api, c, parent, id, &at.name, &body)?;
                    record(known, &made);
                    return Ok(());
                }
            }
            match client.tenant_create_in(api, c, parent, &body)? {
                Some(stored) => record(known, &stored),
                // The answer gave no id, and a later write may need it: the
                // listing has it. A listing that fails is no failure of the
                // create; the write that needs the id then says so.
                None if is_named_by_id(api, c) => {
                    let listed = client.list_tenant_in(api, c, parent).unwrap_or_default();
                    // A copy is listed under the name it shares, so it is
                    // the one of that name whose id was not known before.
                    let base = scope::without_copy(&at.name);
                    let old: BTreeSet<&str> = known
                        .iter()
                        .filter(|((a, of, _), _)| *a == api.name && *of == c.name)
                        .map(|(_, (id, _))| id.as_str())
                        .collect();
                    let mut new = listed.into_iter().filter(|v| {
                        let id = v.get(c.id_key).and_then(Value::as_str);
                        id.is_some_and(|id| !old.contains(id))
                            && within_named(c, tenant.within.as_deref(), v).as_deref() == Some(base)
                    });
                    let made = new.next().filter(|_| new.next().is_none());
                    if let Some(made) = made {
                        record(known, &made);
                    }
                }
                None => {}
            }
            Ok(())
        }
        Op::Update { id, body, .. } => {
            let id = match (id.is_empty(), c.links.view_of) {
                (true, Some(viewed)) => id_of(known, viewed, &at.name)?,
                _ => id.clone(),
            };
            let body = c
                .fill_refs(body.clone(), &|collection, name| {
                    lookup(known, collection, name)
                })
                .map_err(ClientError::BadArgument)?;
            if let Some(stored) = client.tenant_update_in(api, c, parent, &id, &at.name, &body)? {
                record(known, &stored);
            }
            Ok(())
        }
        Op::Delete { id, .. } => client.tenant_delete_in(api, c, parent, id, &at.name),
        Op::Move { .. } | Op::Complete { .. } => Err(ClientError::BadArgument(
            "a tenant-level object cannot be moved".to_string(),
        )),
    }
}

/// Sends one operation. A move of a created rule, or to below one, takes
/// that rule's id from `created`, where the answer to its create put it.
pub(super) fn send(
    client: &mut ScmClient,
    op: &Op,
    created: &mut Created,
    known: &mut TenantIds,
) -> Result<(), ClientError> {
    if let Some(tenant) = &at_of(op).tenant {
        return send_tenant(client, op, tenant, known);
    }
    let (_, c) = collection_named(at_of(op).collection);
    let created_id = |created: &Created, at: &Target, name: &str| {
        created
            .get(ObjectAtRef::new(at.container(), at.collection, name).key())
            .cloned()
            .ok_or_else(|| {
                ClientError::BadArgument(format!(
                    "the answer to the create of rule {} gave no id to move it by",
                    printable(name)
                ))
            })
    };
    match op {
        Op::Create { at, body } => {
            let stored = client.create_in(c, sent_to(at, body), body)?;
            if let Some(id) = stored.get("id").and_then(Value::as_str) {
                created.insert(ObjectAt::of(at), id.to_string());
            }
            Ok(())
        }
        Op::Update { at, id, body, .. } => match (c.write.address, sent_to(at, body)) {
            (Address::Id, to) => client.update_in(c, id, to, body),
            (Address::Name, Container::Folder(folder)) => client.update_named(c, folder, body),
            (Address::Whole, Container::Folder(folder)) => client.replace(c, folder, body),
            (Address::Folder, Container::Folder(folder)) => {
                return client.put_in_folder(c, folder, body)
            }
            (_, Container::Snippet(_)) => Err(ClientError::BadArgument(
                "the collection has no update request for a snippet".to_string(),
            )),
        }
        .map(|_| ()),
        Op::Move { at, id, to } => {
            let id = match id {
                Some(id) => id.clone(),
                None => created_id(created, at, &at.name)?,
            };
            let to = match to {
                Anchor::Top => MoveTo::Top,
                Anchor::After { id: Some(id), .. } => MoveTo::After(id.clone()),
                Anchor::After { name, id: None } => MoveTo::After(created_id(created, at, name)?),
            };
            client.move_rule(c, &id, &to)
        }
        Op::Delete { at, id } => match (c.write.address, container_of(&at.folder)) {
            (Address::Name, Container::Folder(folder)) if !c.write.delete_by_id => {
                client.delete_named(c, folder, &at.name)
            }
            (Address::Folder, Container::Folder(folder)) => {
                client.delete_in_folder(c, if id.is_empty() { folder } else { id })
            }
            (Address::Name | Address::Folder, Container::Snippet(_)) => {
                Err(ClientError::BadArgument(
                    "the collection has no delete request for a snippet".to_string(),
                ))
            }
            _ => client.delete(c, id),
        },
        Op::Complete { at, body, .. } => match (c.write.address, sent_to(at, body)) {
            (Address::Id, to) => {
                let key = ObjectAtRef::of(at);
                let id = created.get(key.key()).cloned().ok_or_else(|| {
                    ClientError::BadArgument(format!(
                        "the answer to the create of {} gave no id to update it by",
                        printable(&at.name)
                    ))
                })?;
                client.update_in(c, &id, to, body)
            }
            (Address::Name, Container::Folder(folder)) => client.update_named(c, folder, body),
            _ => Err(ClientError::BadArgument(
                "the collection has no update request that completes a created object".to_string(),
            )),
        }
        .map(|_| ()),
    }
}

/// Sends the plan's operations in order, each once, and stops at the first
/// one that fails. `progress` gets a `sending` line before each request and
/// an `applied` line after it, so the output of a run that is interrupted
/// ends with the operation whose outcome is unknown. When a line cannot be
/// written the next request is not sent, because the user can no longer see
/// what is being changed.
#[cfg(test)]
pub fn execute(plan: &Plan, client: &mut ScmClient, progress: &mut dyn Write) -> Applied {
    execute_as(plan, client, progress, false)
}

/// `execute_marking` with nothing to do before a request.
#[cfg(test)]
pub fn execute_as(
    plan: &Plan,
    client: &mut ScmClient,
    progress: &mut dyn Write,
    brief: bool,
) -> Applied {
    execute_marking(plan, client, progress, brief, &mut |_| {})
}

/// `execute`, with the progress of the short form when `brief` is set: one
/// line for each operation, written and flushed before its request without
/// its line end, which follows with `done` once the request was answered.
/// A run that is interrupted so ends with the operation whose outcome is
/// unknown, as in the full form. `before_request` gets the index of each
/// operation right before its request.
pub fn execute_marking(
    plan: &Plan,
    client: &mut ScmClient,
    progress: &mut dyn Write,
    brief: bool,
    before_request: &mut dyn FnMut(usize),
) -> Applied {
    let total = plan.ops.len();
    let mut created = Created::new();
    let mut known = plan.tenant_ids.clone();
    let mut say = |line: String| {
        progress
            .write_all(line.as_bytes())
            .and_then(|()| progress.flush())
    };
    let mut lost: Option<std::io::Error> = None;
    // A Ctrl-C while operations are sent asks for a stop and does not end
    // the process: the run stops before its next operation, and the
    // report says what was applied.
    let _graceful = crate::interrupt::Graceful::begin();
    for (index, op) in plan.ops.iter().enumerate() {
        if client.interrupted() && !completes_a_pair(plan, index) {
            return Applied {
                applied: index,
                failure: Some(Failure {
                    index,
                    outcome: WriteOutcome::NotApplied,
                    message: "request not sent: the run was interrupted (Ctrl-C)".to_string(),
                }),
            };
        }
        let name = describe(op);
        let announced = match lost.take() {
            Some(e) => Err(e),
            None if brief && index == 0 => say(format!(
                "\nApplying {total} operation(s):\n  {:>w$}/{total}  {name} ...",
                1,
                w = total.to_string().len()
            )),
            None if brief => say(format!(
                "  {:>w$}/{total}  {name} ...",
                index + 1,
                w = total.to_string().len()
            )),
            None => say(format!("sending {name} ({} of {total})\n", index + 1)),
        };
        if let Err(e) = announced {
            return Applied {
                applied: index,
                failure: Some(Failure {
                    index,
                    outcome: WriteOutcome::NotApplied,
                    message: format!(
                        "request not sent: the progress output could not be written ({e})"
                    ),
                }),
            };
        }
        before_request(index);
        if let Err(e) = send(client, op, &mut created, &mut known) {
            let outcome = e.write_outcome();
            if brief {
                // The line of this operation is still open.
                let _ = say(" stopped\n".to_string());
            }
            return Applied {
                applied: index + usize::from(outcome == WriteOutcome::Applied),
                failure: Some(Failure {
                    index,
                    outcome,
                    message: e.to_string(),
                }),
            };
        }
        lost = match brief {
            true => say(" done\n".to_string()).err(),
            false => say(format!("applied {name}\n")).err(),
        };
    }
    Applied {
        applied: total,
        failure: None,
    }
}

/// Asks for a `y` on `notices` and reads the answer from `input`.
pub(super) fn confirmed(
    plan: &Plan,
    input: &mut dyn BufRead,
    notices: &mut dyn Write,
) -> Result<bool> {
    let mut at_once = match tenant_apis_of(&plan.ops, Effect::AtOnce) {
        Some(apis) => {
            format!(" The operations on {apis} take effect as soon as they are applied.")
        }
        None => String::new(),
    };
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Unknown) {
        at_once.push_str(&format!(
            " The operations on {apis} may take effect as soon as they are applied."
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Access) {
        at_once.push_str(&format!(
            " The operations on {apis} change who can do what in the tenant and may take \
             effect as soon as they are applied."
        ));
    }
    if let Some(apis) = tenant_apis_of(&plan.ops, Effect::Candidate) {
        at_once.push_str(&format!(
            " The operations on {apis} change a draft that takes effect when it is published."
        ));
    }
    write!(
        notices,
        "Apply these {} operation(s) to {} (tsg {})?{at_once} [y/N] ",
        plan.ops.len(),
        plan.target.0,
        printable(&plan.target.1)
    )
    .and_then(|()| notices.flush())
    .context("write the confirmation prompt; nothing was sent to the tenant")?;
    let mut answer = String::new();
    input
        .read_line(&mut answer)
        .context("read the confirmation; nothing was sent to the tenant")?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}
