use super::*;

/// True when `v` holds a string in the form a tenant stores a secret in.
pub(super) fn holds_tenant_stored(v: &Value) -> bool {
    match v {
        Value::String(_) => snapshot::is_stored_secret(v),
        Value::Array(members) => members.iter().any(holds_tenant_stored),
        Value::Object(map) => map.values().any(holds_tenant_stored),
        _ => false,
    }
}

/// The values of the snapshot's file of missing secrets, by place: a
/// mapping of texts. No file is no value. An error names the file and
/// never quotes it.
pub(super) fn read_missing_secrets(snap: &Snapshot) -> Result<BTreeMap<String, String>> {
    let Some(path) = snap
        .dir()
        .map(|dir| dir.join(snapshot::MISSING_SECRETS_FILE))
    else {
        return Ok(BTreeMap::new());
    };
    let shown = printable(&path.display().to_string());
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e).with_context(|| format!("read {shown}")),
    };
    if !meta.is_file() || meta.len() > (1 << 20) {
        bail!("{shown} is no regular file of at most 1 MiB");
    }
    // The file holds secrets as text, like the config file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            bail!("{shown} holds secrets and can be read by others; run `chmod 600` on it");
        }
    }
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {shown}"))?;
    if text.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let parsed = yaml::parse(&text).with_context(|| format!("parse {shown}"))?;
    let Some(fields) = parsed.as_object() else {
        bail!("{shown} is no mapping of places to secrets");
    };
    let mut values = BTreeMap::new();
    for (place, value) in fields.iter() {
        let Some(value) = value.as_str() else {
            bail!("{shown} holds a value that is no text (write each secret in double quotes)");
        };
        values.insert(place.clone(), value.to_string());
    }
    Ok(values)
}

/// Says which secrets came from the file of missing secrets and which
/// are still needed, and writes the places that are needed into the file.
/// Only the objects of this plan count: a secret of an object the tenant
/// already has as the snapshot has it is neither needed nor sent.
pub(super) fn note_missing_secrets(
    plan: &mut Plan,
    snap: &Snapshot,
    given: &diff::MissingSecrets,
    notices: &mut dyn Write,
) -> Result<()> {
    // Each place carries the label of its object as the plan shows it.
    let sent: BTreeSet<String> = plan
        .ops
        .iter()
        .filter(|op| {
            matches!(
                op,
                Op::Create { .. } | Op::Update { .. } | Op::Complete { .. }
            )
        })
        .flat_map(|op| {
            // A long name is cut in a plan line and whole in the label
            // its place was recorded with.
            let at = at_of(op);
            let whole = at.tenant.as_ref().map(|tenant| {
                format!(
                    "{}/{}",
                    diff::tenant_subject(tenant.api, Some(at.collection)),
                    printable(&at.name)
                )
            });
            [Some(target_label(at)), whole].into_iter().flatten()
        })
        .collect();
    // The objects that get a secret from the file, by name: whoever made
    // the snapshot directory could have put the file there.
    let objects: BTreeSet<String> = given
        .filled
        .lock()
        .unwrap()
        .values()
        .filter(|label| sent.contains(*label))
        .cloned()
        .collect();
    if !objects.is_empty() {
        let more = objects.len().saturating_sub(5);
        let mut names: Vec<String> = objects.iter().take(5).cloned().collect();
        if more > 0 {
            names.push(format!("and {more} more"));
        }
        plan.info.push(format!(
            "{} object(s) are written with a secret from {} of the snapshot, which someone \
             wrote by hand ({}); the plan shows `{}` in its place",
            objects.len(),
            snapshot::MISSING_SECRETS_FILE,
            names.join(", "),
            snapshot::SECRET_SHOWN
        ));
    }
    for op in &plan.ops {
        let (Op::Create { at, body } | Op::Update { at, body, .. }) = op else {
            continue;
        };
        let Some(c) = at
            .tenant
            .as_ref()
            .and_then(|t| scope::api(t.api).and_then(|api| api.collection(at.collection)))
        else {
            continue;
        };
        c.each_asset_mut(&mut body.clone(), &mut |_, asset, named| {
            if let Some(path) = named.get("path").and_then(Value::as_str) {
                plan.info.push(format!(
                    "the file {} is read from this computer and uploaded as the {} of {}",
                    printable(path),
                    asset.what,
                    target_label(at)
                ));
            }
            None
        });
    }
    // The same goes for a file that is read and sent.
    for op in &plan.ops {
        let Op::Create { at, body } = op else {
            continue;
        };
        for path in body
            .get(scope::TRAINING)
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|files| files.values())
            .filter_map(|file| file.get("path")?.as_str())
        {
            plan.info.push(format!(
                "the file {} is read from this computer and sent with the create of {}",
                printable(path),
                target_label(at)
            ));
        }
    }
    // An object that is left out for its secret has a note that starts
    // with its label.
    let labels: BTreeMap<String, String> = given.lacking.lock().unwrap().clone();
    let needed = |key: &str| {
        labels.get(key).is_some_and(|label| {
            plan.notes.iter().any(|note| {
                note.strip_prefix(label.as_str())
                    .is_some_and(|r| r.starts_with(": "))
            })
        })
    };
    let count = write_missing_template(snap, given, Some(&needed), notices)?;
    // A training file has a note of its own, which says what to do.
    if let Some(count) = count.filter(|count| *count > 0) {
        // A converted snapshot is of no tenant: its missing secrets are
        // the ones the conversion could not read.
        let converted = snap.manifest().converted_from.is_some();
        let why = match (converted, given.foreign) {
            (true, _) => {
                "the conversion could not read them (they are not under the default master key)"
            }
            (false, true) => {
                "another tenant stored them, and a tenant does not take a secret another \
                 tenant stored"
            }
            (false, false) => "the snapshot does not hold them in a form a request can carry",
        };
        let file = snap
            .dir()
            .map(|dir| {
                dir.join(snapshot::MISSING_SECRETS_FILE)
                    .display()
                    .to_string()
            })
            .unwrap_or_default();
        plan.info.push(format!(
            "{count} secret(s) of the snapshot cannot be sent ({why}), so their objects are \
             left out, each with a `?` note; write each secret into {} and run the import again",
            printable(&file)
        ));
    }
    Ok(())
}

/// Writes the places that still need a secret into the snapshot's file of
/// missing secrets, each with an empty value, next to the values the file
/// holds, and says so. `needed` limits the places; without it every
/// recorded place counts. Gives the number of places, or `None` when
/// there is none or the snapshot has no directory.
pub(super) fn write_missing_template(
    snap: &Snapshot,
    given: &diff::MissingSecrets,
    needed: Option<&dyn Fn(&str) -> bool>,
    notices: &mut dyn Write,
) -> Result<Option<usize>> {
    let lacking: Vec<String> = given
        .lacking
        .lock()
        .unwrap()
        .keys()
        .filter(|key| needed.is_none_or(|needed| needed(key)))
        .cloned()
        .collect();
    let Some(dir) = snap.dir().filter(|_| !lacking.is_empty()) else {
        return Ok(None);
    };
    let path = dir.join(snapshot::MISSING_SECRETS_FILE);
    let shown = printable(&path.display().to_string());
    let mut fields = crate::json::Map::new();
    for (place, value) in &given.values {
        fields.insert(place.clone(), Value::from(value.as_str()));
    }
    let mut added = 0;
    for place in &lacking {
        if !given.values.contains_key(place) {
            fields.insert(place.clone(), Value::from(""));
            added += 1;
        }
    }
    if added > 0 {
        write_private(&path, &yaml::emit(&Value::Object(fields)))
            .with_context(|| format!("write {shown}"))?;
    }
    let _ = writeln!(
        notices,
        "note: {} value(s) are needed; {shown} lists their places with an empty value each",
        lacking.len()
    );
    let files = [scope::TRAINING, scope::UPLOADED].map(|key| format!("/{key}."));
    let is_file = |p: &&String| files.iter().any(|f| p.contains(f));
    Ok(Some(lacking.iter().filter(|p| !is_file(p)).count()))
}

/// Writes `text` to `path` as a file only the user can read: into a new
/// file next to it, which then takes its place, so a run that stops half
/// way loses no value the file held, and nothing is written through a
/// link. Whatever is at `path` must be a regular file.
pub(super) fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.is_file() {
            return Err(std::io::Error::other("the path is no regular file"));
        }
    }
    let mut partial = path.as_os_str().to_owned();
    partial.push(format!(".partial-{}", std::process::id()));
    let partial = std::path::PathBuf::from(partial);
    let _ = std::fs::remove_file(&partial);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options
        .open(&partial)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .and_then(|()| std::fs::rename(&partial, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    written
}

/// True for an operation whose body carries a secret in its stored form.
pub(super) fn sends_stored_secret(op: &Op) -> bool {
    match op {
        Op::Create { body, .. } | Op::Update { body, .. } | Op::Complete { body, .. } => {
            snapshot::holds_stored_secret(body)
        }
        _ => false,
    }
}

/// Says in the plan how many operations send a stored secret, and that
/// another tenant stored them when the snapshot is not of the target.
pub(super) fn note_stored_secrets(plan: &mut Plan) {
    // A key the user gave from a file in this run is no secret of the
    // snapshot; its passphrase is in the runtime form.
    let from_a_file = |op: &Op| match op {
        Op::Create { at, body } if at.tenant.is_none() => client::collection_named(at.collection)
            .and_then(|(_, c)| c.secret.keyed)
            .and_then(|k| body.get(k.passphrase))
            .is_some_and(|p| snapshot::supplied_text(p).is_some()),
        _ => false,
    };
    let sending = plan
        .ops
        .iter()
        .filter(|op| sends_stored_secret(op) && !from_a_file(op))
        .count();
    if sending == 0 {
        return;
    }
    plan.info.push(format!(
        "{sending} operation(s) send a secret in the form the snapshot holds it; the plan \
         shows `{}` in its place",
        snapshot::SECRET_SHOWN
    ));
    // Only a secret in the form SCM stored it is one another tenant
    // stored; plain text and a private key are no such secret.
    let stored = plan.ops.iter().any(|op| match op {
        Op::Create { body, .. } | Op::Update { body, .. } | Op::Complete { body, .. } => {
            holds_tenant_stored(body)
        }
        _ => false,
    });
    if stored && plan.source.1 != plan.target.1 {
        plan.info.push(
            "the snapshot's secrets were stored by another tenant, and a tenant does not take \
             a secret another tenant stored; check each of these objects after the import"
                .to_string(),
        );
    }
}

/// A new random password in the form `snapshot::new_password` makes.
pub(super) fn fresh_password() -> String {
    let mut random = [0u8; 16];
    for half in random.chunks_mut(8) {
        // `random_bytes` falls back to the standard library's seeds and
        // does not fail.
        let bytes = crate::export::random_bytes().unwrap_or_default();
        half.copy_from_slice(&bytes[..8]);
    }
    snapshot::new_password(&random)
}

/// The creates of `plan` that carry a password scmuggler made, as the
/// entries of the passwords file: where the object is, its collection,
/// its name, and the password.
pub(super) fn new_passwords(plan: &Plan) -> Vec<Value> {
    let mut entries = Vec::new();
    for op in &plan.ops {
        let Op::Create { at, body } = op else {
            continue;
        };
        let password = match &at.tenant {
            Some(tenant) => crate::scope::api(tenant.api)
                .and_then(|api| api.collections.iter().find(|c| c.name == at.collection))
                .and_then(|c| c.secret.new)
                .and_then(|new| new.made(body)),
            None => client::collection_named(at.collection)
                .and_then(|(_, c)| c.secret.new_secret)
                .and_then(|key| body.get(key))
                .filter(|v| snapshot::is_new_password(v)),
        };
        let Some(password) = password else {
            continue;
        };
        let place = match &at.tenant {
            Some(tenant) => format!("tenant {}", tenant.api),
            None => target_place(at),
        };
        let mut entry = crate::json::Map::new();
        entry.insert("place".to_string(), Value::from(place));
        entry.insert("collection".to_string(), Value::from(at.collection));
        entry.insert("name".to_string(), Value::from(at.name.as_str()));
        entry.insert("password".to_string(), password.clone());
        entries.push(Value::Object(entry));
    }
    entries
}

/// `folder <name>` or `snippet <name>` of a target.
pub(super) fn target_place(at: &Target) -> String {
    // By the container, not by the text of the label: a folder may be
    // named `snippet x`.
    match snippet_of(&at.folder) {
        Some(snippet) => format!("snippet {}", printable(snippet)),
        None => format!("folder {}", printable(&at.folder)),
    }
}

/// Says in the plan how many objects get a new password.
pub(super) fn note_new_passwords(plan: &mut Plan) {
    let made = new_passwords(plan).len();
    if made > 0 {
        plan.info.push(format!(
            "{made} object(s) are created with a new random password or key (local users, \
             Prisma SD-WAN IPsec profiles), because the API never gives one out; an apply \
             writes them to a file and names it"
        ));
    }
}

/// Where the passwords file of an apply goes: the current directory. A
/// test build writes none unless the test named a directory with
/// `passwords_into`, so tests leave no files behind.
pub(super) fn passwords_dir() -> Option<std::path::PathBuf> {
    #[cfg(test)]
    {
        TEST_PASSWORDS_DIR.with(|dir| dir.borrow().clone())
    }
    #[cfg(not(test))]
    {
        Some(std::env::current_dir().unwrap_or_else(|_| ".".into()))
    }
}

#[cfg(test)]
thread_local! {
    static TEST_PASSWORDS_DIR: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Names the directory the passwords file of this thread's imports goes
/// to.
#[cfg(test)]
pub(crate) fn passwords_into(dir: Option<&Path>) {
    TEST_PASSWORDS_DIR.with(|held| *held.borrow_mut() = dir.map(Path::to_path_buf));
}

/// Writes the passwords scmuggler made for the creates of `plan` to a new
/// file with mode 600 and returns its path, or `None` when the plan made
/// none. It is written before the first request, so no password is lost
/// when the run stops; a create that was not applied is then listed too.
pub(super) fn write_new_passwords(plan: &Plan) -> Result<Option<std::path::PathBuf>> {
    let entries = new_passwords(plan);
    if entries.is_empty() {
        return Ok(None);
    }
    let tenant: String = plan
        .target
        .0
        .chars()
        .map(|c| match c.is_ascii_alphanumeric() || c == '-' {
            true => c,
            false => '_',
        })
        .collect();
    let Some(dir) = passwords_dir() else {
        return Ok(None);
    };
    let text = crate::yaml::emit(&Value::Array(entries));
    for attempt in 0..100u32 {
        let name = match attempt {
            0 => format!("scmuggler-passwords-{tenant}-{}.yaml", now_secs()),
            n => format!("scmuggler-passwords-{tenant}-{}-{n}.yaml", now_secs()),
        };
        let path = dir.join(name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                let written = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all());
                if let Err(e) = written {
                    // No part of a file of passwords is left behind.
                    drop(file);
                    let _ = std::fs::remove_file(&path);
                    return Err(e).with_context(|| {
                        format!("write {}", printable(&path.display().to_string()))
                    });
                }
                return Ok(Some(path));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("create {}", printable(&path.display().to_string())))
            }
        }
    }
    bail!(
        "no free name for the passwords file in {}",
        printable(&dir.display().to_string())
    )
}
