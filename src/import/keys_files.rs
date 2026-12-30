use super::*;

/// The names of the objects of a keyed collection that the snapshot uses
/// through a field that needs the private key (`client::KEY_USERS`), in
/// any folder or snippet it holds.
pub(super) fn names_used_with_key(snap: &Snapshot) -> Result<BTreeSet<String>> {
    let mut used = BTreeSet::new();
    let manifest = snap.manifest();
    let mut containers: Vec<String> = manifest.folders.iter().map(|f| f.name.clone()).collect();
    if let Some(snippets) = &manifest.snippets {
        containers.extend(snippets.exported.iter().map(|e| snippet_key(&e.name)));
    }
    for container in &containers {
        for (collection, field) in client::KEY_USERS {
            let stored = client::collection_named(collection)
                .and_then(|(_, c)| c.snippet_collection())
                .map_or(*collection, |c| c.name);
            let name = match snippet_of(container) {
                Some(_) => stored,
                None => collection,
            };
            let Some(items) = listing_of(snap, container, name).unwrap_or(None) else {
                continue;
            };
            for item in items.iter() {
                let mut found = Vec::new();
                strings_at(item, field, &mut found);
                used.extend(found.into_iter().map(str::to_string));
            }
        }
    }
    Ok(used)
}

/// The text of a key file: a regular file of at most 1 MiB, checked and
/// read through one handle, so that a FIFO or a device is never read and a
/// file that grows is not read past the limit.
pub(super) fn read_key_file(path: &Path) -> Result<String> {
    use std::io::Read;
    const LIMIT: u64 = 1024 * 1024;
    let file = client::open_waiting_for_nobody(path)?;
    if !file.metadata()?.is_file() {
        bail!("it is no regular file");
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        bail!("it is larger than 1 MiB");
    }
    String::from_utf8(bytes).map_err(|_| crate::error::Error::msg("it is no text file"))
}

/// Reads one line from `input` without its line end.
pub(super) fn read_line(input: &mut dyn BufRead) -> Result<String> {
    let mut line = String::new();
    input.read_line(&mut line).context("read the answer")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Reads a passphrase from the terminal with the echo off where `stty`
/// can turn it off (Unix). A test build leaves the terminal alone.
pub(super) fn read_passphrase(input: &mut dyn BufRead, notices: &mut dyn Write) -> Result<String> {
    // A fixed path, so that no `stty` planted in `PATH` is run.
    let stty = ["/usr/bin/stty", "/bin/stty"]
        .into_iter()
        .find(|path| Path::new(path).is_file());
    let quiet = !cfg!(test)
        && stty.is_some_and(|stty| {
            std::process::Command::new(stty)
                .arg("-echo")
                .status()
                .is_ok_and(|s| s.success())
        });
    if !quiet {
        write!(notices, "(it will be shown as you type) ")
            .and_then(|()| notices.flush())
            .context("write the question")?;
    }
    let line = read_line(input);
    if let (true, Some(stty)) = (quiet, stty) {
        let _ = std::process::Command::new(stty).arg("echo").status();
        let _ = writeln!(notices);
    }
    line
}

/// `body` with the private key of the file at `path` and a passphrase for
/// it: one in the runtime form around a passphrase scmuggler makes for an
/// unencrypted key, or around the one the user types for an encrypted key.
/// An error says what is wrong with the file or the passphrase and quotes
/// neither.
pub(super) fn key_from_file(
    path: &Path,
    keyed: client::Keyed,
    collection: &str,
    container: &str,
    body: &Value,
    input: &mut dyn BufRead,
    notices: &mut dyn Write,
) -> Result<Value> {
    let shown = printable(&path.display().to_string());
    let text = read_key_file(path).with_context(|| format!("cannot read {shown}"))?;
    let Some(key) = snapshot::key_block_in(&text) else {
        bail!("{shown} holds no PEM private key block");
    };
    if key.starts_with("-----BEGIN OPENSSH") {
        bail!("{shown} holds a key in the OpenSSH form; convert it to PEM (PKCS#8) first");
    }
    // The older PEM form says in a header that the key is encrypted.
    let encrypted =
        key.starts_with("-----BEGIN ENCRYPTED") || key.contains("Proc-Type: 4,ENCRYPTED");
    let passphrase = match encrypted {
        false => snapshot::key_passphrase(&crate::export::random_bytes()?),
        true => {
            write!(notices, "Passphrase of the key in {shown}: ")
                .and_then(|()| notices.flush())
                .context("write the question")?;
            let typed = read_passphrase(input, notices)?;
            if typed.is_empty() || typed.len() > 31 {
                bail!(
                    "the API takes a passphrase of 1 to 31 bytes; encrypt the key under such \
                     a passphrase, or give it unencrypted"
                );
            }
            typed
        }
    };
    let mut with_key = body.clone();
    if let Some(fields) = with_key.as_object_mut() {
        fields.insert(keyed.key.to_string(), Value::from(key));
        fields.insert(
            keyed.passphrase.to_string(),
            Value::from(snapshot::supplied(&passphrase)),
        );
    }
    // What the client would refuse must not reach a printed plan.
    let refused = client::collection_named(collection)
        .and_then(|(_, c)| client::write_refusal_in(c, container_of(container), &with_key));
    if refused.is_some() {
        bail!("the key in {shown} cannot be sent: it is no complete PEM private key of at most 64 KiB");
    }
    Ok(with_key)
}

/// Asks for the training files of each object the tenant lacks and the
/// snapshot gives no file for (`scope::Upload::training`), in order, and
/// puts the paths next to the values of the file of missing secrets. An
/// empty answer leaves the object out, with a note in the plan.
pub(super) fn ask_for_training_files(
    snap: &Snapshot,
    live: &Snapshot,
    input: &mut dyn BufRead,
    values: &mut BTreeMap<String, String>,
    notices: &mut dyn Write,
) -> Result<()> {
    for api in scope::TENANT_APIS {
        for c in api.collections {
            let Some(parts_of) = c.request.upload.and_then(|u| u.training) else {
                continue;
            };
            let (Some(wanted), Some(held)) =
                (snap.tenant_listing(api, c)?, live.tenant_listing(api, c)?)
            else {
                continue;
            };
            let held: BTreeSet<String> = held.iter().filter_map(|v| c.key_of(v)).collect();
            for object in &wanted {
                let Some(name) = c.key_of(object).filter(|n| !held.contains(n)) else {
                    continue;
                };
                if c.is_locked(object) {
                    continue;
                }
                for part in parts_of(object) {
                    let place = format!(
                        "tenant {}/{}/{name}/{}.{part}",
                        api.name,
                        c.name,
                        scope::TRAINING
                    );
                    if values.get(&place).is_some_and(|v| !v.trim().is_empty()) {
                        continue;
                    }
                    loop {
                        write!(
                            notices,
                            "Path of the training file ({part}) of {} {} (empty to leave it out): ",
                            c.noun,
                            printable(&name)
                        )
                        .and_then(|()| notices.flush())
                        .context("write the question")?;
                        let answer = read_line(input)?;
                        let typed = answer.trim().trim_matches(['"', '\'']);
                        if typed.is_empty() {
                            break;
                        }
                        let path = typed_path(typed).display().to_string();
                        match client::training_file(&path) {
                            Ok(file) => {
                                values.insert(place, file.path);
                                break;
                            }
                            Err(why) => writeln!(notices, "{why}").context("write the answer")?,
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Asks for each file an object of the snapshot names by an id of the
/// tenant it came from (`scope::Asset`), where the tenant has no file in
/// that place and the file of missing secrets gives none, and puts the
/// paths next to its values. An empty answer leaves the object out, with a
/// note in the plan.
pub(super) fn ask_for_uploaded_files(
    snap: &Snapshot,
    live: &Snapshot,
    input: &mut dyn BufRead,
    values: &mut BTreeMap<String, String>,
    notices: &mut dyn Write,
) -> Result<()> {
    for api in scope::TENANT_APIS {
        for c in api
            .collections
            .iter()
            .filter(|c| !c.request.assets.is_empty())
        {
            let (Some(wanted), Some(held)) =
                (snap.tenant_listing(api, c)?, live.tenant_listing(api, c)?)
            else {
                continue;
            };
            let held: BTreeMap<String, &Value> = held
                .iter()
                .filter_map(|v| Some((c.key_of(v)?, v)))
                .collect();
            for object in &wanted {
                let Some(name) = c.key_of(object) else {
                    continue;
                };
                // A rule that names other things by an id of its tenant is
                // not written, with or without its files.
                if c.is_locked(object)
                    || c.holds_ids(&c.without_assets(object))
                    || c.holds_no_id_at_a_file(object)
                {
                    continue;
                }
                // The object every tenant has one of (a baseline rule) is
                // the tenant's, under the name it has there.
                let standing = held.iter().find(|(_, v)| c.stands(v));
                let name = match (c.stands(object), standing) {
                    (true, Some((theirs, _))) => theirs.clone(),
                    // The tenant has none to change, and none is created.
                    (true, None) => continue,
                    (false, _) => name,
                };
                let theirs: BTreeSet<String> = held
                    .get(&name)
                    .map(|v| c.assets_of(v))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(at, ..)| at)
                    .collect();
                for (at, asset, _) in c.assets_of(object) {
                    if asset.path.is_empty() {
                        continue;
                    }
                    let place = format!(
                        "tenant {}/{}/{name}/{}.{at}",
                        api.name,
                        c.name,
                        scope::UPLOADED
                    );
                    // Two files of one kind in a rule are told apart by
                    // the member of the list each belongs to.
                    let member = match at.contains('[') {
                        true => format!(", at {}", printable(&at)),
                        false => String::new(),
                    };
                    let readable = |v: &String| client::training_file(v.trim()).is_ok();
                    let given = values.get(&place).is_some_and(readable);
                    if given || theirs.contains(&at) {
                        continue;
                    }
                    loop {
                        write!(
                            notices,
                            "Path of the {} of {} {}{member} (empty to leave it out): ",
                            asset.what,
                            c.noun,
                            printable(&name)
                        )
                        .and_then(|()| notices.flush())
                        .context("write the question")?;
                        let answer = read_line(input)?;
                        let typed = answer.trim().trim_matches(['"', '\'']);
                        if typed.is_empty() {
                            break;
                        }
                        let path = typed_path(typed).display().to_string();
                        match client::training_file(&path) {
                            Ok(file) => {
                                values.insert(place, file.path);
                                break;
                            }
                            Err(why) => writeln!(notices, "{why}").context("write the answer")?,
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// What stands in a planned body for a file that is left out, until the
/// key that holds it is taken away.
pub(super) const NO_FILE: &str = "\u{0}no file";

/// Takes the keys that name a file and hold `null` out of `v`: the files
/// the planner left out. A body is built from an object as a listing gave
/// it, where a key without a file is not there.
pub(super) fn without_null_files(v: &mut Value, c: &scope::TenantCollection) {
    match v {
        Value::Object(fields) => {
            fields.retain(|key, child| {
                !(matches!(child, Value::Null) && c.request.assets.iter().any(|a| a.key == key))
            });
            fields
                .values_mut()
                .for_each(|child| without_null_files(child, c));
        }
        Value::Array(members) => members.iter_mut().for_each(|m| without_null_files(m, c)),
        _ => {}
    }
}

/// A path as someone types it, with `~/` for the home directory.
pub(super) fn typed_path(typed: &str) -> std::path::PathBuf {
    match (typed.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => Path::new(&home).join(rest),
        _ => std::path::PathBuf::from(typed),
    }
}

/// Puts the private key of a file into each certificate the plan creates
/// without one and that the snapshot uses with its key, in plan order,
/// from the file the user names when asked at a terminal. The export of
/// the API never holds the key of a CA certificate (seen live), and a
/// converted Panorama config holds none at all. An unencrypted key is sent
/// under a passphrase scmuggler makes; for an encrypted one the user gives
/// the passphrase. Without a terminal nothing is asked. Returns how many
/// certificates got a key.
pub(super) fn supply_keys<'x>(
    plan: &mut Plan,
    snap: &Snapshot,
    asked: Option<&mut (dyn BufRead + 'x)>,
    notices: &mut dyn Write,
) -> Result<usize> {
    let Some(input) = asked else {
        return Ok(0);
    };
    let keyed = |at: &Target| match at.tenant {
        Some(_) => None,
        None => client::collection_named(at.collection).and_then(|(_, c)| c.secret.keyed),
    };
    let bare: Vec<usize> = plan
        .ops
        .iter()
        .enumerate()
        .filter_map(|(i, op)| match op {
            Op::Create { at, body } | Op::Update { at, body, .. } => keyed(at)
                .filter(|k| !body.get(k.key).is_some_and(|k| k.as_str().is_some()))
                .map(|_| i),
            _ => None,
        })
        .collect();
    if bare.is_empty() {
        return Ok(0);
    }
    let used = names_used_with_key(snap)?;
    let mut supplied = 0;
    for i in bare {
        let (Op::Create { at, .. } | Op::Update { at, .. }) = &plan.ops[i] else {
            continue;
        };
        let Some(keyed) = keyed(at) else { continue };
        if !used.contains(&at.name) {
            continue;
        }
        let label = target_label(at);
        let (collection, container) = (at.collection, at.folder.clone());
        let mut first = true;
        // Asked again after a path or passphrase that does not work, so
        // that a typing mistake does not cost the read of the tenant.
        let with_key = loop {
            let question = match first {
                true => format!(
                    "{label} is used with its private key, and the snapshot holds no key for \
                     it. Path of a PEM file with the key (empty to write it without a key): "
                ),
                false => "Path of a PEM file with the key (empty to go on without): ".to_string(),
            };
            first = false;
            write!(notices, "{question}")
                .and_then(|()| notices.flush())
                .context("write the question")?;
            let answer = read_line(input)?;
            let typed = answer.trim().trim_matches(['"', '\'']);
            if typed.is_empty() {
                break None;
            }
            let path = typed_path(typed);
            let (Op::Create { body, .. } | Op::Update { body, .. }) = &plan.ops[i] else {
                break None;
            };
            match key_from_file(&path, keyed, collection, &container, body, input, notices) {
                Ok(with_key) => break Some(with_key),
                Err(why) => writeln!(notices, "{why:#}").context("write the answer")?,
            }
        };
        if let (Some(with_key), Op::Create { body, .. } | Op::Update { body, .. }) =
            (with_key, &mut plan.ops[i])
        {
            *body = with_key;
            supplied += 1;
        }
    }
    Ok(supplied)
}

/// The plan made again now that `plan` holds private keys from files: the
/// certificates with such a key are recorded in `given`, so `replan`
/// leaves in what uses them, and the bodies with the keys go into the new
/// plan. Without this what uses such a certificate waited for a second
/// run.
pub(super) fn with_keys_given(
    plan: Plan,
    given: &diff::MissingSecrets,
    replan: impl FnOnce() -> Result<Plan>,
) -> Result<Plan> {
    let mut bodies: BTreeMap<ObjectAt, Value> = BTreeMap::new();
    for op in plan.ops {
        let (Op::Create { at, body } | Op::Update { at, body, .. }) = op else {
            continue;
        };
        let keyed = match at.tenant {
            Some(_) => None,
            None => client::collection_named(at.collection).and_then(|(_, c)| c.secret.keyed),
        };
        let from_file = keyed.is_some_and(|k| {
            body.get(k.passphrase)
                .is_some_and(|v| snapshot::supplied_text(v).is_some())
        });
        if from_file {
            given.key_from_file(&at.folder, &at.name);
            bodies.insert(ObjectAt::of(&at), body);
        }
    }
    let mut plan = replan()?;
    for op in &mut plan.ops {
        let (Op::Create { at, body } | Op::Update { at, body, .. }) = op else {
            continue;
        };
        if let Some(with_key) = bodies.remove(ObjectAtRef::of(at).key()) {
            *body = with_key;
        }
    }
    if !bodies.is_empty() {
        bail!(
            "the plan changed after the key files were read: {} certificate(s) with a key from \
             a file are no longer written; nothing was sent to the tenant",
            bodies.len()
        );
    }
    Ok(plan)
}

/// The objects with private keys that a plan creates or updates, by
/// collection, container, and name.
pub(super) type KeyedWrites = BTreeSet<(&'static str, String, String)>;

/// The question `note_keys` asks about the plan as it is at that moment:
/// with these keys and these writes, will the issuer of the certificate
/// `body`, written to the target, be absent from the tenant?
pub(super) type IssuerAbsent<'a> =
    dyn Fn(&BTreeSet<(String, String)>, &KeyedWrites, &Target, &Value) -> bool + 'a;

/// What `issuer_absent` asks about a plan.
pub(super) struct Arrivals<'a> {
    /// The tenant and the snapshot.
    pub(super) sides: (&'a Snapshot, &'a Snapshot),
    /// True when the plan creates or updates the certificate of that
    /// container and name.
    pub(super) written: &'a dyn Fn(&str, &str) -> bool,
    /// The certificates that get a private key with the plan, by
    /// container and name.
    pub(super) keys: &'a BTreeSet<(String, String)>,
}

/// True for a CA certificate. The API never gives out the key of a CA,
/// so nothing says whether the tenant holds one for it, and a value this
/// version does not know counts as a CA.
pub(super) fn is_ca(v: &Value) -> bool {
    match v.get("ca") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(word)) => !word.trim().eq_ignore_ascii_case("false") && !word.is_empty(),
        Some(_) => true,
    }
}

/// The container that defines the object `v` of a listing of `folder`:
/// its snippet, its folder, or the listed folder.
pub(super) fn defined_in(v: &Value, folder: &str) -> String {
    let text = |key: &str| v.get(key).and_then(Value::as_str);
    match text("snippet") {
        Some(snippet) => snippet_key(snippet),
        None => text("folder").unwrap_or(folder).to_string(),
    }
}

/// What the tenant lists of `collection` for `folder`, or, for a folder
/// it does not have yet, for the first folder above it that it lists (by
/// the parents the snapshot defines): what that folder lists is in the
/// line of the new folder once the plan made it.
fn listed_in_line(
    (live, snap): (&Snapshot, &Snapshot),
    folder: &str,
    collection: &str,
) -> Result<Option<SharedItems>> {
    if let Some(items) = listing_of(live, folder, collection)? {
        return Ok(Some(items));
    }
    if snippet_of(folder).is_some() {
        return Ok(None);
    }
    let parents = snap.defined_parents()?;
    let mut at = folder;
    for _ in 0..parents.len() {
        let Some(parent) = parents.get(at) else { break };
        if let Some(items) = listing_of(live, parent, collection)? {
            return Ok(Some(items));
        }
        at = parent;
    }
    Ok(None)
}

/// True when the certificate `cert`, written to `folder`, was issued by a
/// CA that the tenant will not list there after the plan. The API then
/// keeps the certificate and drops its private key without a word (seen
/// live on 2026-12-29: the same certificate and key were stored with the
/// key once a CA of the issuer's subject was in the folder, also one with
/// another key, so the API goes by the name). A certificate that names
/// no issuer, or itself, is never judged.
pub(super) fn issuer_absent(cert: &Value, place: (&str, &str), plan: &Arrivals) -> Result<bool> {
    issuer_absent_in(cert, place, plan, &mut Vec::new())
}

/// `issuer_absent` with the CAs whose own issuer is being asked about, so
/// that certificates that issued each other end the question.
fn issuer_absent_in(
    cert: &Value,
    (collection, folder): (&str, &str),
    plan: &Arrivals,
    asked: &mut Vec<(String, String)>,
) -> Result<bool> {
    let (live, snap) = plan.sides;
    let Some(keyed) = client::collection_named(collection).and_then(|(_, c)| c.secret.keyed) else {
        return Ok(false);
    };
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(str::to_string);
    let Some(issuer) = text(cert, "issuer") else {
        return Ok(false);
    };
    if text(cert, "subject").as_deref() == Some(issuer.as_str()) {
        return Ok(false);
    }
    let issued_by = |v: &Value| text(v, "subject").as_deref() == Some(issuer.as_str());
    if let Some(theirs) = listed_in_line(plan.sides, folder, collection)? {
        if theirs.iter().any(issued_by) {
            return Ok(false);
        }
    }
    let Some(ours) = listing_of(snap, folder, collection)? else {
        return Ok(true);
    };
    for ca in ours.iter().filter(|v| issued_by(v)) {
        let (home, name) = (defined_in(ca, folder), text(ca, "name").unwrap_or_default());
        let written = (plan.written)(&home, &name);
        // What the tenant holds under the name where the CA is defined.
        // A home the tenant did not list (a folder the plan creates, or
        // one the import does not cover) holds nothing that is known.
        let theirs = listing_of(live, &home, collection)?;
        let held = theirs.as_ref().and_then(|items| {
            let same_place = |v: &&Value| {
                text(v, "name").as_deref() == Some(&name) && defined_in(v, &home) == home
            };
            items.iter().find(same_place)
        });
        // A CA the tenant lacks arrives when the plan creates it, and one
        // it holds with the same certificate stays. Another one under the
        // name is replaced only when the plan writes it with the key of
        // the snapshot or of a file, and only when its own issuer will be
        // in the tenant: the replacement of a certificate whose issuer is
        // absent is taken out of the plan (`note_keys`).
        let arrives = match held {
            None => written,
            Some(held) if held.get(keyed.public) == ca.get(keyed.public) => true,
            Some(_) => {
                let with_key = ca.get(keyed.key).is_some_and(snapshot::is_key_block);
                let at = (home.clone(), name.clone());
                let replaced = (with_key && written) || plan.keys.contains(&at);
                replaced && !asked.contains(&at) && {
                    asked.push(at);
                    let absent = issuer_absent_in(ca, (collection, &home), plan, asked)?;
                    asked.pop();
                    !absent
                }
            }
        };
        if arrives {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The certificates a plan writes with a private key, by container and
/// name: the key of the snapshot, or one a file gave in this run.
pub(super) fn keys_in_plan(plan: &Plan) -> BTreeSet<(String, String)> {
    plan.ops
        .iter()
        .filter_map(|op| match op {
            Op::Create { at, body } | Op::Update { at, body, .. } if at.tenant.is_none() => {
                let keyed = client::collection_named(at.collection)?.1.secret.keyed?;
                body.get(keyed.key)
                    .and_then(Value::as_str)
                    .map(|_| (at.folder.clone(), at.name.clone()))
            }
            _ => None,
        })
        .collect()
}

/// The objects with private keys that a plan creates or updates, by
/// collection, container, and name.
pub(super) fn keyed_writes(plan: &Plan) -> KeyedWrites {
    plan.ops
        .iter()
        .filter_map(|op| match op {
            Op::Create { at, .. } | Op::Update { at, .. } if at.tenant.is_none() => {
                client::collection_named(at.collection)?.1.secret.keyed?;
                Some((at.collection, at.folder.clone(), at.name.clone()))
            }
            _ => None,
        })
        .collect()
}

/// Puts the create or replacement of a CA certificate in front of the
/// first certificate of the plan that it issued. The API drops the
/// private key of a certificate whose issuing CA it does not hold yet
/// (seen live), and
/// certificates are otherwise written in the order of their names. A
/// certificate names nothing, so its create can move up freely.
fn issuers_first(plan: &mut Plan) {
    let keyed = |at: &Target| match at.tenant {
        Some(_) => false,
        None => {
            client::collection_named(at.collection).is_some_and(|(_, c)| c.secret.keyed.is_some())
        }
    };
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(str::to_string);
    // Two certificates that issued each other would trade places for
    // ever, so the moves are counted.
    let (mut i, mut moves) = (0, plan.ops.len());
    while i < plan.ops.len() {
        let issuer = match &plan.ops[i] {
            Op::Create { at, body } | Op::Update { at, body, .. } if keyed(at) => {
                text(body, "issuer").filter(|dn| text(body, "subject").as_ref() != Some(dn))
            }
            _ => None,
        };
        let later = issuer.and_then(|dn| {
            plan.ops[i + 1..].iter().position(|op| match op {
                Op::Create { at, body } | Op::Update { at, body, .. } => {
                    keyed(at) && text(body, "subject").as_ref() == Some(&dn)
                }
                _ => false,
            })
        });
        match later {
            // The moved CA is looked at next, for a CA above it.
            Some(offset) if moves > 0 => {
                moves -= 1;
                let ca = plan.ops.remove(i + 1 + offset);
                plan.ops.insert(i, ca);
            }
            _ => i += 1,
        }
    }
}

/// Says in the plan which objects of a collection with private keys
/// (certificates) are created without one, because the snapshot holds
/// none for them, and how many are deleted with their key. A snapshot
/// cannot tell an object without a key from one whose key it never got
/// (an export that kept no secrets, a key the API refused, a converted
/// Panorama config), and a created object is never updated.
/// It also takes out the replacement of a certificate that the tenant
/// would keep without its key (`issuer_absent`), and writes a CA before
/// what it issued.
pub(super) fn note_keys(plan: &mut Plan, issuer_absent: &IssuerAbsent) {
    issuers_first(plan);
    let keyed = |at: &Target| match at.tenant {
        Some(_) => None,
        None => client::collection_named(at.collection).and_then(|(_, c)| c.secret.keyed),
    };
    let text = |v: Option<&Value>| v.is_some_and(|v| v.as_str().is_some());
    let (mut held, mut held_cas, mut unissued) = (Vec::new(), Vec::new(), Vec::new());
    // Taking an update out changes what arrives with the plan: a leaf
    // whose CA is not replaced after all loses its issuer. So the plan is
    // judged again after every round, until nothing more goes.
    loop {
        let (keys, writes) = (keys_in_plan(plan), keyed_writes(plan));
        let before = plan.ops.len();
        plan.ops.retain(|op| {
            let Op::Update {
                at, before, body, ..
            } = op
            else {
                return true;
            };
            let Some(k) = keyed(at) else { return true };
            // The tenant holds this certificate with its key and would
            // get another one, which that key does not fit: whatever
            // uses the key would break.
            let other = before.get(k.public) != body.get(k.public) && !text(body.get(k.key));
            if other && text(before.get(k.key)) {
                held.push(target_label(at));
                return false;
            }
            // A tenant makes its own CA certificates (forward trust,
            // cookies), each with a key only the tenant has, and an
            // import under the name keeps that key (seen live): another
            // CA certificate without its key would not fit it.
            if other && (is_ca(before) || is_ca(body)) {
                held_cas.push(target_label(at));
                return false;
            }
            // The tenant would keep the certificate and drop the key
            // (seen live), so the update could never settle, and a key
            // the tenant holds for its own certificate would be gone.
            if text(body.get(k.key)) && issuer_absent(&keys, &writes, at, body) {
                unissued.push(target_label(at));
                return false;
            }
            true
        });
        if plan.ops.len() == before {
            break;
        }
    }
    let (keys, writes) = (keys_in_plan(plan), keyed_writes(plan));
    let issuer_absent = |at: &Target, body: &Value| issuer_absent(&keys, &writes, at, body);
    for label in unissued {
        plan.notes.push(format!(
            "{label}: the snapshot's certificate was issued by a CA that the tenant will not \
             hold after this plan, and the API drops the private key of such a certificate \
             without a word, so the tenant keeps the certificate it has. Import the issuing CA \
             first (with its key where it signs) and run the import again; not planned"
        ));
    }
    for label in held {
        plan.notes.push(format!(
            "{label}: the snapshot holds another certificate without its private key, and the \
             tenant's has one, which would not fit; not planned (an apply at a terminal asks for \
             the key file of a certificate that is used with its key)"
        ));
    }
    for label in held_cas {
        plan.notes.push(format!(
            "{label}: the snapshot holds another CA certificate under this name and no private \
             key for it (the API never gives out the key of a CA). A tenant makes its own CA \
             certificates, and a key it holds for this one would not fit the other, so the \
             tenant keeps its certificate and what trusted the other CA has to trust this one. \
             To replace it all the same, import the CA in SCM, with its key where it signs; \
             not planned"
        ));
    }
    let (mut bare, mut renewed, mut replaced, mut deleted) =
        (Vec::new(), Vec::new(), Vec::new(), 0);
    let dropped: Vec<String> = plan
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::Create { at, body }
                if keyed(at).is_some_and(|k| text(body.get(k.key))) && issuer_absent(at, body) =>
            {
                Some(printable(&at.name))
            }
            _ => None,
        })
        .collect();
    if !dropped.is_empty() {
        let more = dropped.len().saturating_sub(5);
        let mut names = dropped[..dropped.len().min(5)].join(", ");
        if more > 0 {
            names.push_str(&format!(", and {more} more"));
        }
        plan.info.push(format!(
            "{} certificate(s) are created without their private key although the snapshot \
             holds it, because the CA that issued them will not be in the tenant and the API \
             drops the key of such a certificate ({names}); import the issuing CA and run the \
             import again to add the key",
            dropped.len()
        ));
    }
    for op in &plan.ops {
        match op {
            Op::Create { at, body } => {
                if keyed(at).is_some_and(|k| body.get(k.key).is_none()) {
                    bare.push(printable(&at.name));
                }
            }
            Op::Update {
                at, before, body, ..
            } => {
                let without = |k: client::Keyed| {
                    !body.get(k.key).is_some_and(|k| k.as_str().is_some())
                        && before.get(k.public) != body.get(k.public)
                };
                let Some(k) = keyed(at) else { continue };
                if before.get(k.public) != body.get(k.public) {
                    replaced.push(target_label(at));
                }
                if without(k) {
                    renewed.push(printable(&at.name));
                }
            }
            Op::Delete { at, .. } if keyed(at).is_some() => deleted += 1,
            _ => {}
        }
    }
    if !bare.is_empty() {
        let more = bare.len().saturating_sub(5);
        let mut names = bare[..bare.len().min(5)].join(", ");
        if more > 0 {
            names.push_str(&format!(", and {more} more"));
        }
        plan.info.push(format!(
            "{} certificate(s) are created without a private key, because the snapshot holds \
             none for them ({names}); the API never gives out the key of a CA certificate. \
             An apply from a snapshot at a terminal asks for the key file of each one that \
             something uses with its key, also with --yes; a run without a terminal cannot \
             ask and creates them without their keys. A later import that has the key adds it",
            bare.len()
        ));
    }
    if !replaced.is_empty() {
        plan.info.push(format!(
            "{} certificate(s) are replaced by another certificate under the same name, and \
             everything that names one uses the new certificate from then on: {}",
            replaced.len(),
            replaced.join(", ")
        ));
    }
    if !renewed.is_empty() {
        plan.info.push(format!(
            "{} certificate(s) are replaced by another certificate, and the snapshot holds no \
             private key for them ({}); a key the tenant holds for one (a CA's cannot be read) \
             does not fit the new certificate",
            renewed.len(),
            renewed[..renewed.len().min(5)].join(", ")
        ));
    }
    if deleted > 0 {
        plan.info.push(format!(
            "{deleted} certificate(s) are deleted, and a private key goes with its certificate"
        ));
    }
}
