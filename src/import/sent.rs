//! The record of the secrets of `missing-secrets.yaml` that imports sent:
//! `sent-secrets.yaml` in the snapshot directory maps `<tsg id> <place>`
//! to a keyed digest of the value that was sent last. A tenant never
//! gives such a secret back, so the record is what tells a value the user
//! corrected in the file from the one the tenant already has. The file
//! holds no secret, and without the tenant's client secret a digest
//! cannot be checked against a guess.

use super::*;

/// The secrets of the file of missing secrets that the operations of a
/// plan carry, for the record that is written once they were applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SentSecrets {
    /// The record file, or empty when the snapshot has no directory.
    pub file: String,
    /// For each such secret the index of its operation in `Plan::ops`,
    /// its entry in the record (`<tsg id> <place>`), and the digest of
    /// the value.
    pub entries: Vec<(usize, String, String)>,
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The entries of a record file, for every tenant. No file is no entry.
/// An error names the file and never quotes it.
fn read_record(path: &Path) -> Result<BTreeMap<String, String>> {
    let shown = printable(&path.display().to_string());
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e).with_context(|| format!("read {shown}")),
    };
    if !meta.is_file() || meta.len() > (1 << 20) {
        bail!("{shown} is no regular file of at most 1 MiB");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            bail!(
                "{shown} says which secrets were sent to a tenant and can be read or written \
                 by others; run `chmod 600` on it"
            );
        }
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("read {shown}"))?;
    if text.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let parsed = yaml::parse(&text).with_context(|| format!("parse {shown}"))?;
    let Some(fields) = parsed.as_object() else {
        bail!("{shown} is no mapping of places to digests");
    };
    let mut entries = BTreeMap::new();
    for (entry, digest) in fields.iter() {
        match digest.as_str().filter(|d| is_digest(d)) {
            Some(digest) => entries.insert(entry.clone(), digest.to_string()),
            None => bail!("{shown} holds a value that is no digest; remove the file"),
        };
    }
    Ok(entries)
}

/// What earlier imports of the snapshot `snap` sent to the tenant
/// `tsg_id` for the places of the file of missing secrets, or `None` for
/// a snapshot without a directory, which has nowhere to record it.
pub(super) fn read_sent(
    snap: &Snapshot,
    tsg_id: &str,
    key: [u8; 32],
) -> Result<Option<diff::SentBefore>> {
    let Some(dir) = snap.dir() else {
        return Ok(None);
    };
    let mut sent = diff::SentBefore {
        key,
        tsg_id: tsg_id.to_string(),
        digests: BTreeMap::new(),
    };
    let prefix = sent.entry("");
    for (entry, digest) in read_record(&dir.join(snapshot::SENT_SECRETS_FILE))? {
        if let Some(place) = entry.strip_prefix(&prefix) {
            sent.digests.insert(place.to_string(), digest);
        }
    }
    Ok(Some(sent))
}

/// The secrets of the file of missing secrets that the creates and
/// updates of `plan` carry, with the digest of each: the places `given`
/// filled for the objects those operations write.
pub(super) fn secrets_to_record(
    plan: &Plan,
    snap: &Snapshot,
    given: &diff::MissingSecrets,
) -> SentSecrets {
    let (Some(sent), Some(dir)) = (&given.sent, snap.dir()) else {
        return SentSecrets::default();
    };
    let filled = given.filled.lock().unwrap_or_else(|e| e.into_inner());
    let mut entries = Vec::new();
    for (index, op) in plan.ops.iter().enumerate() {
        if !matches!(
            op,
            Op::Create { .. } | Op::Update { .. } | Op::Complete { .. }
        ) {
            continue;
        }
        // A long name is cut in a plan line and whole in the label its
        // place was recorded with.
        let at = at_of(op);
        let whole = at.tenant.as_ref().map(|tenant| {
            format!(
                "{}/{}",
                diff::tenant_subject(tenant.api, Some(at.collection)),
                printable(&at.name)
            )
        });
        let labels = [Some(target_label(at)), whole];
        let Some(body) = op.body() else { continue };
        for (place, label) in filled.iter() {
            let of_this = labels.iter().flatten().any(|l| l == label);
            // Only a value the request carries: a write of some
            // collections leaves fields of the object out.
            let carried = |value: &&String| holds_text(body, &snapshot::plain(value));
            if let (true, Some(value)) = (of_this, given.values.get(place).filter(carried)) {
                entries.push((index, sent.entry(place), sent.digest(place, value)));
            }
        }
    }
    SentSecrets {
        file: dir.join(snapshot::SENT_SECRETS_FILE).display().to_string(),
        entries,
    }
}

/// True when `v` holds the string `text` anywhere.
fn holds_text(v: &Value, text: &str) -> bool {
    match v {
        Value::String(s) => s == text,
        Value::Array(members) => members.iter().any(|m| holds_text(m, text)),
        Value::Object(map) => map.values().any(|m| holds_text(m, text)),
        _ => false,
    }
}

/// Writes into the record file what the first `applied` operations of
/// `plan` sent. The entries of other places and tenants stay. Gives the
/// number of entries written.
pub(super) fn record_sent(plan: &Plan, applied: usize) -> Result<usize> {
    let sent = &plan.sent;
    let new: Vec<&(usize, String, String)> = sent
        .entries
        .iter()
        .filter(|(index, _, _)| *index < applied)
        .collect();
    if new.is_empty() || sent.file.is_empty() {
        return Ok(0);
    }
    let path = Path::new(&sent.file);
    let mut entries = read_record(path)?;
    for (_, entry, digest) in &new {
        entries.insert(entry.clone(), digest.clone());
    }
    let mut fields = crate::json::Map::new();
    for (entry, digest) in entries {
        fields.insert(entry, Value::from(digest.as_str()));
    }
    let shown = printable(&path.display().to_string());
    write_private(path, &yaml::emit(&Value::Object(fields)))
        .with_context(|| format!("write {shown}"))?;
    Ok(new.len())
}

/// Says in the plan which updates only replace a secret, and how many
/// secrets of the file the plan sends in all.
pub(super) fn note_sent_secrets(plan: &mut Plan) {
    let replaced = plan
        .notes
        .iter()
        .filter(|n| n.contains(REPLACES_A_SECRET))
        .count();
    if replaced > 0 {
        plan.info.push(format!(
            "{replaced} update(s) only replace a secret of the tenant with the value in {} of \
             the snapshot, because that value is not the one scmuggler sent to this tenant \
             last (each has a `?` note); the tenant does not give such a secret out, so \
             nothing shows whether it differs",
            snapshot::MISSING_SECRETS_FILE
        ));
    }
    if !plan.sent.entries.is_empty() {
        plan.info.push(format!(
            "an apply records in {} of the snapshot that the secrets from {} were sent (a \
             digest of each, which is no secret), so that a later import sends one again \
             only when its value in the file changed",
            snapshot::SENT_SECRETS_FILE,
            snapshot::MISSING_SECRETS_FILE
        ));
    }
}

/// The words of the note of an update that only replaces a secret.
pub(super) const REPLACES_A_SECRET: &str = "the update replaces a secret of the tenant";
