//! The record of the secrets of `missing-secrets.yaml` that imports sent:
//! `sent-secrets.yaml` in the snapshot directory maps `<tsg id> <place>`
//! to a keyed digest of the value that was sent or noted last. A tenant
//! never gives such a secret back, so the record is what tells a value
//! the user changed in the file from the one that was there before. The
//! file holds no secret, and without the tenant's client secret a digest
//! cannot be checked against a guess.
//!
//! A value of the file goes to an object the tenant already has, when
//! nothing else of the object differs, only when the record holds a
//! digest for its place and the value is another one. A place without a
//! digest gets one of the present value and nothing is sent, because the
//! secret may have been changed in the product since the file was
//! written.

use super::*;
use std::path::PathBuf;

/// The secrets of the file of missing secrets that the operations of a
/// plan carry, for the record that is written once they were applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SentSecrets {
    /// The record file as an absolute path, or empty when the snapshot
    /// has no directory.
    pub file: String,
    /// For each such secret the index of its operation in `Plan::ops`,
    /// its entry in the record (`<tsg id> <place>`), and the digest of
    /// the value.
    pub entries: Vec<(usize, String, String)>,
}

/// True for the text of a digest of the record: 64 hex digits.
pub(crate) fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The words of the note of an update that only replaces a secret.
pub(super) const REPLACES_A_SECRET: &str = "the update replaces a secret of the tenant";

/// The note of an update that only replaces a secret of the object
/// `label`.
fn replaces_note(label: &str) -> String {
    format!(
        "{label}: {REPLACES_A_SECRET}, which does not give it out, with the value in {} of \
         the snapshot, because that value differs from the one recorded for this tenant; \
         nothing else of the object differs (the update stays planned)",
        snapshot::MISSING_SECRETS_FILE
    )
}

/// Why an object that differs at most in a secret the tenant keeps to
/// itself gets no update.
pub(crate) enum Unsent {
    /// The file gives the value that is recorded for the tenant.
    Settled,
    /// Nothing was recorded, so this run notes the file's value.
    Noted,
    /// The file gives no value for every secret of the object, or
    /// nothing records what was sent.
    NoValue,
}

/// The note of an object that differs at most in a secret the tenant
/// does not give out and gets no update.
pub(crate) fn unsent_note(label: &str, why: Unsent) -> String {
    let file = snapshot::MISSING_SECRETS_FILE;
    let then = match why {
        Unsent::Settled => format!(
            "its value in {file} is the one recorded for this tenant; change that value \
             and the next import sends it"
        ),
        Unsent::Noted => format!(
            "nothing was recorded for it, so this run noted the value {file} gives and did \
             not touch the tenant's secret, which may have been changed in the product; a \
             later change of the value in {file} is sent, and if the tenant's secret is \
             wrong now, set it in the product"
        ),
        Unsent::NoValue => "to change the secret, set it in the product".to_string(),
    };
    format!(
        "{label}: differs at most in a secret the tenant does not give out, so whether the \
         secret changed cannot be seen; not planned ({then})"
    )
}

/// What a record file holds.
enum Record {
    /// The entries of every tenant. No file is no entry.
    Entries(BTreeMap<String, String>),
    /// The file is not one to go by, and why.
    Distrusted(&'static str),
}

/// Reads a record file through one handle. A file that others can only
/// read is taken: it holds no secret. An error names the file and never
/// quotes it.
fn read_record(path: &Path) -> Result<Record> {
    use std::io::Read;
    const LIMIT: u64 = 1 << 20;
    let shown = printable(&path.display().to_string());
    let listed = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Record::Entries(BTreeMap::new()))
        }
        Err(e) => return Err(e).with_context(|| format!("read {shown}")),
    };
    if !listed.is_file() {
        return Ok(Record::Distrusted("is a link or no regular file"));
    }
    let Ok(file) = client::open_waiting_for_nobody(path) else {
        return Ok(Record::Distrusted("cannot be opened"));
    };
    let meta = file.metadata().with_context(|| format!("read {shown}"))?;
    if !meta.is_file() {
        return Ok(Record::Distrusted("is a link or no regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // What was opened must be what was listed, so a link put there in
        // between is not read.
        if (meta.dev(), meta.ino()) != (listed.dev(), listed.ino()) {
            return Ok(Record::Distrusted("is a link or no regular file"));
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return Ok(Record::Distrusted("can be written by group or others"));
        }
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {shown}"))?;
    if bytes.len() as u64 > LIMIT {
        bail!("{shown} is no regular file of at most 1 MiB");
    }
    let Ok(text) = String::from_utf8(bytes) else {
        bail!("{shown} is no mapping of places to digests");
    };
    if text.trim().is_empty() {
        return Ok(Record::Entries(BTreeMap::new()));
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
    Ok(Record::Entries(entries))
}

/// The record of one tenant as an import reads it.
pub(super) struct SentRead {
    /// What is recorded, or `None` when nothing can be: a snapshot
    /// without a directory, or a record that is not trusted.
    pub sent: Option<diff::SentBefore>,
    /// True when the record holds entries of this tenant that were not
    /// made with the present key: they count as not recorded.
    pub restarted: bool,
    /// Why the record file is not used, as a warning says it.
    pub distrusted: Option<String>,
}

/// The file the record of `snap` is in, as an absolute path, so that a
/// saved plan writes it wherever it is applied from.
fn record_file(snap: &Snapshot) -> Option<PathBuf> {
    let dir = snap.dir()?;
    let dir = std::fs::canonicalize(dir)
        .or_else(|_| std::path::absolute(dir))
        .ok()?;
    Some(dir.join(snapshot::SENT_SECRETS_FILE))
}

/// What earlier imports of the snapshot `snap` recorded for the tenant
/// `tsg_id` and the places of the file of missing secrets.
pub(super) fn read_sent_saying(snap: &Snapshot, tsg_id: &str, key: [u8; 32]) -> Result<SentRead> {
    let mut read = SentRead {
        sent: None,
        restarted: false,
        distrusted: None,
    };
    let Some(path) = record_file(snap) else {
        return Ok(read);
    };
    let entries = match read_record(&path)? {
        Record::Entries(entries) => entries,
        Record::Distrusted(why) => {
            read.distrusted = Some(format!(
                "{} {why}, so it is not used and not written: no secret of {} is sent to an \
                 object the tenant already has only because its value changed, and nothing \
                 is recorded (remove the file, or make it a regular file that only you can \
                 write, to have a record again)",
                printable(&path.display().to_string()),
                snapshot::MISSING_SECRETS_FILE
            ));
            return Ok(read);
        }
    };
    let mut sent = diff::SentBefore {
        key,
        tsg_id: tsg_id.to_string(),
        digests: BTreeMap::new(),
    };
    let prefix = sent.entry("");
    let (check_entry, check) = sent.check();
    let mut checked = false;
    for (entry, digest) in entries {
        if entry == check_entry {
            checked = digest == check;
        } else if let Some(place) = entry.strip_prefix(&prefix) {
            sent.digests.insert(place.to_string(), digest);
        }
    }
    // Digests made under another key (a client secret that changed) say
    // nothing: every value would read as changed.
    if !checked && !sent.digests.is_empty() {
        sent.digests.clear();
        read.restarted = true;
    }
    read.sent = Some(sent);
    Ok(read)
}

/// `read_sent_saying` without what it has to say.
#[cfg(test)]
pub(super) fn read_sent(
    snap: &Snapshot,
    tsg_id: &str,
    key: [u8; 32],
) -> Result<Option<diff::SentBefore>> {
    Ok(read_sent_saying(snap, tsg_id, key)?.sent)
}

/// The secrets of the file of missing secrets that the creates and
/// updates of `plan` carry, with the digest of each: the places `given`
/// filled for the objects those operations write.
pub(super) fn secrets_to_record(
    plan: &Plan,
    snap: &Snapshot,
    given: &diff::MissingSecrets,
) -> SentSecrets {
    let (Some(sent), Some(file)) = (&given.sent, record_file(snap)) else {
        return SentSecrets::default();
    };
    let Some(file) = file.to_str() else {
        return SentSecrets::default();
    };
    let filled = given.filled.lock().unwrap_or_else(|e| e.into_inner());
    let mut by_label: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
    for (place, label) in filled.iter() {
        by_label.entry(label).or_default().push(place);
    }
    let mut entries = Vec::new();
    for (index, op) in plan.ops.iter().enumerate() {
        let (Op::Create { body, .. } | Op::Update { body, .. } | Op::Complete { body, .. }) = op
        else {
            continue;
        };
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
        let mut labels = vec![target_label(at)];
        labels.extend(whole.filter(|w| *w != labels[0]));
        let places: Vec<&String> = labels
            .iter()
            .filter_map(|l| by_label.get(l.as_str()))
            .flatten()
            .copied()
            .collect();
        if places.is_empty() {
            continue;
        }
        // Only a value the request carries: a write of some collections
        // leaves fields of the object out.
        let mut carried = BTreeSet::new();
        texts_of(body, &mut carried);
        for place in places {
            let value = given.values.get(place);
            let value = value.filter(|v| carried.contains(snapshot::plain(v).as_str()));
            if let Some(value) = value {
                entries.push((index, sent.entry(place), sent.digest(place, value)));
            }
        }
    }
    SentSecrets {
        file: file.to_string(),
        entries,
    }
}

/// Every string `v` holds anywhere.
fn texts_of<'v>(v: &'v Value, found: &mut BTreeSet<&'v str>) {
    match v {
        Value::String(s) => {
            found.insert(s);
        }
        Value::Array(members) => members.iter().for_each(|m| texts_of(m, found)),
        Value::Object(map) => map.values().for_each(|m| texts_of(m, found)),
        _ => {}
    }
}

/// Puts `new` entries of the tenant of `of` into the record file `path`.
/// The entries of other places and tenants stay; the entries of this
/// tenant that were made under another key go. Whatever mode the file
/// had, it is written with mode 600.
fn write_record(path: &Path, of: &diff::SentBefore, new: &[(&str, &str)]) -> Result<()> {
    let shown = printable(&path.display().to_string());
    let mut entries = match read_record(path)? {
        Record::Entries(entries) => entries,
        Record::Distrusted(why) => bail!("{shown} {why}"),
    };
    let (check_entry, check) = of.check();
    if entries.get(&check_entry) != Some(&check) {
        let prefix = of.entry("");
        entries.retain(|entry, _| !entry.starts_with(&prefix));
    }
    entries.insert(check_entry, check);
    for (entry, digest) in new {
        entries.insert(entry.to_string(), digest.to_string());
    }
    let mut fields = crate::json::Map::new();
    for (entry, digest) in entries {
        fields.insert(entry, Value::from(digest.as_str()));
    }
    write_private(path, &yaml::emit(&Value::Object(fields)))
        .with_context(|| format!("write {shown}"))
}

/// Writes into the record file what the first `applied` operations of
/// `plan` sent, under the digest key `key` of the tenant. Gives the
/// number of entries written.
pub(super) fn record_sent(plan: &Plan, applied: usize, key: [u8; 32]) -> Result<usize> {
    let sent = &plan.sent;
    let new: Vec<(&str, &str)> = sent
        .entries
        .iter()
        .filter(|(index, _, _)| *index < applied)
        .map(|(_, entry, digest)| (entry.as_str(), digest.as_str()))
        .collect();
    if new.is_empty() || sent.file.is_empty() {
        return Ok(0);
    }
    let of = diff::SentBefore {
        key,
        tsg_id: plan.target.1.clone(),
        digests: BTreeMap::new(),
    };
    write_record(Path::new(&sent.file), &of, &new)?;
    Ok(new.len())
}

/// Notes in the record the values the file gives for the places of
/// objects the tenant already has and for which nothing was recorded
/// (`MissingSecrets::baseline`). Nothing of them is sent. Gives the
/// number of entries written.
pub(super) fn record_baseline(snap: &Snapshot, given: &diff::MissingSecrets) -> Result<usize> {
    let (Some(sent), Some(file)) = (&given.sent, record_file(snap)) else {
        return Ok(0);
    };
    let baseline = given.baseline.lock().unwrap_or_else(|e| e.into_inner());
    let noted: Vec<(String, String)> = baseline
        .keys()
        .filter_map(|place| Some((place, given.values.get(place)?)))
        .filter(|(place, value)| sent.state(place, value) == diff::Sent::Never)
        .map(|(place, value)| (sent.entry(place), sent.digest(place, value)))
        .collect();
    if noted.is_empty() {
        return Ok(0);
    }
    let new: Vec<(&str, &str)> = noted
        .iter()
        .map(|(e, d)| (e.as_str(), d.as_str()))
        .collect();
    write_record(&file, sent, &new)?;
    Ok(new.len())
}

/// True for an update that only replaces a secret the tenant keeps to
/// itself: the body differs from what the tenant has in nothing else.
/// Such an update is planned only for a value of the file of missing
/// secrets that differs from the recorded one.
fn replaces_only_a_secret(op: &Op) -> bool {
    let Op::Update {
        at, before, body, ..
    } = op
    else {
        return false;
    };
    let paths = match &at.tenant {
        None => client::collection_named(at.collection).map(|(_, c)| c.secret.paths),
        Some(tenant) => scope::api(tenant.api)
            .and_then(|api| api.collection(at.collection))
            .map(|c| c.secret.paths),
    };
    let unseen = snapshot::Unseen::OnFirst;
    before != body
        && paths.is_some_and(|paths| {
            snapshot::differ_at_most_in_unseen_secrets(before, body, paths, unseen)
        })
}

/// The labels of the objects whose update only replaces a secret.
fn secret_only_updates(plan: &Plan) -> BTreeSet<String> {
    let only = plan.ops.iter().filter(|op| replaces_only_a_secret(op));
    only.map(|op| target_label(at_of(op))).collect()
}

/// Gives each update of the finished plan that only replaces a secret
/// its own `?` note. The note is written from the operations, so it
/// never speaks of an update a later check left out.
pub(super) fn note_replaced_secrets(plan: &mut Plan) {
    for label in secret_only_updates(plan) {
        plan.notes.push(replaces_note(&label));
    }
}

/// Says in the plan how many updates only replace a secret, and that an
/// apply records the secrets of the file it sends.
pub(super) fn note_sent_secrets(plan: &mut Plan) {
    let replaced = secret_only_updates(plan).len();
    if replaced > 0 {
        plan.info.push(format!(
            "{replaced} update(s) only replace a secret of the tenant with the value in {} of \
             the snapshot, because that value differs from the one recorded for this tenant \
             (each has a `?` note); the tenant does not give such a secret out, so nothing \
             shows what it holds now",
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
