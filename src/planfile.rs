//! A plan of `import` as a file (`import --plan-out`, `import --apply-plan`).
//!
//! The file holds what `import::execute_as` needs to send a plan and what
//! the renderers need to print it: the operations in order with their
//! bodies and the ids the tenant listed, the notes, and the ids of the
//! tenant-level objects. It holds tenant config (the bodies, with the
//! stored secrets a snapshot holds) and server ids, so it is written with
//! mode 600.
//!
//! A plan file is input that drives writes, and the rules of the planner
//! are not run again when it is applied. The file is therefore signed:
//! `mac` is HMAC-SHA256 over the plan under a key derived from the client
//! secret of the tenant (`ScmClient::plan_key`), so only a file that
//! scmuggler wrote with that tenant's credentials is accepted, unchanged.
//! Whoever holds that secret can write to the tenant anyway. The reader
//! also refuses a file of another scmuggler version, whose registries may
//! differ.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;

use crate::client;
use crate::error::{bail, Context, Result};
use crate::import::{Anchor, LeftOut, Op, Plan, Quiet, SentSecrets, Target, TenantAt, TenantIds};
use crate::json::{self, Map, Value};
use crate::scope;
use crate::sha256;
use crate::text::printable;

/// The version of the file format, under the key `scmuggler_plan`.
const FORMAT: u64 = 1;

/// A plan file larger than this is refused unread.
const MAX_BYTES: u64 = 256 * 1024 * 1024;

/// A plan older than this is refused: the tenant is not read again before a
/// saved plan is sent, so the plan must be recent.
pub const MAX_AGE_SECS: u64 = 24 * 60 * 60;

/// A plan with what the file records next to it.
#[derive(Debug)]
pub struct Saved {
    pub plan: Plan,
    /// When the plan was made, in seconds since the Unix epoch.
    pub planned_at: u64,
}

fn object(pairs: Vec<(&str, Value)>) -> Value {
    let mut map = Map::new();
    for (key, value) in pairs {
        map.insert(key.to_string(), value);
    }
    Value::Object(map)
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::from(s.as_str())).collect())
}

fn optional(value: &Option<String>) -> Value {
    match value {
        Some(s) => Value::from(s.as_str()),
        None => Value::Null,
    }
}

/// A body as the text of its JSON. A body is kept as text so that the file
/// nests no deeper than the plan itself, whatever the body holds, and a
/// body the API could list can always be read back.
fn text_value(body: &Value) -> Value {
    Value::from(json::to_string(body))
}

fn target_value(at: &Target) -> Value {
    let tenant = match &at.tenant {
        None => Value::Null,
        Some(t) => object(vec![
            ("api", Value::from(t.api)),
            (
                "revision",
                t.revision.map(Value::from).unwrap_or(Value::Null),
            ),
            ("within", optional(&t.within)),
        ]),
    };
    object(vec![
        ("collection", Value::from(at.collection)),
        ("folder", Value::from(at.folder.as_str())),
        ("name", Value::from(at.name.as_str())),
        ("tenant", tenant),
    ])
}

fn op_value(op: &Op) -> Value {
    match op {
        Op::Create { at, body } => object(vec![
            ("op", Value::from("create")),
            ("at", target_value(at)),
            ("body", text_value(body)),
        ]),
        Op::Update {
            at,
            id,
            before,
            body,
        } => object(vec![
            ("op", Value::from("update")),
            ("at", target_value(at)),
            ("id", Value::from(id.as_str())),
            ("before", text_value(before)),
            ("body", text_value(body)),
        ]),
        Op::Move { at, id, to } => {
            let to = match to {
                Anchor::Top => Value::Null,
                Anchor::After { name, id } => object(vec![
                    ("name", Value::from(name.as_str())),
                    ("id", optional(id)),
                ]),
            };
            object(vec![
                ("op", Value::from("move")),
                ("at", target_value(at)),
                ("id", optional(id)),
                ("after", to),
            ])
        }
        Op::Delete { at, id } => object(vec![
            ("op", Value::from("delete")),
            ("at", target_value(at)),
            ("id", Value::from(id.as_str())),
        ]),
        Op::Complete {
            at,
            left_out,
            before,
            body,
        } => {
            let left_out = left_out
                .iter()
                .map(|(field, names)| {
                    object(vec![
                        ("field", Value::from(*field)),
                        ("names", strings(names)),
                    ])
                })
                .collect();
            object(vec![
                ("op", Value::from("complete")),
                ("at", target_value(at)),
                ("left_out", Value::Array(left_out)),
                ("before", text_value(before)),
                ("body", text_value(body)),
            ])
        }
    }
}

fn plan_value(plan: &Plan, planned_at: u64) -> Value {
    let ids = plan
        .tenant_ids
        .iter()
        .map(|((api, collection, name), (id, revision))| {
            object(vec![
                ("api", Value::from(*api)),
                ("collection", Value::from(*collection)),
                ("name", Value::from(name.as_str())),
                ("id", Value::from(id.as_str())),
                ("revision", revision.map(Value::from).unwrap_or(Value::Null)),
            ])
        })
        .collect();
    let quiet = plan
        .quiet
        .iter()
        .map(|(note, kind)| {
            let (kind, objects) = match kind {
                Quiet::NotCompared => ("not_compared", None),
                Quiet::AlreadyThere => ("already_there", None),
                Quiet::ByHand => ("by_hand", None),
                Quiet::HeldBack => ("held_back", None),
                Quiet::TenantLacks => ("tenant_lacks", None),
                Quiet::TenantLacksHeld(objects) => ("tenant_lacks_held", Some(*objects)),
            };
            let mut fields = vec![
                ("note", Value::from(note.as_str())),
                ("kind", Value::from(kind)),
            ];
            if let Some(objects) = objects {
                fields.push(("objects", Value::from(objects as u64)));
            }
            object(fields)
        })
        .collect();
    object(vec![
        ("planned_at", Value::from(planned_at)),
        ("tool_version", Value::from(env!("CARGO_PKG_VERSION"))),
        (
            "source",
            strings(&[plan.source.0.clone(), plan.source.1.clone()]),
        ),
        (
            "target",
            strings(&[plan.target.0.clone(), plan.target.1.clone()]),
        ),
        ("ops", Value::Array(plan.ops.iter().map(op_value).collect())),
        ("notes", strings(&plan.notes)),
        ("quiet", Value::Array(quiet)),
        ("info", strings(&plan.info)),
        ("tenant_ids", Value::Array(ids)),
        ("sent", sent_value(&plan.sent)),
    ])
}

/// The secrets of the file of missing secrets a plan carries: the record
/// file and, for each, the index of its operation, its entry, and the
/// digest of its value.
fn sent_value(sent: &SentSecrets) -> Value {
    let entries = sent
        .entries
        .iter()
        .map(|(index, entry, digest)| {
            object(vec![
                ("op", Value::from(*index as u64)),
                ("entry", Value::from(entry.as_str())),
                ("digest", Value::from(digest.as_str())),
            ])
        })
        .collect();
    object(vec![
        ("file", Value::from(sent.file.as_str())),
        ("entries", Value::Array(entries)),
    ])
}

fn sent_of(body: &Value, ops: usize) -> Result<SentSecrets> {
    // A plan from before the record existed carries nothing to record.
    let Some(sent) = body.get("sent") else {
        return Ok(SentSecrets::default());
    };
    let what = "`sent` of the plan";
    let mut entries = Vec::new();
    for entry in list(sent, "entries", what)? {
        let what = "an entry of `sent`";
        let index = entry.get("op").and_then(Value::as_u64);
        let Some(index) = index.map(|i| i as usize).filter(|i| *i < ops) else {
            return bad("an entry of `sent` names no operation of the plan");
        };
        let digest = text_of(entry, "digest", what)?;
        if !crate::import::is_digest(&digest) {
            return bad("an entry of `sent` holds no digest");
        }
        entries.push((index, text_of(entry, "entry", what)?, digest));
    }
    Ok(SentSecrets {
        file: text_of(sent, "file", what)?,
        entries,
    })
}

/// The signature of a plan's JSON text under `key`, as hex.
fn mac_of(text: &str, key: &[u8]) -> String {
    sha256::hex(&sha256::hmac(key, text.as_bytes()))
}

/// The bytes of the plan file for `plan`, made at `planned_at` and signed
/// with `key`.
pub fn encode(plan: &Plan, planned_at: u64, key: &[u8]) -> String {
    let body = plan_value(plan, planned_at);
    let mac = mac_of(&json::to_string(&body), key);
    let file = object(vec![
        ("scmuggler_plan", Value::from(FORMAT)),
        ("mac", Value::from(mac)),
        ("plan", body),
    ]);
    let mut text = json::to_string(&file);
    text.push('\n');
    text
}

/// The name of the file a plan is written to before it is moved to `path`.
fn partial_of(path: &Path, shown: &str) -> Result<std::path::PathBuf> {
    let name = path
        .file_name()
        .with_context(|| format!("--plan-out {shown}: the path names no file"))?;
    let mut partial = name.to_os_string();
    partial.push(format!(".partial-{}", std::process::id()));
    Ok(path.with_file_name(partial))
}

fn new_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _ = std::fs::remove_file(path);
    options.open(path)
}

/// Makes `path` ready for the plan of the dry run that starts now, before
/// the tenant is read: a path that cannot be written is an error here, and
/// a plan file an earlier run left at the path is removed, so a run that
/// fails leaves no older plan that `--apply-plan` would send in its place.
/// A file at the path that is no plan file is not touched and is an error:
/// scmuggler removes and replaces only what it wrote.
pub fn prepare(path: &Path) -> Result<()> {
    let shown = printable(&path.display().to_string());
    if was_sent(path) {
        bail!(
            "--plan-out {shown}: the name ends in `.sent`, which is where a plan file is moved \
             before it is sent, and --apply-plan never reads such a file; name another file"
        );
    }
    let partial = partial_of(path, &shown)?;
    // Said before the tenant is read, not at `--apply-plan`.
    if let Some(why) = shared_directory(path) {
        bail!("--plan-out {shown}: {why}");
    }
    let at = std::fs::symlink_metadata(path).ok();
    if let Some(meta) = &at {
        if !is_plan_file(path, meta) {
            bail!(
                "--plan-out {shown}: the path exists and is no plan file that scmuggler wrote, \
                 so it is not replaced; name another file"
            );
        }
    }
    new_private_file(&partial)
        .and_then(|_| std::fs::remove_file(&partial))
        .with_context(|| {
            format!("--plan-out {shown}: cannot write a file there (does the directory exist?)")
        })?;
    if at.is_some() {
        std::fs::remove_file(path).with_context(|| {
            format!("--plan-out {shown}: cannot remove the plan file an earlier run left there")
        })?;
    }
    Ok(())
}

/// Why the directory of a plan file is no place for one: group or others
/// can write it and it has no sticky bit, so someone else can put an older
/// signed plan in the file's place or bring back one that was sent. `None`
/// on other systems than Unix and for a directory that cannot be read.
fn shared_directory(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let mode = std::fs::metadata(dir).ok()?.permissions().mode();
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            return Some(
                "group or others can write the directory of the plan file, so the file may \
                 not be the one that was planned; keep plan files in a directory only you can \
                 write (chmod go-w on the directory is enough)"
                    .to_string(),
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    None
}

/// True for a regular file that reads as a plan file of scmuggler.
fn is_plan_file(path: &Path, meta: &std::fs::Metadata) -> bool {
    meta.is_file()
        && meta.len() <= MAX_BYTES
        && std::fs::read_to_string(path).is_ok_and(|text| opened(&text).is_ok())
}

/// True for a path with the name `consume` gives a plan file that is sent.
fn was_sent(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().ends_with(".sent"))
}

/// Moves a plan file that is about to be sent to `<file>.sent`, so the same
/// file cannot be sent a second time. A `.sent` file that is there is
/// replaced.
pub fn consume(path: &Path) -> Result<()> {
    let shown = printable(&path.display().to_string());
    let name = path
        .file_name()
        .with_context(|| format!("--apply-plan {shown}: the path names no file"))?;
    let mut sent = name.to_os_string();
    sent.push(".sent");
    std::fs::rename(path, path.with_file_name(sent)).with_context(|| {
        format!(
            "--apply-plan {shown}: cannot move the plan file aside before it is sent, so it \
             could be sent twice"
        )
    })
}

/// Writes the plan file through a new file next to it, which is then moved
/// into place, so an older plan file that is there is replaced whole. A
/// symbolic link or any other file at the path is not replaced.
pub fn write(path: &Path, plan: &Plan, planned_at: u64, key: &[u8]) -> Result<()> {
    let shown = printable(&path.display().to_string());
    let partial = partial_of(path, &shown)?;
    let text = encode(plan, planned_at, key);
    // What is written must be readable again, which is found here and not
    // at `--apply-plan`.
    if let Err(e) = decode(&text, key) {
        bail!("--plan-out {shown}: this plan cannot be saved to a file ({e}); use --apply");
    }
    let written = new_private_file(&partial)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| put_in_place(&partial, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&partial);
        return Err(e).with_context(|| format!("--plan-out {shown}: cannot write the plan file"));
    }
    Ok(())
}

/// Moves the finished file to `path`. Only a plan file is replaced: a
/// file of another kind that is there now appeared after `prepare` and is
/// not scmuggler's. A hard link fails on an existing path; where the file
/// system has no hard links, the path is checked and the file renamed.
fn put_in_place(partial: &Path, path: &Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    if std::fs::hard_link(partial, path).is_ok() {
        return std::fs::remove_file(partial);
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !is_plan_file(path, &meta) => Err(Error::new(
            ErrorKind::AlreadyExists,
            "a file that is no plan file appeared at the path",
        )),
        _ => std::fs::rename(partial, path),
    }
}

/// A decoding failure, with the place in the file it is about.
fn bad<T>(what: &str) -> Result<T> {
    bail!("the plan file is not one scmuggler wrote: {what}")
}

fn text_of(v: &Value, key: &str, what: &str) -> Result<String> {
    match v.get(key).and_then(Value::as_str) {
        Some(s) => Ok(s.to_string()),
        None => bad(&format!("{what} has no string `{key}`")),
    }
}

fn optional_text(v: &Value, key: &str, what: &str) -> Result<Option<String>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bad(&format!("{what} has a `{key}` that is no string")),
    }
}

fn optional_number(v: &Value, key: &str, what: &str) -> Result<Option<u64>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => match n.as_u64() {
            Some(n) => Ok(Some(n)),
            None => bad(&format!("{what} has a `{key}` that is no whole number")),
        },
    }
}

fn list<'v>(v: &'v Value, key: &str, what: &str) -> Result<&'v Vec<Value>> {
    match v.get(key).and_then(Value::as_array) {
        Some(items) => Ok(items),
        None => bad(&format!("{what} has no list `{key}`")),
    }
}

fn texts(v: &Value, key: &str, what: &str) -> Result<Vec<String>> {
    list(v, key, what)?
        .iter()
        .map(|item| match item.as_str() {
            Some(s) => Ok(s.to_string()),
            None => bad(&format!(
                "`{key}` of {what} holds something that is no string"
            )),
        })
        .collect()
}

fn body_of(v: &Value, key: &str, what: &str) -> Result<Value> {
    let text = text_of(v, key, what)?;
    match json::parse(&text) {
        Ok(body @ Value::Object(_)) => Ok(body),
        _ => bad(&format!("{what} has a `{key}` that is no object")),
    }
}

/// The registry's own name of a tenant-level API and one of its
/// collections.
fn tenant_names(api: &str, collection: &str, what: &str) -> Result<(&'static str, &'static str)> {
    let Some(known) = scope::api(api) else {
        return bad(&format!(
            "{what} names a tenant-level API this version does not know"
        ));
    };
    match known.collection(collection) {
        Some(c) => Ok((known.name, c.name)),
        None => bad(&format!("{what} names a collection its API does not have")),
    }
}

fn target_of(v: &Value, what: &str) -> Result<Target> {
    let Some(at) = v.get("at").filter(|at| at.as_object().is_some()) else {
        return bad(&format!("{what} has no object `at`"));
    };
    let collection = text_of(at, "collection", what)?;
    let folder = text_of(at, "folder", what)?;
    let name = text_of(at, "name", what)?;
    match at.get("tenant") {
        None | Some(Value::Null) => {
            let Some((_, c)) = client::collection_named(&collection) else {
                return bad(&format!(
                    "{what} names a collection this version does not know"
                ));
            };
            Ok(Target {
                collection: c.name,
                folder,
                name,
                tenant: None,
            })
        }
        Some(tenant @ Value::Object(_)) => {
            let api = text_of(tenant, "api", what)?;
            let (api, collection) = tenant_names(&api, &collection, what)?;
            if !folder.is_empty() {
                return bad(&format!("{what} is tenant-level and names a folder"));
            }
            Ok(Target {
                collection,
                folder,
                name,
                tenant: Some(TenantAt {
                    api,
                    revision: optional_number(tenant, "revision", what)?,
                    within: optional_text(tenant, "within", what)?,
                }),
            })
        }
        Some(_) => bad(&format!("{what} has a `tenant` that is no object")),
    }
}

fn op_of(v: &Value, index: usize) -> Result<Op> {
    let what = format!("operation {}", index + 1);
    let what = what.as_str();
    let kind = text_of(v, "op", what)?;
    let at = target_of(v, what)?;
    Ok(match kind.as_str() {
        "create" => Op::Create {
            at,
            body: body_of(v, "body", what)?,
        },
        "update" => Op::Update {
            at,
            id: text_of(v, "id", what)?,
            before: body_of(v, "before", what)?,
            body: body_of(v, "body", what)?,
        },
        "move" => {
            let to = match v.get("after") {
                None | Some(Value::Null) => Anchor::Top,
                Some(after @ Value::Object(_)) => Anchor::After {
                    name: text_of(after, "name", what)?,
                    id: optional_text(after, "id", what)?,
                },
                Some(_) => return bad(&format!("{what} has an `after` that is no object")),
            };
            Op::Move {
                at,
                id: optional_text(v, "id", what)?,
                to,
            }
        }
        "delete" => Op::Delete {
            at,
            id: text_of(v, "id", what)?,
        },
        "complete" => {
            let mut left_out: Vec<LeftOut> = Vec::new();
            for entry in list(v, "left_out", what)? {
                let field = text_of(entry, "field", what)?;
                // The field of a reference is a name of the registry, which
                // lives as long as the program; this one is only printed.
                let field: &'static str = Box::leak(field.into_boxed_str());
                left_out.push((field, texts(entry, "names", what)?));
            }
            Op::Complete {
                at,
                left_out,
                before: body_of(v, "before", what)?,
                body: body_of(v, "body", what)?,
            }
        }
        _ => return bad(&format!("{what} has an `op` this version does not know")),
    })
}

fn pair(v: &Value, key: &str) -> Result<(String, String)> {
    let parts = texts(v, key, "the plan")?;
    match <[String; 2]>::try_from(parts) {
        Ok([name, tsg]) => Ok((name, tsg)),
        Err(_) => bad(&format!("`{key}` is no pair of a name and a tsg id")),
    }
}

/// The JSON of a plan file's text and its `plan`, after the version check.
fn opened(text: &str) -> Result<Value> {
    let Ok(file) = json::parse(text) else {
        return bad("it is no JSON");
    };
    match file.get("scmuggler_plan").and_then(Value::as_u64) {
        Some(FORMAT) => {}
        Some(_) => bail!(
            "the plan file was written by another version of scmuggler; make the plan again \
             with this one"
        ),
        None => return bad("it has no `scmuggler_plan` version"),
    }
    if file.get("plan").and_then(Value::as_object).is_none() {
        return bad("it has no `plan`");
    }
    Ok(file)
}

/// When the plan of a plan file's text says it was made. The text is not
/// verified yet, so this is good only for refusing an old file early.
pub fn claimed_time(text: &str) -> Result<u64> {
    let file = opened(text)?;
    match file["plan"].get("planned_at").and_then(Value::as_u64) {
        Some(at) => Ok(at),
        None => bad("the plan has no `planned_at`"),
    }
}

/// The plan of a plan file's text, when its signature under `key` fits.
pub fn decode(text: &str, key: &[u8]) -> Result<Saved> {
    let file = opened(text)?;
    let body = &file["plan"];
    let mac = text_of(&file, "mac", "the file")?;
    let wanted = mac_of(&json::to_string(body), key);
    if !sha256::same(mac.as_bytes(), wanted.as_bytes()) {
        bail!(
            "the plan file was not written by scmuggler with this tenant's credentials, or it \
             was changed or cut off since (its signature does not match); make the plan again"
        );
    }
    if body.get("tool_version").and_then(Value::as_str) != Some(env!("CARGO_PKG_VERSION")) {
        bail!(
            "the plan file was written by another version of scmuggler; make the plan again \
             with this one"
        );
    }
    let Some(planned_at) = body.get("planned_at").and_then(Value::as_u64) else {
        return bad("the plan has no `planned_at`");
    };
    let mut ops = Vec::new();
    for (index, op) in list(body, "ops", "the plan")?.iter().enumerate() {
        ops.push(op_of(op, index)?);
    }
    let mut tenant_ids = TenantIds::new();
    for entry in list(body, "tenant_ids", "the plan")? {
        let what = "an entry of `tenant_ids`";
        let api = text_of(entry, "api", what)?;
        let collection = text_of(entry, "collection", what)?;
        let (api, collection) = tenant_names(&api, &collection, what)?;
        tenant_ids.insert(
            (api, collection, text_of(entry, "name", what)?),
            (
                text_of(entry, "id", what)?,
                optional_number(entry, "revision", what)?,
            ),
        );
    }
    let mut quiet = BTreeMap::new();
    for entry in list(body, "quiet", "the plan")? {
        let what = "an entry of `quiet`";
        let kind = match text_of(entry, "kind", what)?.as_str() {
            "not_compared" => Quiet::NotCompared,
            "already_there" => Quiet::AlreadyThere,
            "by_hand" => Quiet::ByHand,
            "held_back" => Quiet::HeldBack,
            "tenant_lacks" => Quiet::TenantLacks,
            "tenant_lacks_held" => match optional_number(entry, "objects", what)? {
                Some(objects) => Quiet::TenantLacksHeld(objects as usize),
                None => return bad("an entry of `quiet` lacks the number of its objects"),
            },
            _ => return bad("an entry of `quiet` has a kind this version does not know"),
        };
        quiet.insert(text_of(entry, "note", what)?, kind);
    }
    let sent = sent_of(body, ops.len())?;
    Ok(Saved {
        plan: Plan {
            sent,
            source: pair(body, "source")?,
            target: pair(body, "target")?,
            ops,
            notes: texts(body, "notes", "the plan")?,
            warnings: Vec::new(),
            tenant_ids,
            info: texts(body, "info", "the plan")?,
            quiet,
        },
        planned_at,
    })
}

/// Reads the text of a plan file, for `claimed_time` and `decode`: a regular file of at most `MAX_BYTES` that, on Unix,
/// group and others cannot write.
pub fn read(path: &Path) -> Result<String> {
    let shown = printable(&path.display().to_string());
    let context = || format!("--apply-plan {shown}");
    if was_sent(path) {
        bail!(
            "--apply-plan {shown}: the name ends in `.sent`, which is where a plan file is \
             moved before it is sent, so this plan was sent already; make the plan again"
        );
    }
    let checked = std::fs::symlink_metadata(path).with_context(context)?;
    if checked.file_type().is_symlink() || !checked.is_file() {
        bail!(
            "--apply-plan {shown}: the path is no regular file (a symbolic link is not followed)"
        );
    }
    let file = std::fs::File::open(path).with_context(context)?;
    let opened = file.metadata().with_context(context)?;
    if !opened.is_file() {
        bail!("--apply-plan {shown}: the path is no regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) {
            bail!("--apply-plan {shown}: the file changed while it was opened");
        }
        // A plan file has one name. A second one is a way to bring a sent
        // plan back in a directory where others cannot rename files.
        if opened.nlink() != 1 {
            bail!(
                "--apply-plan {shown}: the file has more than one name (a hard link), so it \
                 may be a plan that was already sent; make the plan again"
            );
        }
        if opened.permissions().mode() & 0o022 != 0 {
            bail!(
                "--apply-plan {shown}: group or others can write the file, so its operations \
                 may not be the ones that were planned; make the plan again"
            );
        }
    }
    if let Some(why) = shared_directory(path) {
        bail!("--apply-plan {shown}: {why}");
    }
    if opened.len() > MAX_BYTES {
        bail!("--apply-plan {shown}: the file is larger than a plan file can be");
    }
    let mut text = String::new();
    file.take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .with_context(context)?;
    Ok(text)
}

/// Why a plan made at `planned_at` is not applied at `now`, both in seconds
/// since the Unix epoch: it is older than `MAX_AGE_SECS`, or from the
/// future by more than five minutes of clock difference.
pub fn too_old(planned_at: u64, now: u64) -> Option<String> {
    if planned_at > now.saturating_add(300) {
        return Some("the plan file says it was made in the future".to_string());
    }
    let age = now.saturating_sub(planned_at);
    (age > MAX_AGE_SECS).then(|| {
        format!(
            "the plan is {} hour(s) old, and a saved plan is applied without reading the \
             tenant again, so one older than {} hours is not sent; make the plan again",
            age / 3600,
            MAX_AGE_SECS / 3600
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import;
    use crate::json::json;
    use crate::scratch::Scratch;

    fn folder_at(collection: &'static str, name: &str) -> Target {
        Target {
            collection,
            folder: "Shared".to_string(),
            name: name.to_string(),
            tenant: None,
        }
    }

    const KEY: &[u8] = b"a key of the tests";

    const ID: &str = "00000000-0000-4000-8000-000000000001";

    /// One operation of every kind, a tenant-level one, notes, and ids.
    fn plan() -> Plan {
        let mut plan = Plan {
            source: ("snap".to_string(), "tsg-src".to_string()),
            target: ("tenant:lab".to_string(), "tsg-lab".to_string()),
            ops: vec![
                Op::Create {
                    at: folder_at("tags", "t1"),
                    body: json!({"name": "t1", "folder": "Shared", "n": (json::parse("1.50").unwrap())}),
                },
                Op::Create {
                    at: Target {
                        folder: "\u{0}mine".to_string(),
                        ..folder_at("addresses", "a\u{1b}1")
                    },
                    body: json!({"name": "a1", "snippet": "mine"}),
                },
                Op::Complete {
                    at: folder_at("virtual-routers", "vr"),
                    left_out: vec![("routing_table.ip", vec!["b".to_string()])],
                    before: json!({"name": "vr"}),
                    body: json!({"name": "vr", "x": 1}),
                },
                Op::Update {
                    at: folder_at("addresses", "a2"),
                    id: ID.to_string(),
                    before: json!({"name": "a2", "fqdn": "old.example"}),
                    body: json!({"name": "a2", "fqdn": "new.example"}),
                },
                Op::Move {
                    at: folder_at("security-rules", "r1"),
                    id: None,
                    to: Anchor::Top,
                },
                Op::Move {
                    at: folder_at("security-rules", "r2"),
                    id: Some(ID.to_string()),
                    to: Anchor::After {
                        name: "r1".to_string(),
                        id: None,
                    },
                },
                Op::Delete {
                    at: folder_at("addresses", "gone"),
                    id: ID.to_string(),
                },
                Op::Delete {
                    at: Target {
                        collection: "profiles",
                        folder: String::new(),
                        name: "p".to_string(),
                        tenant: Some(TenantAt {
                            api: "airs",
                            revision: Some(2),
                            within: None,
                        }),
                    },
                    id: ID.to_string(),
                },
            ],
            notes: vec![
                "A/x: a note\n  -old\n  +new".to_string(),
                "B/zones: not compared".to_string(),
                "C/tags: same".to_string(),
            ],
            warnings: Vec::new(),
            tenant_ids: TenantIds::new(),
            sent: Default::default(),
            info: vec!["an info line".to_string()],
            quiet: BTreeMap::new(),
        };
        plan.quiet.insert(plan.notes[1].clone(), Quiet::NotCompared);
        plan.quiet
            .insert(plan.notes[2].clone(), Quiet::AlreadyThere);
        plan.tenant_ids.insert(
            ("airs", "topics", "t".to_string()),
            (ID.to_string(), Some(3)),
        );
        plan.tenant_ids.insert(
            ("airs", "profiles", "p".to_string()),
            (ID.to_string(), None),
        );
        plan
    }

    #[test]
    fn a_plan_comes_back_from_its_file_as_it_was() {
        let plan = plan();
        let text = encode(&plan, 1_000, KEY);
        let saved = decode(&text, KEY).unwrap();
        assert_eq!(saved.planned_at, 1_000);
        assert_eq!(saved.plan.ops, plan.ops);
        assert_eq!(saved.plan.notes, plan.notes);
        assert_eq!(saved.plan.quiet, plan.quiet);
        assert_eq!(saved.plan.info, plan.info);
        assert_eq!(saved.plan.tenant_ids, plan.tenant_ids);
        assert_eq!(saved.plan.source, plan.source);
        assert_eq!(saved.plan.target, plan.target);
        assert_eq!(import::render(&saved.plan), import::render(&plan));
        assert_eq!(
            import::render_brief(&saved.plan),
            import::render_brief(&plan)
        );
        // The same plan gives the same bytes, and a number keeps its text.
        assert_eq!(encode(&saved.plan, 1_000, KEY), text);
        assert!(text.contains(r#"\"n\":1.50"#), "{text}");
        assert!(text.ends_with("}\n"));
    }

    /// The text of a plan file with `edit` applied to its plan, signed
    /// again with the key.
    fn edited(edit: impl Fn(&mut Value)) -> String {
        let mut file = json::parse(&encode(&plan(), 1_000, KEY)).unwrap();
        let mut body = file.get("plan").unwrap().clone();
        edit(&mut body);
        let mac = mac_of(&json::to_string(&body), KEY);
        let fields = file.as_object_mut().unwrap();
        fields.insert("mac".to_string(), Value::from(mac));
        fields.insert("plan".to_string(), body);
        json::to_string(&file)
    }

    fn ops_mut(body: &mut Value) -> &mut Vec<Value> {
        match body.get_mut("ops") {
            Some(Value::Array(ops)) => ops,
            _ => panic!("no ops"),
        }
    }

    fn refused(text: &str) -> String {
        format!("{:#}", decode(text, KEY).unwrap_err())
    }

    /// The secrets a plan is to record come back with it, a plan without
    /// the key carries none, and an entry that names no operation or
    /// holds no digest is refused.
    #[test]
    fn the_secrets_to_record_come_back_and_are_checked() {
        let mut plan = plan();
        let digest = "0f".repeat(32);
        plan.sent = SentSecrets {
            file: "/snap/sent-secrets.yaml".to_string(),
            entries: vec![(0, "tsg-lab Shared/x/y/z".to_string(), digest.clone())],
        };
        let saved = decode(&encode(&plan, 1_000, KEY), KEY).unwrap();
        assert_eq!(saved.plan.sent, plan.sent);
        let without = edited(|b| {
            b.as_object_mut().unwrap().remove("sent");
        });
        assert_eq!(
            decode(&without, KEY).unwrap().plan.sent,
            SentSecrets::default()
        );
        let entry = |op: u64, digest: &str| {
            let digest = digest.to_string();
            edited(move |b| {
                let entry = object(vec![
                    ("op", Value::from(op)),
                    ("entry", Value::from("tsg-lab Shared/x/y/z")),
                    ("digest", Value::from(digest.as_str())),
                ]);
                let sent = object(vec![
                    ("file", Value::from("/snap/sent-secrets.yaml")),
                    ("entries", Value::Array(vec![entry])),
                ]);
                b.as_object_mut().unwrap().insert("sent".to_string(), sent);
            })
        };
        assert!(decode(&entry(0, &digest), KEY).is_ok());
        let far = decode(&entry(99, &digest), KEY).unwrap_err().to_string();
        assert!(far.contains("names no operation"), "{far}");
        let short = decode(&entry(0, "abc"), KEY).unwrap_err().to_string();
        assert!(short.contains("holds no digest"), "{short}");
    }

    #[test]
    fn a_changed_or_cut_file_or_one_of_another_key_is_refused() {
        let text = encode(&plan(), 1_000, KEY);
        let changed = text.replace("\"name\":\"gone\"", "\"name\":\"kept\"");
        assert_ne!(changed, text);
        assert!(refused(&changed).contains("signature does not match"));
        // Signed with another key: the same refusal, whatever it holds.
        let foreign = encode(&plan(), 1_000, b"another key");
        let e = format!("{:#}", decode(&foreign, KEY).unwrap_err());
        assert!(e.contains("signature does not match"), "{e}");
        let unsigned = text.replace("\"mac\":\"", "\"mac\":\"0");
        assert!(refused(&unsigned).contains("signature does not match"));
        assert!(refused(&text[..text.len() / 2]).contains("it is no JSON"));
        assert!(refused("{}").contains("no `scmuggler_plan` version"));
        let other = text.replace("\"scmuggler_plan\":1", "\"scmuggler_plan\":2");
        assert!(refused(&other).contains("another version of scmuggler"));
        // A plan of another scmuggler version, signed with the right key.
        let older = edited(|b| {
            let fields = b.as_object_mut().unwrap();
            fields.insert("tool_version".to_string(), Value::from("0.0.1"));
        });
        assert!(refused(&older).contains("another version of scmuggler"));
        // No refusal quotes the file.
        for bad in [&changed, &other, &foreign] {
            assert!(!refused(bad).contains("gone"), "{}", refused(bad));
        }
        // The time a file claims is read without the key.
        assert_eq!(claimed_time(&foreign).unwrap(), 1_000);
        assert!(claimed_time("{}").is_err());
    }

    /// `prepare` runs before the snapshot, the tenant name, and every other
    /// argument is checked, so a wrong path costs the file at it although
    /// no plan is ever written there.
    #[test]
    fn rev44b_sec_prepare_does_not_delete_a_file_that_is_no_plan() {
        let base = Scratch::new("rev44b-sec-prepare");
        std::fs::create_dir_all(&*base).unwrap();
        let path = base.join("notes.txt");
        std::fs::write(&path, "not a plan\n").unwrap();
        let _ = prepare(&path);
        assert_eq!(
            std::fs::read_to_string(&path).ok().as_deref(),
            Some("not a plan\n"),
            "prepare removed a file that scmuggler did not write"
        );
    }

    /// Checks of the signed form (expected to pass; not findings).
    #[test]
    fn rev44b_sec_check_the_signature_covers_one_canonical_value() {
        let text = encode(&plan(), 1_000, KEY);
        // Another spelling of the same value is the same plan.
        let spelled = text.replace("\"name\":\"gone\"", "\"name\" : \"\\u0067one\"");
        assert_ne!(spelled, text);
        assert_eq!(decode(&spelled, KEY).unwrap().plan.ops, plan().ops);
        // A second key of one name, in the plan or at the top, is no JSON.
        let twice = text.replace("\"ops\":", "\"ops\":[],\"ops\":");
        assert_ne!(twice, text);
        assert!(refused(&twice).contains("it is no JSON"));
        let two_plans = format!("{},\"plan\":{{}}}}\n", &text[..text.len() - 2]);
        assert!(refused(&two_plans).contains("it is no JSON"));
        // Another number lexeme for the time is another plan.
        let lexeme = text.replace("\"planned_at\":1000", "\"planned_at\":1000.0");
        assert_ne!(lexeme, text);
        assert!(refused(&lexeme).contains("signature does not match"));
        // A key outside `plan` changes nothing that is decoded.
        let extra = text.replacen('{', "{\"ops\":[],\"planned_at\":5,", 1);
        let saved = decode(&extra, KEY).unwrap();
        assert_eq!((saved.planned_at, saved.plan.ops), (1_000, plan().ops));
        assert_eq!(claimed_time(&extra).unwrap(), 1_000);
        // Every string comes back as it was, so no two values share a text.
        for c in (0..0x3000u32)
            .chain([0xfffe, 0xffff, 0x1f600, 0x10ffff])
            .filter_map(char::from_u32)
        {
            let v = Value::from(format!("a{c}\\{c}\""));
            assert_eq!(
                json::parse(&json::to_string(&v)).unwrap(),
                v,
                "{:x}",
                c as u32
            );
        }
        // An empty key is a key like any other: no file verifies by default.
        assert!(refused(&encode(&plan(), 1_000, b"")).contains("signature does not match"));
    }

    #[test]
    fn a_name_the_registries_do_not_hold_is_refused() {
        let op = |body: &mut Value, index: usize, key: &str, value: Value| {
            let ops = ops_mut(body);
            let at = ops[index].get_mut("at").unwrap().as_object_mut().unwrap();
            at.insert(key.to_string(), value);
        };
        let text = edited(|b| op(b, 0, "collection", Value::from("no-such")));
        assert!(
            refused(&text).contains("operation 1 names a collection this version does not know"),
            "{}",
            refused(&text)
        );
        let text = edited(|b| {
            op(
                b,
                7,
                "tenant",
                json!({"api": "nope", "revision": null, "within": null}),
            )
        });
        assert!(refused(&text).contains("operation 8 names a tenant-level API"));
        let text = edited(|b| op(b, 7, "collection", Value::from("addresses")));
        assert!(refused(&text).contains("operation 8 names a collection its API does not have"));
        let text = edited(|b| op(b, 7, "folder", Value::from("Shared")));
        assert!(refused(&text).contains("is tenant-level and names a folder"));
        let text = edited(|b| {
            let ops = ops_mut(b);
            let fields = ops[0].as_object_mut().unwrap();
            fields.insert("op".to_string(), Value::from("wipe"));
        });
        assert!(refused(&text).contains("operation 1 has an `op` this version does not know"));
        let text = edited(|b| {
            let ops = ops_mut(b);
            let fields = ops[0].as_object_mut().unwrap();
            fields.insert("body".to_string(), Value::from("[1]"));
        });
        assert!(refused(&text).contains("operation 1 has a `body` that is no object"));
        let text = edited(|b| {
            let ops = ops_mut(b);
            let fields = ops[3].as_object_mut().unwrap();
            fields.remove("id");
        });
        assert!(refused(&text).contains("operation 4 has no string `id`"));
    }

    #[test]
    fn a_plan_is_too_old_after_a_day_and_never_from_the_future() {
        assert_eq!(too_old(1_000, 1_000), None);
        assert_eq!(too_old(1_000, 1_000 + MAX_AGE_SECS), None);
        let late = too_old(1_000, 1_001 + MAX_AGE_SECS).unwrap();
        assert!(late.contains("24 hour(s) old"), "{late}");
        assert_eq!(too_old(1_300, 1_000), None);
        assert!(too_old(1_301, 1_000).unwrap().contains("in the future"));
        assert!(too_old(u64::MAX, 0).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_private_replaced_whole_and_read_only_when_it_is_safe() {
        use std::os::unix::fs::PermissionsExt;
        let base = Scratch::new("planfile");
        std::fs::create_dir_all(&*base).unwrap();
        let path = base.join("plan.json");
        // An older plan file that is there with another mode is replaced.
        // (Until the second review of item 44 this test had any content
        // there; `write` now replaces only a plan file.)
        write(&path, &plan(), 3, KEY).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write(&path, &plan(), 7, KEY).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            encode(&plan(), 7, KEY)
        );
        assert_eq!(claimed_time(&read(&path).unwrap()).unwrap(), 7);
        let left: Vec<_> = std::fs::read_dir(&*base).unwrap().collect();
        assert_eq!(left.len(), 1, "{left:?}");
        // Writable by others: refused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o622)).unwrap();
        let e = format!("{:#}", read(&path).unwrap_err());
        assert!(e.contains("group or others can write the file"), "{e}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        read(&path).unwrap();
        // A link is neither followed for a read nor written through.
        let link = base.join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let e = format!("{:#}", read(&link).unwrap_err());
        assert!(e.contains("no regular file"), "{e}");
        let before = std::fs::read_to_string(&path).unwrap();
        // Since the second review of item 44 a link at the path is not
        // replaced either (it was): only a plan file is.
        let e = format!("{:#}", write(&link, &plan(), 9, KEY).unwrap_err());
        assert!(e.contains("no plan file appeared at the path"), "{e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        // A directory and a missing file.
        assert!(read(&base).is_err());
        assert!(read(&base.join("none.json")).is_err());
    }

    /// Bug review of item 44.
    mod rev44_bugs {
        use super::*;

        /// An object nested `depth` levels deep (the object itself is one).
        fn nested(depth: usize) -> Value {
            let mut v = json!({"leaf": true});
            for _ in 1..depth {
                v = json!({"name": "deep", "in": (v)});
            }
            v
        }

        /// A list answer nests an item two levels down, so the client reads
        /// an item 126 levels deep, and the planner can plan a create of it.
        /// The plan file nests a body four levels down, and `decode` reads
        /// it with the same limit of 128, so the file `encode` wrote for
        /// such a plan is refused as "no JSON".
        #[test]
        fn rev44_bug_a_plan_that_was_written_can_be_read_whatever_the_depth_of_a_body() {
            let item = nested(126);
            let answer = json!({"data": [(item.clone())], "total": 1, "limit": 200, "offset": 0});
            assert!(
                json::parse(&json::to_string(&answer)).is_ok(),
                "the API answer with this item is readable"
            );
            let mut plan = plan();
            plan.ops = vec![Op::Create {
                at: folder_at("addresses", "deep"),
                body: item,
            }];
            let text = encode(&plan, 1_000, KEY);
            let saved = decode(&text, KEY).unwrap_or_else(|e| {
                panic!("a plan file that encode wrote is refused by decode: {e:#}")
            });
            assert_eq!(saved.plan.ops, plan.ops);
        }
    }

    /// Mutation review of item 44: cases the first tests did not tell apart
    /// from a mutant of the plan file code.
    mod rev44_mut {
        use super::*;

        /// The set of a rule (`TenantAt::within`) is in the file and comes
        /// back; without it the request path of the write has no set id.
        #[test]
        fn rev44_mut_the_set_of_a_rule_comes_back_with_its_operation() {
            let mut plan = plan();
            plan.ops = vec![Op::Update {
                at: Target {
                    collection: "ngfwsecuritypolicyrules",
                    folder: String::new(),
                    name: "web (Branch)".to_string(),
                    tenant: Some(TenantAt {
                        api: "sdwan",
                        revision: None,
                        within: Some("Branch".to_string()),
                    }),
                },
                id: ID.to_string(),
                before: json!({"name": "web"}),
                body: json!({"name": "web", "enabled": true}),
            }];
            let text = encode(&plan, 5, KEY);
            assert!(text.contains("\"within\":\"Branch\""), "{text}");
            assert_eq!(decode(&text, KEY).unwrap().plan.ops, plan.ops);
        }

        /// The names of a `tenant_ids` entry go through the registries like
        /// the names of an operation.
        #[test]
        fn rev44_mut_an_id_entry_the_registries_do_not_hold_is_refused() {
            let entry = |b: &mut Value, key: &str, value: &str| match b.get_mut("tenant_ids") {
                Some(Value::Array(ids)) => {
                    let fields = ids[0].as_object_mut().unwrap();
                    fields.insert(key.to_string(), Value::from(value));
                }
                _ => panic!("no tenant_ids"),
            };
            let text = edited(|b| entry(b, "api", "nope"));
            assert!(
                refused(&text).contains(
                    "an entry of `tenant_ids` names a tenant-level API this version does not know"
                ),
                "{}",
                refused(&text)
            );
            let text = edited(|b| entry(b, "collection", "addresses"));
            assert!(
                refused(&text)
                    .contains("an entry of `tenant_ids` names a collection its API does not have"),
                "{}",
                refused(&text)
            );
        }

        /// A value of another type is refused. It is never read as absent,
        /// which would turn a move below a rule into a move to the top, a
        /// tenant-level operation into a folder one, or a revision delete
        /// into a delete without a revision.
        #[test]
        fn rev44_mut_a_value_of_another_type_is_refused_and_never_read_as_absent() {
            let set = |b: &mut Value, index: usize, key: &str, value: Value| {
                let fields = ops_mut(b)[index].as_object_mut().unwrap();
                fields.insert(key.to_string(), value);
            };
            let at = |b: &mut Value, index: usize, key: &str, value: Value| {
                let at = ops_mut(b)[index].get_mut("at").unwrap();
                at.as_object_mut().unwrap().insert(key.to_string(), value);
            };
            let cases: Vec<(String, &str)> = vec![
                (
                    edited(|b| set(b, 5, "after", Value::from("r1"))),
                    "operation 6 has an `after` that is no object",
                ),
                (
                    edited(|b| set(b, 5, "id", Value::from(7u64))),
                    "operation 6 has a `id` that is no string",
                ),
                (
                    edited(|b| at(b, 0, "tenant", Value::from("airs"))),
                    "operation 1 has a `tenant` that is no object",
                ),
                (
                    edited(|b| {
                        at(
                            b,
                            7,
                            "tenant",
                            json!({"api": "airs", "revision": "2", "within": null}),
                        )
                    }),
                    "operation 8 has a `revision` that is no whole number",
                ),
                (
                    edited(|b| match b.get_mut("quiet") {
                        Some(Value::Array(quiet)) => {
                            let fields = quiet[0].as_object_mut().unwrap();
                            fields.insert("kind".to_string(), Value::from("loud"));
                        }
                        _ => panic!("no quiet"),
                    }),
                    "an entry of `quiet` has a kind this version does not know",
                ),
                (
                    edited(|b| {
                        b.as_object_mut().unwrap().remove("planned_at");
                    }),
                    "the plan has no `planned_at`",
                ),
                (
                    edited(|b| {
                        let fields = b.as_object_mut().unwrap();
                        fields.insert(
                            "target".to_string(),
                            json!(["tenant:lab", "tsg-lab", "tsg-other"]),
                        );
                    }),
                    "`target` is no pair of a name and a tsg id",
                ),
            ];
            for (text, expected) in cases {
                let e = refused(&text);
                assert!(e.contains(expected), "{expected}: {e}");
            }
        }

        /// Either write bit alone, of the group or of others, is refused.
        #[cfg(unix)]
        #[test]
        fn rev44_mut_a_file_group_alone_or_others_alone_can_write_is_refused() {
            use std::os::unix::fs::PermissionsExt;
            let base = Scratch::new("planfile-rev44-modes");
            std::fs::create_dir_all(&*base).unwrap();
            let path = base.join("plan.json");
            write(&path, &plan(), 7, KEY).unwrap();
            let set = |mode: u32| {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                read(&path).and_then(|text| claimed_time(&text))
            };
            for mode in [0o620, 0o602, 0o660, 0o606, 0o622] {
                let e = format!("{:#}", set(mode).unwrap_err());
                assert!(
                    e.contains("group or others can write the file"),
                    "{mode:o}: {e}"
                );
            }
            for mode in [0o600, 0o644, 0o400, 0o755] {
                assert_eq!(set(mode).unwrap(), 7, "{mode:o}");
            }
        }

        /// A file over the cap is refused by its size, before it is read.
        #[test]
        fn rev44_mut_a_file_over_the_size_cap_is_refused_unread() {
            let base = Scratch::new("planfile-rev44-size");
            std::fs::create_dir_all(&*base).unwrap();
            let path = base.join("plan.json");
            // A sparse file: it has the length and takes no room.
            let file = std::fs::File::create(&path).unwrap();
            file.set_len(MAX_BYTES + 1).unwrap();
            drop(file);
            let e = format!("{:#}", read(&path).unwrap_err());
            assert!(e.contains("larger than a plan file can be"), "{e}");
        }

        /// A write that fails at the move into place removes its new file.
        #[test]
        fn rev44_mut_a_write_that_fails_leaves_no_partial_file() {
            let base = Scratch::new("planfile-rev44-failed");
            let path = base.join("taken");
            std::fs::create_dir_all(path.join("inner")).unwrap();
            let e = format!("{:#}", write(&path, &plan(), 1, KEY).unwrap_err());
            assert!(e.contains("cannot write the plan file"), "{e}");
            let left: Vec<_> = std::fs::read_dir(&*base)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(left, ["taken"], "{left:?}");
            assert!(path.join("inner").is_dir());
        }

        /// A new file that an earlier run of the same process id left behind
        /// is replaced and does not stop the write.
        #[test]
        fn rev44_mut_a_partial_file_left_by_an_earlier_run_does_not_stop_a_write() {
            let base = Scratch::new("planfile-rev44-stale");
            std::fs::create_dir_all(&*base).unwrap();
            let path = base.join("plan.json");
            let stale = base.join(format!("plan.json.partial-{}", std::process::id()));
            std::fs::write(&stale, "left behind").unwrap();
            write(&path, &plan(), 3, KEY).unwrap();
            assert_eq!(claimed_time(&read(&path).unwrap()).unwrap(), 3);
            assert!(!stale.exists());
        }

        /// The refusal of an old plan gives its age and the limit in hours.
        #[test]
        fn rev44_mut_the_refusal_of_an_old_plan_names_the_limit_in_hours() {
            let late = too_old(0, 3 * MAX_AGE_SECS).unwrap();
            assert!(
                late.contains("the plan is 72 hour(s) old")
                    && late.contains("one older than 24 hours is not sent"),
                "{late}"
            );
        }
    }

    // Second security review of the fix pass of item 44 (2026-12-23). Goes into
    // `mod tests` of src/planfile.rs, at its end.
    mod rev2_sec {
        use super::*;

        fn empty_plan() -> Plan {
            Plan {
                source: ("snapshot".to_string(), "1".to_string()),
                target: ("tenant:lab".to_string(), "2".to_string()),
                ops: Vec::new(),
                notes: Vec::new(),
                warnings: Vec::new(),
                tenant_ids: TenantIds::new(),
                sent: Default::default(),
                info: Vec::new(),
                quiet: BTreeMap::new(),
            }
        }

        /// `prepare` runs before the tenant is read and `write` after it,
        /// minutes later. A file that appears at the path in between and is
        /// no plan file is replaced by `write`, although `prepare` promises
        /// that scmuggler replaces only what it wrote.
        #[test]
        fn rev2_sec_write_does_not_replace_a_file_that_is_no_plan() {
            let dir = crate::scratch::Scratch::new("rev2-sec-plan-write");
            std::fs::create_dir_all(&*dir).unwrap();
            let path = dir.join("plan.json");
            prepare(&path).unwrap();
            std::fs::write(&path, "my notes\n").unwrap();
            let result = write(&path, &empty_plan(), 1, b"key");
            let kept = std::fs::read_to_string(&path).unwrap();
            assert!(
                result.is_err() && kept == "my notes\n",
                "the file that was no plan file was replaced: {result:?}"
            );
        }

        /// The plan file is moved to `<file>.sent` so that it is sent once.
        /// In a directory that others can write (and that has no sticky bit)
        /// another user can move `<file>.sent` back, or put an older signed
        /// plan of the last 24 hours in the place of a new one, without
        /// reading either file. `read` checks the mode of the file and not
        /// of its directory, so such a plan is accepted.
        #[cfg(unix)]
        #[test]
        fn rev2_sec_a_plan_in_a_directory_others_can_write_is_refused() {
            use std::os::unix::fs::PermissionsExt;
            let dir = crate::scratch::Scratch::new("rev2-sec-plan-dir");
            let open = dir.join("open");
            std::fs::create_dir_all(&open).unwrap();
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
            let path = open.join("plan.json");
            write(&path, &empty_plan(), 1, b"key").unwrap();
            let read = read(&path);
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                read.is_err(),
                "a plan file in a directory others can write was read"
            );
        }
    }

    // Third security review (fix pass of item 44, 2026-12-23). Goes into
    // `mod tests` of src/planfile.rs, at its end, after `mod rev2_sec`.
    mod rev3_sec {
        use super::*;

        fn empty_plan() -> Plan {
            Plan {
                source: ("snapshot".to_string(), "1".to_string()),
                target: ("tenant:lab".to_string(), "2".to_string()),
                ops: Vec::new(),
                notes: Vec::new(),
                warnings: Vec::new(),
                tenant_ids: TenantIds::new(),
                sent: Default::default(),
                info: Vec::new(),
                quiet: BTreeMap::new(),
            }
        }

        /// `read` takes a plan from a directory with the sticky bit that
        /// others can write (`/tmp`), because there another user can neither
        /// rename nor remove the file. Another user can still make a hard
        /// link there: where the kernel does not restrict links to files of
        /// other users (Linux with `fs.protected_hardlinks=0`, the kernel's
        /// own default, and macOS and the BSDs), `ln plan.json.sent
        /// plan.json` brings a sent plan back without reading it, and the
        /// link is a regular file of the owner with mode 600 that passes
        /// every check of `read`. A plan file with more than one link is not
        /// the file `write` left (it removes its second name).
        #[cfg(unix)]
        #[test]
        fn rev3_sec_a_plan_file_with_a_second_link_is_refused() {
            let dir = crate::scratch::Scratch::new("rev3-sec-plan-link");
            std::fs::create_dir_all(&*dir).unwrap();
            let path = dir.join("plan.json");
            write(&path, &empty_plan(), 1, b"key").unwrap();
            // The control: the file `write` left has one name and is read.
            assert!(read(&path).is_ok());
            consume(&path).unwrap();
            std::fs::hard_link(dir.join("plan.json.sent"), &path).unwrap();
            assert!(
                read(&path).is_err(),
                "a sent plan that a hard link brought back was read"
            );
        }
    }
}

/// Review of the fix pass (release review 2).
#[cfg(test)]
mod revrel;

/// Review of the record of sent secrets (release review 5).
#[cfg(test)]
mod rev5b;
