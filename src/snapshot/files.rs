use super::{
    check_folders, check_snippets, check_tenant, put_unread_parents, string_list,
    unread_parents_from, Manifest, UnreadParents,
};
use crate::error::{bail, Context, Result};
use crate::json::{self, Value};
use crate::text;
use crate::yaml;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const MANIFEST: &str = "manifest.yaml";

/// Directory under the snapshot root that holds one directory per snippet.
/// `folders::dir_name` encodes a folder of this name, so no folder directory
/// can take its place.
pub const SNIPPETS_DIR: &str = "snippets";

/// The directory of a snippet's files relative to the snapshot root, also
/// the key of those files in a snapshot held in memory. A folder directory
/// has no `/`, so the two never collide.
pub fn snippet_dir(dir: &str) -> String {
    format!("{SNIPPETS_DIR}/{dir}")
}

/// Directory under the snapshot root that holds one directory per
/// tenant-level API. `folders::dir_name` encodes a folder of this name, so no
/// folder directory can take its place.
pub const TENANT_DIR: &str = "tenant";

/// The directory of an API's files relative to the snapshot root, also the
/// key of those files in a snapshot held in memory.
pub fn tenant_dir(api: &str) -> String {
    format!("{TENANT_DIR}/{api}")
}

/// Manifest file name of snapshots written before item 5.
pub const OLD_MANIFEST: &str = "manifest.json";

/// A path as error messages print it, with control and bidi characters
/// escaped.
fn shown(path: impl AsRef<Path>) -> String {
    text::printable(&path.as_ref().display().to_string())
}

fn collection_path(dir: &Path, name: &str) -> std::path::PathBuf {
    dir.join(format!("{name}.yaml"))
}

/// The most bytes one snapshot file may hold. The largest file of a full
/// export of the lab tenant is far below it; the cap keeps a sparse file or
/// a device from filling memory before the parser sees a byte.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Reads one snapshot file as text, `Ok(None)` when nothing is at `path`.
/// A symbolic link, anything that is no regular file, and a file of more
/// than `MAX_FILE_BYTES` are errors, so a snapshot can neither make a
/// reader take another directory's file for its own nor read a device. The
/// file that is opened must be the one that was checked.
fn read_file(path: &Path) -> Result<Option<String>> {
    use std::io::Read;
    let checked = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", shown(path))),
    };
    if checked.file_type().is_symlink() {
        bail!(
            "read {}: it is a symbolic link, and a snapshot file must be a regular file of the \
             snapshot",
            shown(path)
        );
    }
    if !checked.is_file() {
        bail!("read {}: it is no regular file", shown(path));
    }
    if checked.len() > MAX_FILE_BYTES {
        bail!(
            "read {}: the file has {} bytes, and a snapshot file may have at most {MAX_FILE_BYTES}",
            shown(path),
            checked.len()
        );
    }
    let file = std::fs::File::open(path).with_context(|| format!("read {}", shown(path)))?;
    let opened = file
        .metadata()
        .with_context(|| format!("read {}", shown(path)))?;
    if !same_file(&checked, &opened) {
        bail!("read {}: the file changed while it was opened", shown(path));
    }
    let mut raw = String::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("read {}", shown(path)))?;
    if raw.len() as u64 > MAX_FILE_BYTES {
        bail!(
            "read {}: the file has more than {MAX_FILE_BYTES} bytes, the most a snapshot file \
             may have",
            shown(path)
        );
    }
    Ok(Some(raw))
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino() && b.is_file()
}

#[cfg(not(unix))]
fn same_file(_: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    b.is_file()
}

/// Whether `rel` (parts joined with `/`) below `root` is a directory,
/// looked at part by part without following a symbolic link: `Ok(false)`
/// when a part is missing, and an error for a link or a part that is no
/// directory. `root` itself may be a link.
pub fn real_dir(root: &Path, rel: &str) -> Result<bool> {
    let mut at = root.to_path_buf();
    for part in rel.split('/') {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() => bail!(
                "{}: it is a symbolic link, and a snapshot directory must be a directory of the \
                 snapshot",
                shown(&at)
            ),
            Ok(m) if m.is_dir() => {}
            Ok(_) => bail!("{}: it is no directory", shown(&at)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).with_context(|| format!("read {}", shown(&at))),
        }
    }
    Ok(true)
}

/// Reads the collection file `rel/name.yaml` of a snapshot whose manifest
/// may have a file list (`files`). Without one this is
/// `read_collection_in`. With one, a file the list names must exist, a
/// file it does not name must not exist, and a file the list leaves out
/// reads as an empty collection when `held` says the manifest holds that
/// collection there, and as no file otherwise.
pub fn read_listed(
    root: &Path,
    rel: &str,
    name: &str,
    files: Option<&[String]>,
    held: bool,
) -> Result<Option<Vec<Value>>> {
    let Some(files) = files else {
        return read_collection_in(root, rel, name);
    };
    let path = format!("{rel}/{name}.yaml");
    let listed = files.binary_search(&path).is_ok();
    let found = read_collection_in(root, rel, name)?;
    let shown = || text::printable(&root.join(&path).display().to_string());
    match (listed, found) {
        (true, Some(items)) => Ok(Some(items)),
        (true, None) => bail!(
            "{}: manifest.yaml lists this file, and the snapshot does not have it; the \
             snapshot is incomplete, so export it again",
            shown()
        ),
        (false, Some(_)) => bail!(
            "{}: the file list of manifest.yaml does not name this file, so it does not belong \
             to the snapshot; remove it or export again",
            shown()
        ),
        (false, None) => Ok(held.then(Vec::new)),
    }
}

/// `read_collection_if_present` for the directory `rel` below `root`,
/// which `real_dir` checks first; a missing directory holds no file.
pub fn read_collection_in(root: &Path, rel: &str, name: &str) -> Result<Option<Vec<Value>>> {
    match real_dir(root, rel)? {
        true => read_collection_if_present(&root.join(rel), name),
        false => Ok(None),
    }
}

/// The file in a tenant-level API's directory that names, for a snapshot
/// that leaves out what SCM ships with (`Manifest::without_predefined`),
/// the objects of each collection of that API it left out: a mapping from
/// a collection name to the sorted keys (`TenantCollection::key_of`) of
/// those objects, the objects below a locked parent included. Every
/// collection the API was read for is in it, also with an empty list. A
/// test pins that no `TenantCollection` is called `left_out`, so the file
/// never takes the place of a collection file.
pub const LEFT_OUT_FILE: &str = "left_out";

/// The keys of the left-out objects of one API, by collection.
pub type LeftOutKeys = BTreeMap<String, Vec<String>>;

/// Writes `tenant/<api>/left_out.yaml` into `dir`, the API's directory.
pub fn write_left_out(dir: &Path, keys: &LeftOutKeys) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = collection_path(dir, LEFT_OUT_FILE);
    let map: BTreeMap<String, Value> = keys
        .iter()
        .map(|(c, names)| {
            let mut sorted: Vec<&String> = names.iter().collect();
            sorted.sort();
            sorted.dedup();
            let list = sorted
                .into_iter()
                .map(|n| Value::from(n.as_str()))
                .collect();
            (c.clone(), Value::Array(list))
        })
        .collect();
    let out = yaml::emit(&Value::Object(map));
    std::fs::write(&path, out).with_context(|| format!("write {}", shown(&path)))
}

/// Reads the left-out keys of one API from `dir`, its directory: `None`
/// when the file is missing. A file that is no mapping of collection names
/// to lists of strings is an error.
pub fn read_left_out(dir: &Path) -> Result<Option<BTreeMap<String, BTreeSet<String>>>> {
    let path = collection_path(dir, LEFT_OUT_FILE);
    let Some(raw) = read_file(&path)? else {
        return Ok(None);
    };
    let parsed = yaml::parse(&raw).with_context(|| format!("parse {}", shown(&path)))?;
    let Value::Object(map) = parsed else {
        bail!(
            "parse {}: expected a mapping of collection names to lists of keys",
            shown(&path)
        );
    };
    let mut found = BTreeMap::new();
    for (collection, keys) in map {
        let keys = string_list(&keys).with_context(|| {
            format!(
                "parse {}: the entry of a collection is not a list of strings",
                shown(&path)
            )
        })?;
        found.insert(collection, keys.into_iter().collect());
    }
    Ok(Some(found))
}

pub fn write_collection(dir: &Path, name: &str, items: &[Value]) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = collection_path(dir, name);
    let out = yaml::emit(&Value::Array(items.to_vec()));
    std::fs::write(&path, out).with_context(|| format!("write {}", shown(&path)))
}

/// Test builds: turns a snapshot with a file list into one of the older
/// form, which writes every file: each collection the manifest holds in a
/// folder, a snippet, or a tenant-level API gets an empty file where it has
/// none, and the manifest loses `files` and its marker. Tests that edit a
/// manifest by hand into an older form start from this.
#[cfg(test)]
pub fn write_every_file(root: &Path) {
    let (mut m, children) = read_manifest_marked(root).unwrap();
    let Some(files) = m.files.take() else { return };
    let write = |rel: String, name: &str| {
        if files.binary_search(&format!("{rel}/{name}.yaml")).is_err() {
            write_collection(&root.join(&rel), name, &[]).unwrap();
        }
    };
    for entry in &m.folders {
        for c in crate::client::all_collections() {
            if m.may_hold(c.name)
                && c.serves(&entry.name)
                && !entry.unavailable.iter().any(|u| u == c.name)
            {
                write(entry.dir.clone(), c.name);
            }
        }
    }
    if let Some(snippets) = &m.snippets {
        for entry in &snippets.exported {
            for name in snippets.held() {
                write(snippet_dir(&entry.dir), name);
            }
        }
    }
    for entry in m.tenant.iter().flatten() {
        for c in entry.collections.iter().filter(|c| entry.holds(c)) {
            write(tenant_dir(&entry.api), c);
        }
    }
    write_manifest_marked(root, &m, children).unwrap();
}

/// Test builds: reads a collection file. A missing file that the file
/// list of the snapshot's manifest (`files`, found one or two directories
/// up) leaves out reads as empty where the manifest holds the collection,
/// as `read_listed` reads it.
#[cfg(test)]
pub fn read_collection(dir: &Path, name: &str) -> Result<Vec<Value>> {
    let path = collection_path(dir, name);
    if !path.exists() {
        for root in dir.ancestors().skip(1).take(2) {
            if !root.join(MANIFEST).exists() {
                continue;
            }
            let m = read_manifest(root)?;
            let Some(files) = &m.files else { break };
            let rel = dir
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let held = if let Some(api) = rel.strip_prefix("tenant/") {
                m.tenant_entry(api).is_some_and(|e| e.holds(name))
            } else if let Some(d) = rel.strip_prefix("snippets/") {
                m.snippets.as_ref().is_some_and(|s| {
                    s.exported.iter().any(|e| e.dir == d) && s.held().contains(&name)
                })
            } else {
                m.folders.iter().find(|f| f.dir == rel).is_some_and(|f| {
                    m.may_hold(name)
                        && !f.unavailable.iter().any(|u| u == name)
                        && crate::client::collection_named(name)
                            .is_some_and(|(_, c)| c.serves(&f.name))
                })
            };
            if held && files.binary_search(&format!("{rel}/{name}.yaml")).is_err() {
                return Ok(Vec::new());
            }
        }
    }
    let raw = read_file(&path)?
        .ok_or_else(not_found)
        .with_context(|| format!("read {}", shown(&path)))?;
    parse_collection(&path, &raw)
}

fn not_found() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::NotFound)
}

/// Like `read_collection`, but a missing file is `Ok(None)`. Every other read
/// or parse error is returned, so a corrupt file never reads as an empty one.
/// A missing file next to a `<name>.json` from an older version is an error
/// too, so a half-converted snapshot does not read as empty.
pub fn read_collection_if_present(dir: &Path, name: &str) -> Result<Option<Vec<Value>>> {
    let path = collection_path(dir, name);
    let Some(raw) = read_file(&path)? else {
        let old = dir.join(format!("{name}.json"));
        if old.is_file() {
            bail!(
                "read {}: not found, but {} is there, so this folder holds JSON files from an \
                 older scmuggler; snapshots are YAML now, so export it again",
                shown(&path),
                shown(&old)
            );
        }
        return Ok(None);
    };
    parse_collection(&path, &raw).map(Some)
}

fn parse_collection(path: &Path, raw: &str) -> Result<Vec<Value>> {
    let Value::Array(items) = yaml::parse(raw).with_context(|| format!("parse {}", shown(path)))?
    else {
        bail!(
            "parse {}: expected a YAML sequence of mappings",
            shown(path)
        );
    };
    if let Some(i) = items.iter().position(|v| v.as_object().is_none()) {
        bail!(
            "parse {}: expected a YAML sequence of mappings, but item {i} is not a mapping",
            shown(path)
        );
    }
    Ok(items)
}

pub fn write_manifest(dir: &Path, m: &Manifest) -> Result<()> {
    write_manifest_marked(dir, m, false)
}

/// The manifest key that says the folders of `filter` were exported with
/// every folder below them (an export with `--folder` and without
/// `--no-children`), so a folder the tenant later adds below one of them is
/// in the scope of the snapshot. It is written only next to a `filter`, as
/// `true`. A reader that does not know it reads only the folders `filter`
/// lists, as before.
pub const FILTER_CHILDREN: &str = "filter_children";

/// `write_manifest`, with `FILTER_CHILDREN` when `filter_children` is set
/// and the manifest has a `filter`.
pub fn write_manifest_marked(dir: &Path, m: &Manifest, filter_children: bool) -> Result<()> {
    write_manifest_with(dir, m, filter_children, &UnreadParents::new())
}

/// `write_manifest_marked`, with the parents the export did not read a
/// collection for (`UNREAD_PARENTS`) when there are any.
pub fn write_manifest_with(
    dir: &Path,
    m: &Manifest,
    filter_children: bool,
    unread: &UnreadParents,
) -> Result<()> {
    check_folders(&m.folders).context("write manifest.yaml")?;
    check_snippets(m).context("write manifest.yaml")?;
    check_tenant(m).context("write manifest.yaml")?;
    let mut value = m.to_value();
    if let (true, false, Value::Object(map)) = (filter_children, m.filter.is_empty(), &mut value) {
        map.insert(FILTER_CHILDREN.into(), Value::Bool(true));
    }
    put_unread_parents(&mut value, unread);
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join(MANIFEST), yaml::emit(&value)).context("write manifest.yaml")
}

pub fn read_manifest(dir: &Path) -> Result<Manifest> {
    read_manifest_marked(dir).map(|(m, _)| m)
}

/// `read_manifest`, and whether the manifest has `FILTER_CHILDREN`. A value
/// other than a boolean, and the key without a `filter`, fail to load.
pub fn read_manifest_marked(dir: &Path) -> Result<(Manifest, bool)> {
    read_manifest_with(dir).map(|(m, children, _)| (m, children))
}

/// `read_manifest_marked`, and the parents the snapshot did not read a
/// collection for (`UNREAD_PARENTS`).
pub fn read_manifest_with(dir: &Path) -> Result<(Manifest, bool, UnreadParents)> {
    let path = dir.join(MANIFEST);
    let raw = match read_file(&path)? {
        Some(raw) => raw,
        None if dir.join(OLD_MANIFEST).is_file() => {
            bail!(
                "read {}: not found, but {OLD_MANIFEST} is there, so this is a JSON snapshot \
                 from an older scmuggler; snapshots are YAML now, so export it again",
                shown(&path)
            );
        }
        None => return Err(not_found()).with_context(|| format!("read {}", shown(&path))),
    };
    let parse_context = || format!("parse {}", shown(&path));
    let v = yaml::parse(&raw).with_context(parse_context)?;
    let m = Manifest::from_value(&v).with_context(parse_context)?;
    let children = match v.get(FILTER_CHILDREN) {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!(
            "{}: \"{FILTER_CHILDREN}\" is not a boolean",
            parse_context()
        ),
    };
    if children && m.filter.is_empty() {
        bail!(
            "{}: \"{FILTER_CHILDREN}\" is set, and there is no \"filter\"",
            parse_context()
        );
    }
    let unread = unread_parents_from(&v).with_context(parse_context)?;
    Ok((m, children, unread))
}

/// Reads the manifest of a snapshot written before item 5 (`manifest.json`).
/// Collections of such a snapshot are not readable any more; this exists so
/// `export` can tell an old snapshot from an unrelated directory.
pub fn read_old_manifest(dir: &Path) -> Result<Manifest> {
    let path = dir.join(OLD_MANIFEST);
    let raw = read_file(&path)?
        .ok_or_else(not_found)
        .with_context(|| format!("read {}", shown(&path)))?;
    let parse_context = || format!("parse {}", shown(&path));
    let v = json::parse(&raw).with_context(parse_context)?;
    Manifest::from_value(&v).with_context(parse_context)
}
