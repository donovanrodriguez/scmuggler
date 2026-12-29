use super::{FIRST_COLLECTIONS, MANIFEST, OLD_MANIFEST, SNIPPETS_DIR, TENANT_DIR};
use crate::error::{bail, Context, Result};
use crate::json::{self, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// One exported folder: its name in the tenant and the directory that holds
/// its collection files. The two differ when the name is not usable as a
/// directory name (see `folders::dir_name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderEntry {
    pub name: String,
    pub dir: String,
    /// The folder's name in the tenant's folders listing, when it differs
    /// from `name` (`Prisma Access` for `Shared`). `diff --folder` accepts it.
    pub listed_as: Option<String>,
    /// Collections the API refused to list for this folder. They have no
    /// file, and that does not mean the collection is empty, so `diff` does
    /// not compare them.
    pub unavailable: Vec<String>,
}

impl FolderEntry {
    /// A folder whose name is also its directory name.
    #[cfg(test)]
    pub fn plain(name: &str) -> Self {
        FolderEntry {
            name: name.to_string(),
            dir: name.to_string(),
            listed_as: None,
            unavailable: Vec::new(),
        }
    }

    fn to_value(&self) -> Value {
        let mut m = json::Map::new();
        m.insert("name".into(), self.name.as_str().into());
        m.insert("dir".into(), self.dir.as_str().into());
        if let Some(listed) = &self.listed_as {
            m.insert("listed_as".into(), listed.as_str().into());
        }
        if !self.unavailable.is_empty() {
            m.insert("unavailable".into(), strings(&self.unavailable));
        }
        Value::Object(m)
    }

    /// A bare string is the form written before item 8: the name is the
    /// directory name.
    fn from_value(v: &Value) -> Option<Self> {
        if let Some(name) = v.as_str() {
            return Some(FolderEntry {
                name: name.to_string(),
                dir: name.to_string(),
                listed_as: None,
                unavailable: Vec::new(),
            });
        }
        v.as_object()?;
        Some(FolderEntry {
            name: v.get("name")?.as_str()?.to_string(),
            dir: v.get("dir")?.as_str()?.to_string(),
            listed_as: match v.get("listed_as") {
                None => None,
                Some(listed) => Some(listed.as_str()?.to_string()),
            },
            unavailable: match v.get("unavailable") {
                None => Vec::new(),
                Some(list) => string_list(list)?,
            },
        })
    }
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| s.as_str().into()).collect())
}

pub(super) fn string_list(v: &Value) -> Option<Vec<String>> {
    v.as_array()?
        .iter()
        .map(|s| s.as_str().map(str::to_string))
        .collect()
}

/// One snippet whose objects and rules the snapshot holds, in
/// `snippets/<dir>/<collection>.yaml` (see `Snippets::collections`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnippetEntry {
    pub name: String,
    pub dir: String,
}

/// What a snapshot records about snippets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snippets {
    /// The snippets attached to each config folder of the tenant, by folder
    /// name, for every folder that has one, exported or not. A rule listing
    /// holds one marker per attached snippet that has rules (see
    /// `is_marker`), and this map is what tells a marker from a rule.
    pub attached: BTreeMap<String, Vec<String>>,
    /// The snippets the snapshot holds files of, by name: the ones
    /// attached to an exported folder or a folder above it, the ones with a
    /// marker in an exported rule listing, and, in an export of the whole
    /// tenant, every snippet that is not predefined or read-only.
    pub exported: Vec<SnippetEntry>,
    /// Snippets the export wanted and the API refused to list.
    pub skipped: Vec<String>,
    /// The collections each exported snippet has a file of (see
    /// `client::snippet_collections`). Empty stands for `security-rules`
    /// alone, which is what a snapshot from before item 18 holds; one from
    /// before item 20 lists the ten rule collections.
    pub collections: Vec<String>,
}

impl Snippets {
    /// The collections each exported snippet has a file of.
    pub fn held(&self) -> Vec<&str> {
        match self.collections.is_empty() {
            true => vec![crate::client::SNIPPET_SECURITY_RULES],
            false => self.collections.iter().map(String::as_str).collect(),
        }
    }

    pub fn entry(&self, name: &str) -> Option<&SnippetEntry> {
        self.exported.iter().find(|e| e.name == name)
    }
}

/// What a snapshot holds of one tenant-level API (`scope::TenantApi`), in
/// `tenant/<api>/<collection>.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantEntry {
    pub api: String,
    /// Every collection the export asked the API for.
    pub collections: Vec<String>,
    /// The ones the API refused to list. They have no file, and that does
    /// not mean the collection is empty.
    pub unavailable: Vec<String>,
}

impl TenantEntry {
    /// True when the snapshot has a file for `collection`.
    pub fn holds(&self, collection: &str) -> bool {
        self.collections.iter().any(|c| c == collection)
            && !self.unavailable.iter().any(|c| c == collection)
    }

    /// True when the entry has a directory: the API listed something.
    pub fn has_dir(&self) -> bool {
        self.collections.iter().any(|c| self.holds(c))
    }
}

/// The `api` of the `tenant` entry that every converted manifest holds next
/// to `converted_from`. It is no plain name, so a reader since item 16 that
/// does not know it refuses the manifest (`check_tenant`), and an older
/// scmuggler cannot import a converted snapshot without the guards that
/// `converted_from` turns on. The entry has no collections.
pub const CONVERTED_MARKER: &str = "Converted_From_Panorama";

/// The `api` of the `tenant` entry that every manifest with a
/// `snippet_filter` holds. As `CONVERTED_MARKER`, it is no plain name, so a
/// scmuggler that does not know `snippet_filter` refuses the manifest and
/// cannot read the definitions of a few snippets as those of the whole
/// tenant, or a snapshot without folders as a tenant without folders.
pub const SNIPPET_MARKER: &str = "Limited_To_Snippets";

/// The `api` of the `tenant` entry that every manifest with `predefined:
/// left_out` holds. As the two markers above, it is no plain name, so a
/// scmuggler that does not know the key refuses the manifest: it would
/// report every predefined object the other side of a diff holds as added
/// or deleted (seen with the binary of the commit before this key).
pub const PREDEFINED_MARKER: &str = "Without_Predefined";

/// The `api` of the `tenant` entry that every manifest with `files` holds.
/// As the markers above, it is no plain name, so a scmuggler that does not
/// know `files` refuses the manifest: it would take a missing empty file
/// for a damaged snapshot or, in an older form, for a collection that was
/// never exported.
pub const FILES_MARKER: &str = "Empty_Files_Left_Out";

/// The `api` of the `tenant` entry that every manifest with `secrets: kept`
/// holds. As the markers above, it is no plain name, so a scmuggler that
/// does not know the key refuses the manifest: its export would put the
/// placeholder over the stored secrets, and its `diff` would print them.
pub const SECRETS_MARKER: &str = "Secrets_Kept";

/// The value of the manifest key `secrets` in a snapshot that holds the
/// stored form of secrets (every export keeps them). The key has no other
/// value.
pub const SECRETS_KEPT: &str = "kept";

/// The value of `secrets` in a snapshot that also holds, at the secret
/// paths of its tenant-level collections, whatever the API listed there
/// (`Manifest::tenant_secrets`). A scmuggler that knows only `kept` refuses
/// the value, so it never prints such a file.
pub const SECRETS_ALL: &str = "all";

/// The value of the manifest key `predefined` in a snapshot that leaves
/// out what SCM ships with. The key has no other value.
pub const PREDEFINED_LEFT_OUT: &str = "left_out";

/// What counts as content SCM ships with, for a snapshot that leaves it
/// out and for a comparison with such a snapshot. In a folder's listing it
/// is an item whose `snippet` field names a locked snippet (the snippet
/// definitions say which are locked) or one of `client::LOCKED_SNIPPETS`,
/// the two names the predefined catalogs carry. A snippet marker has no
/// `snippet` field, so it is never one. At the tenant level it is what
/// `scope::TenantCollection::ships` says.
#[derive(Debug, Clone, Default)]
pub struct Shipped {
    snippets: BTreeSet<String>,
}

impl Shipped {
    /// With the locked snippets `names` holds next to the two fixed ones.
    pub fn with(names: impl IntoIterator<Item = String>) -> Self {
        let fixed = crate::client::LOCKED_SNIPPETS.iter().map(|n| n.to_string());
        Shipped {
            snippets: fixed.chain(names).collect(),
        }
    }

    /// The names of the snippets that count as shipped, sorted.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.snippets.iter().map(String::as_str)
    }

    /// True when the snippet `name` is one SCM ships with.
    pub fn snippet(&self, name: &str) -> bool {
        self.snippets.contains(name)
    }

    /// True when `item` of a folder's listing comes from such a snippet.
    pub fn folder_item(&self, item: &Value) -> bool {
        let snippet = item.get("snippet").and_then(Value::as_str);
        snippet.is_some_and(|name| self.snippet(name))
    }

    /// The locked snippets a tenant's snippet definitions name, sorted.
    pub fn locked_snippets(definitions: &[Value]) -> Vec<String> {
        let Some(c) = crate::scope::SETUP.collection(crate::scope::SETUP_SNIPPETS) else {
            return Vec::new();
        };
        let locked = definitions.iter().filter(|d| c.holds(d) && c.is_locked(d));
        let names: BTreeSet<&str> = locked.filter_map(|d| c.name_of(d)).collect();
        names.into_iter().map(str::to_string).collect()
    }
}

/// Keys a snippet marker can carry in a raw listing. `id` and `position`
/// are stripped before a snapshot is written. `policy_type` was seen on
/// security rule markers, `snippet_ref` on SD-WAN ones, and `loc` and
/// `type` on the one network packet broker marker of the lab tenant.
pub(super) const MARKER_KEYS: &[&str] = &[
    "folder",
    "id",
    "loc",
    "name",
    "policy_type",
    "position",
    "snippet_ref",
    "type",
];

/// True when `item`, listed for `listed_folder` in a security-rule
/// collection, is a snippet marker and not a rule: it has no key outside
/// `MARKER_KEYS`, and its `name` is a snippet attached to the folder its
/// `folder` field names. The API puts such an item where the rules of that
/// snippet sit in the rulebase.
pub fn is_marker(
    attached: &BTreeMap<String, Vec<String>>,
    item: &Value,
    listed_folder: &str,
) -> bool {
    let Some(fields) = item.as_object() else {
        return false;
    };
    let folder = match fields.get("folder") {
        None => listed_folder,
        Some(Value::String(f)) => f.as_str(),
        Some(_) => return false,
    };
    let Some(name) = fields.get("name").and_then(Value::as_str) else {
        return false;
    };
    fields.keys().all(|k| MARKER_KEYS.contains(&k.as_str()))
        && attached
            .get(folder)
            .is_some_and(|names| names.iter().any(|n| n == name))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub tsg_id: String,
    pub exported_at: String,
    pub tool_version: String,
    /// Exported folders, parents before children.
    pub folders: Vec<FolderEntry>,
    /// Folders the tenant lists but the API refused every collection for.
    /// They have no directory, and `diff` does not compare them.
    pub skipped_folders: Vec<String>,
    /// The folders the export was limited to with `--folder`; empty for an
    /// export of every folder. A folder that a filtered snapshot does not
    /// list was not exported, which says nothing about the tenant.
    pub filter: Vec<String>,
    /// Collections whose files keep the order the server listed them in
    /// (the rulebases). Empty in a snapshot written before item 9, which
    /// sorted every collection by name, so its files say nothing about
    /// rule order and `diff` does not compare it.
    pub ordered_collections: Vec<String>,
    /// Every collection the export asked for in each folder. A listed
    /// collection has a file in every folder that does not name it under
    /// `unavailable`, so a missing file means a damaged snapshot. Empty in
    /// a snapshot written before item 11; there a missing file can also
    /// mean the export did not know the collection, so `diff` does not
    /// compare it.
    pub collections: Vec<String>,
    /// True when `folders` was read in the form used before item 8, a list
    /// of bare strings. Such an export covered only the folders it lists,
    /// so, as with `filter`, a folder it lacks was not exported. Never
    /// written: `to_value` always writes the mapping form.
    pub before_discovery: bool,
    /// Snippet data, written since item 9.5. `None` in an older snapshot:
    /// it holds no snippet rules, and its rule files cannot tell a snippet
    /// marker from a rule the API listed without content.
    pub snippets: Option<Snippets>,
    /// Tenant-level config, one entry per API the export asked, written
    /// since item 16. `None` in an older snapshot and in an export limited
    /// with `--folder`: such a snapshot holds no tenant-level data, which
    /// says nothing about the tenant.
    pub tenant: Option<Vec<TenantEntry>>,
    /// Where the snapshot came from when it was not exported from a tenant
    /// (`panorama` for `convert`). Such a snapshot holds only what it
    /// converted, so `diff` does not compare what only the other side holds
    /// and `import` never deletes and never updates a tenant-level object.
    /// `None` for an export.
    pub converted_from: Option<String>,
    /// The snippets an export was limited to with `--snippet`; empty for an
    /// export without it. Such a snapshot holds the definitions of these
    /// snippets alone, so a snippet it does not name was not looked for,
    /// which says nothing about the tenant. With an empty `filter` it holds
    /// no folder either.
    pub snippet_filter: Vec<String>,
    /// `Some` for a snapshot that leaves out what SCM ships with (the
    /// default of an export; see `Shipped`), with the names of the locked
    /// snippets the tenant had when it was read, sorted. Such a snapshot
    /// holds no object of those snippets, no directory for them, and no
    /// locked tenant-level object but the folder definitions, which says
    /// nothing about the tenant. `None` for a snapshot that holds that
    /// content: one written with `--with-predefined`, by a version from
    /// before the key, or by `convert`.
    pub without_predefined: Option<Vec<String>>,
    /// True for a snapshot that holds secrets in the form the API stores
    /// them (an export; key `secrets: kept` with the marker
    /// `SECRETS_MARKER`). Only such a snapshot is read with those values,
    /// and only its import sends them.
    pub secrets_kept: bool,
    /// True for a snapshot whose tenant-level files hold what the API
    /// listed at their secret paths (`secrets: all`). Never without
    /// `secrets_kept`.
    pub tenant_secrets: bool,
    /// `Some` for a snapshot that writes a collection file only when it
    /// holds an item (the default since the change after item 34), with the
    /// path of every collection file it wrote (`<dir>/<collection>.yaml`
    /// below the snapshot root), sorted. A collection the manifest says a
    /// place holds and whose file the list does not name is empty there;
    /// a file the list names must exist, and a file it does not name must
    /// not, so a lost file is never read as an empty collection. `None`
    /// for a snapshot that writes every file, empty ones included.
    pub files: Option<Vec<String>>,
}

impl Manifest {
    pub(super) fn to_value(&self) -> Value {
        let mut m = json::Map::new();
        m.insert("tsg_id".into(), self.tsg_id.as_str().into());
        m.insert("exported_at".into(), self.exported_at.as_str().into());
        m.insert("tool_version".into(), self.tool_version.as_str().into());
        let folders = self.folders.iter().map(FolderEntry::to_value).collect();
        m.insert("folders".into(), Value::Array(folders));
        if !self.skipped_folders.is_empty() {
            m.insert("skipped_folders".into(), strings(&self.skipped_folders));
        }
        if !self.filter.is_empty() {
            m.insert("filter".into(), strings(&self.filter));
        }
        if !self.ordered_collections.is_empty() {
            m.insert(
                "ordered_collections".into(),
                strings(&self.ordered_collections),
            );
        }
        if !self.collections.is_empty() {
            m.insert("collections".into(), strings(&self.collections));
        }
        if let Some(snippets) = &self.snippets {
            let attached = snippets.attached.iter().map(|(folder, names)| {
                let mut e = json::Map::new();
                e.insert("folder".into(), folder.as_str().into());
                e.insert("snippets".into(), strings(names));
                Value::Object(e)
            });
            m.insert("attached_snippets".into(), Value::Array(attached.collect()));
            if !snippets.exported.is_empty() {
                let exported = snippets.exported.iter().map(|s| {
                    let mut e = json::Map::new();
                    e.insert("name".into(), s.name.as_str().into());
                    e.insert("dir".into(), s.dir.as_str().into());
                    Value::Object(e)
                });
                m.insert("snippets".into(), Value::Array(exported.collect()));
            }
            if !snippets.skipped.is_empty() {
                m.insert("skipped_snippets".into(), strings(&snippets.skipped));
            }
            if snippets.held() != [crate::client::SNIPPET_SECURITY_RULES] {
                m.insert("snippet_collections".into(), strings(&snippets.collections));
            }
        }
        if !self.snippet_filter.is_empty() {
            m.insert("snippet_filter".into(), strings(&self.snippet_filter));
        }
        let marker = |api: &str| TenantEntry {
            api: api.to_string(),
            collections: Vec::new(),
            unavailable: Vec::new(),
        };
        let mut markers = Vec::new();
        if self.converted_from.is_some() {
            markers.push(marker(CONVERTED_MARKER));
        }
        if !self.snippet_filter.is_empty() {
            markers.push(marker(SNIPPET_MARKER));
        }
        if let Some(locked) = &self.without_predefined {
            m.insert("predefined".into(), PREDEFINED_LEFT_OUT.into());
            m.insert("predefined_snippets".into(), strings(locked));
            markers.push(marker(PREDEFINED_MARKER));
        }
        if let Some(files) = &self.files {
            m.insert("files".into(), strings(files));
            markers.push(marker(FILES_MARKER));
        }
        if self.secrets_kept {
            let mode = match self.tenant_secrets {
                true => SECRETS_ALL,
                false => SECRETS_KEPT,
            };
            m.insert("secrets".into(), mode.into());
            markers.push(marker(SECRETS_MARKER));
        }
        let tenant: Option<Vec<TenantEntry>> = match (&self.tenant, markers.is_empty()) {
            (t, true) => t.clone(),
            (Some(t), false) => Some(t.iter().cloned().chain(markers).collect()),
            (None, false) => Some(markers),
        };
        if let Some(tenant) = &tenant {
            let entries = tenant.iter().map(|t| {
                let mut e = json::Map::new();
                e.insert("api".into(), t.api.as_str().into());
                e.insert("collections".into(), strings(&t.collections));
                if !t.unavailable.is_empty() {
                    e.insert("unavailable".into(), strings(&t.unavailable));
                }
                Value::Object(e)
            });
            m.insert("tenant".into(), Value::Array(entries.collect()));
        }
        if let Some(source) = &self.converted_from {
            m.insert("converted_from".into(), source.as_str().into());
        }
        Value::Object(m)
    }

    /// Unknown keys are ignored so newer manifests stay readable.
    pub(super) fn from_value(v: &Value) -> Result<Self> {
        let field = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .with_context(|| format!("missing or non-string \"{k}\""))
        };
        let before_discovery = v
            .get("folders")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|e| e.as_str().is_some()));
        let (tenant, [marked, limited, without, listed, kept, unread]) = tenant_from(v)?;
        let (secrets_kept, tenant_secrets) = match v.get("secrets") {
            None => (false, false),
            Some(mode) if mode.as_str() == Some(SECRETS_KEPT) => (true, false),
            Some(mode) if mode.as_str() == Some(SECRETS_ALL) => (true, true),
            Some(_) => bail!(
                "\"secrets\" has a value this version of scmuggler does not know (it knows \
                 `{SECRETS_KEPT}` and `{SECRETS_ALL}`)"
            ),
        };
        let without_predefined = match (v.get("predefined"), v.get("predefined_snippets")) {
            (None, None) => None,
            (None, Some(_)) => bail!(
                "the manifest has `predefined_snippets` and lacks `predefined`, so it cannot be \
                 told whether the snapshot leaves predefined content out; export again"
            ),
            (Some(mode), names) => {
                if mode.as_str() != Some(PREDEFINED_LEFT_OUT) {
                    bail!(
                        "\"predefined\" has a value this version of scmuggler does not know \
                         (it knows `{PREDEFINED_LEFT_OUT}`)"
                    );
                }
                let names = names.context(
                    "the manifest has `predefined` and lacks the list `predefined_snippets`; \
                     export again",
                )?;
                Some(
                    string_list(names)
                        .context("\"predefined_snippets\" is not a list of strings")?,
                )
            }
        };
        let files = match v.get("files") {
            None => None,
            Some(list) => Some(string_list(list).context("\"files\" is not a list of strings")?),
        };
        let m = Manifest {
            without_predefined,
            files,
            secrets_kept,
            tenant_secrets,
            snippet_filter: match v.get("snippet_filter") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"snippet_filter\" is not a list of strings")?
                }
            },
            snippets: snippets_from(v)?,
            tenant,
            converted_from: match v.get("converted_from") {
                None => None,
                Some(source) => Some(
                    source
                        .as_str()
                        .context("\"converted_from\" is not a string")?
                        .to_string(),
                ),
            },
            before_discovery,
            tsg_id: field("tsg_id")?,
            exported_at: field("exported_at")?,
            tool_version: field("tool_version")?,
            folders: v
                .get("folders")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().map(FolderEntry::from_value).collect())
                .context(
                    "missing \"folders\" list, or an entry in it is neither a string nor a \
                     mapping with string \"name\" and \"dir\" (and, when present, a string \
                     \"listed_as\" and a list of strings \"unavailable\")",
                )?,
            skipped_folders: match v.get("skipped_folders") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"skipped_folders\" is not a list of strings")?
                }
            },
            filter: match v.get("filter") {
                None => Vec::new(),
                Some(list) => string_list(list).context("\"filter\" is not a list of strings")?,
            },
            ordered_collections: match v.get("ordered_collections") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"ordered_collections\" is not a list of strings")?
                }
            },
            collections: match v.get("collections") {
                None => Vec::new(),
                Some(list) => {
                    string_list(list).context("\"collections\" is not a list of strings")?
                }
            },
        };
        match (m.converted_from.is_some(), marked) {
            (true, false) => bail!(
                "the manifest has `converted_from` and lacks the `tenant` entry \
                 `{CONVERTED_MARKER}` that every converted snapshot holds; convert the config \
                 again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{CONVERTED_MARKER}` and lacks \
                 `converted_from`, so it cannot be told whether it is a converted snapshot; \
                 convert the config again"
            ),
            _ => {}
        }
        if v.get("snippet_filter").is_some() && m.snippet_filter.is_empty() {
            bail!("\"snippet_filter\" names no snippet");
        }
        match (!m.snippet_filter.is_empty(), limited) {
            (true, false) => bail!(
                "the manifest has `snippet_filter` and lacks the `tenant` entry \
                 `{SNIPPET_MARKER}` that every export limited with --snippet writes; export \
                 again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{SNIPPET_MARKER}` and lacks \
                 `snippet_filter`, so it cannot be told which snippets it is limited to; export \
                 again"
            ),
            _ => {}
        }
        match (m.without_predefined.is_some(), without) {
            (true, false) => bail!(
                "the manifest has `predefined` and lacks the `tenant` entry \
                 `{PREDEFINED_MARKER}` that every export without predefined content writes; \
                 export again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{PREDEFINED_MARKER}` and lacks \
                 `predefined`, so it cannot be told whether the snapshot leaves predefined \
                 content out; export again"
            ),
            _ => {}
        }
        match (m.files.is_some(), listed) {
            (true, false) => bail!(
                "the manifest has `files` and lacks the `tenant` entry `{FILES_MARKER}` that \
                 every snapshot with a file list writes; export again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{FILES_MARKER}` and lacks `files`, so it \
                 cannot be told which collection files the snapshot holds; export again"
            ),
            _ => {}
        }
        if m.secrets_kept && m.converted_from.is_some() {
            bail!(
                "the manifest has `secrets` and `converted_from`; a converted snapshot holds no \
                 secret that SCM stored"
            );
        }
        match (m.secrets_kept, kept) {
            (true, false) => bail!(
                "the manifest has `secrets` and lacks the `tenant` entry `{SECRETS_MARKER}` \
                 that every snapshot with secrets holds; export again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{SECRETS_MARKER}` and lacks `secrets`, so \
                 it cannot be told whether the snapshot holds stored secrets; export again"
            ),
            _ => {}
        }
        match (v.get(UNREAD_PARENTS).is_some(), unread) {
            (true, false) => bail!(
                "the manifest has `{UNREAD_PARENTS}` and lacks the `tenant` entry \
                 `{PARENTS_MARKER}` that comes with it; export again"
            ),
            (false, true) => bail!(
                "the manifest has the `tenant` entry `{PARENTS_MARKER}` and lacks \
                 `{UNREAD_PARENTS}`, so it cannot be told which objects the snapshot did not \
                 read; export again"
            ),
            _ => {}
        }
        unread_parents_from(v)?;
        check_folders(&m.folders)?;
        check_snippets(&m)?;
        check_tenant(&m)?;
        check_files(&m)?;
        Ok(m)
    }

    /// True when `item` in a rule listing of `listed_folder` is a snippet
    /// marker. Always false for a manifest without snippet data.
    pub fn is_marker(&self, item: &Value, listed_folder: &str) -> bool {
        self.snippets
            .as_ref()
            .is_some_and(|s| is_marker(&s.attached, item, listed_folder))
    }

    /// True when the snapshot can hold `collection`: the manifest lists it,
    /// or the manifest is from before item 11, lists none, and the
    /// collection is one of the seven that exports of that time wrote.
    pub fn may_hold(&self, collection: &str) -> bool {
        match self.collections.is_empty() {
            true => FIRST_COLLECTIONS.contains(&collection),
            false => self.collections.iter().any(|c| c == collection),
        }
    }

    /// True when the file of `collection` is in the server's order.
    pub fn keeps_order_of(&self, collection: &str) -> bool {
        self.ordered_collections.iter().any(|c| c == collection)
    }

    /// The entry for the folder called `name` in the tenant.
    /// True when the snapshot holds at least one collection file for
    /// `entry`, so its directory must exist. A folder that none of the
    /// exported collections is served for has no file and no directory.
    pub fn expects_files_in(&self, entry: &FolderEntry) -> bool {
        if self.files.is_some() {
            return self.lists_files_in(&entry.dir);
        }
        crate::client::all_collections().any(|c| {
            self.may_hold(c.name)
                && c.serves(&entry.name)
                && !entry.unavailable.iter().any(|u| u == c.name)
        })
    }

    pub fn folder(&self, name: &str) -> Option<&FolderEntry> {
        self.folders.iter().find(|f| f.name == name)
    }

    /// True when the file list (`files`) names a file directly in the
    /// directory `rel`. False for a manifest without a file list.
    pub fn lists_files_in(&self, rel: &str) -> bool {
        self.files.iter().flatten().any(|f| {
            f.strip_prefix(rel)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|name| !name.contains('/'))
        })
    }

    /// The entry for the tenant-level API called `api`.
    pub fn tenant_entry(&self, api: &str) -> Option<&TenantEntry> {
        self.tenant.iter().flatten().find(|t| t.api == api)
    }
}

/// Reads `tenant`: a list of mappings with a string `api`, a list of
/// strings `collections`, and an optional list of strings `unavailable`.
/// The marker entry of a converted snapshot (`CONVERTED_MARKER`) is taken
/// out and reported as the second value, and the one of an export limited
/// with `--snippet` (`SNIPPET_MARKER`) and the one of an export without
/// predefined content (`PREDEFINED_MARKER`) after it, in the order of
/// `MARKERS`; a list that held only markers reads as no `tenant` key.
fn tenant_from(v: &Value) -> Result<(Option<Vec<TenantEntry>>, [bool; 6])> {
    let Some(list) = v.get("tenant") else {
        return Ok((None, [false; 6]));
    };
    let shape = "a mapping with a string \"api\", a list of strings \"collections\", and, when \
                 present, a list of strings \"unavailable\"";
    let entries = list
        .as_array()
        .with_context(|| format!("\"tenant\" is not a list; each entry is {shape}"))?;
    let mut found = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let entry = (|| {
            Some(TenantEntry {
                api: e.get("api")?.as_str()?.to_string(),
                collections: string_list(e.get("collections")?)?,
                unavailable: match e.get("unavailable") {
                    None => Vec::new(),
                    Some(list) => string_list(list)?,
                },
            })
        })();
        found.push(entry.with_context(|| format!("tenant[{i}] is not {shape}"))?);
    }
    let mut seen = [false; 6];
    for (marker, seen) in MARKERS.into_iter().zip(&mut seen) {
        let marked = found.iter().filter(|e| e.api == marker).count();
        if marked > 1 {
            bail!("the `tenant` entry `{marker}` appears more than once");
        }
        if found
            .iter()
            .any(|e| e.api == marker && !(e.collections.is_empty() && e.unavailable.is_empty()))
        {
            bail!("the `tenant` entry `{marker}` lists collections, which it never has");
        }
        *seen = marked == 1;
    }
    found.retain(|e| !MARKERS.contains(&e.api.as_str()));
    match found.is_empty() && seen.contains(&true) {
        true => Ok((None, seen)),
        false => Ok((Some(found), seen)),
    }
}

/// The `tenant` entries that are no API: each marks a manifest key that an
/// older reader must not ignore.
const MARKERS: [&str; 6] = [
    CONVERTED_MARKER,
    SNIPPET_MARKER,
    PREDEFINED_MARKER,
    FILES_MARKER,
    SECRETS_MARKER,
    PARENTS_MARKER,
];

/// The manifest key that lists, for a tenant-level collection whose
/// objects belong to an object of another collection, the parents whose
/// listing the API refused while other parents answered. The snapshot
/// holds nothing of the collection for such a parent, which says nothing
/// about the tenant. It is written only when there is such a parent, with
/// the `tenant` entry `PARENTS_MARKER`.
pub const UNREAD_PARENTS: &str = "unread_parents";

/// The `api` of the `tenant` entry that comes with `UNREAD_PARENTS`. As
/// the other markers, it is no plain name, so a scmuggler that does not
/// know the key refuses the manifest and cannot plan deletes of what the
/// snapshot did not read.
pub const PARENTS_MARKER: &str = "Parents_Not_Read";

/// The parents a side did not read a collection for, by API and
/// collection, sorted.
pub type UnreadParents = BTreeMap<(String, String), Vec<String>>;

/// Reads `UNREAD_PARENTS`: a list of mappings with a string `api`, a
/// string `collection`, and a list of strings `parents` that is not empty.
pub(super) fn unread_parents_from(v: &Value) -> Result<UnreadParents> {
    let mut found = UnreadParents::new();
    let Some(list) = v.get(UNREAD_PARENTS) else {
        return Ok(found);
    };
    let shape = "a mapping with a string \"api\", a string \"collection\", and a list of \
                 strings \"parents\" that is not empty";
    let entries = list
        .as_array()
        .filter(|entries| !entries.is_empty())
        .with_context(|| {
            format!("\"{UNREAD_PARENTS}\" is not a list of entries; each is {shape}")
        })?;
    for (i, e) in entries.iter().enumerate() {
        let entry = (|| {
            let api = e.get("api")?.as_str()?.to_string();
            let collection = e.get("collection")?.as_str()?.to_string();
            let parents = string_list(e.get("parents")?).filter(|p| !p.is_empty())?;
            Some(((api, collection), parents))
        })();
        let (place, mut parents) =
            entry.with_context(|| format!("{UNREAD_PARENTS}[{i}] is not {shape}"))?;
        parents.sort();
        parents.dedup();
        if found.insert(place, parents).is_some() {
            bail!("{UNREAD_PARENTS}[{i}] repeats the api and collection of an earlier entry");
        }
    }
    Ok(found)
}

/// Puts `unread` into the manifest value `m` under `UNREAD_PARENTS`, with
/// the marker entry. Nothing is written for an empty map.
pub(super) fn put_unread_parents(m: &mut Value, unread: &UnreadParents) {
    let Some(map) = m.as_object_mut().filter(|_| !unread.is_empty()) else {
        return;
    };
    let entries = unread.iter().map(|((api, collection), parents)| {
        let mut e = json::Map::new();
        e.insert("api".into(), api.as_str().into());
        e.insert("collection".into(), collection.as_str().into());
        e.insert("parents".into(), strings(parents));
        Value::Object(e)
    });
    map.insert(UNREAD_PARENTS.into(), Value::Array(entries.collect()));
    let mut marker = json::Map::new();
    marker.insert("api".into(), PARENTS_MARKER.into());
    marker.insert("collections".into(), Value::Array(Vec::new()));
    match map.get_mut("tenant") {
        Some(Value::Array(tenant)) => tenant.push(Value::Object(marker)),
        _ => {
            map.insert("tenant".into(), Value::Array(vec![Value::Object(marker)]));
        }
    }
}

/// An API's name becomes a directory name under `tenant/`, so it may hold
/// only lower-case ASCII letters, digits, and `-`, which is what every name
/// in `scope::TENANT_APIS` is made of. Two entries may not share a name.
/// When the snapshot holds tenant-level data, no folder may use the
/// directory `tenant`; `folders::dir_name` never writes that name.
pub(super) fn check_tenant(m: &Manifest) -> Result<()> {
    let Some(tenant) = &m.tenant else {
        return Ok(());
    };
    for (i, entry) in tenant.iter().enumerate() {
        let plain = !entry.api.is_empty()
            && entry
                .api
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !plain {
            bail!(
                "tenant[{i}] has an `api` that is not a plain name (lower-case ASCII letters, \
                 digits, and `-`)"
            );
        }
        if tenant[..i].iter().any(|earlier| earlier.api == entry.api) {
            bail!("tenant[{i}] repeats the `api` of an earlier entry");
        }
    }
    if tenant.iter().any(TenantEntry::has_dir) {
        if let Some(i) = m
            .folders
            .iter()
            .position(|f| f.dir.eq_ignore_ascii_case(TENANT_DIR))
        {
            bail!(
                "folders[{i}] uses the directory `{TENANT_DIR}`, which holds the tenant-level \
                 config of this snapshot"
            );
        }
    }
    Ok(())
}

/// Reads `attached_snippets`, `snippets`, and `skipped_snippets`. The first
/// key says that the snapshot has snippet data; without it the other two
/// are not read.
fn snippets_from(v: &Value) -> Result<Option<Snippets>> {
    let Some(attached) = v.get("attached_snippets") else {
        return Ok(None);
    };
    let text = |e: &Value, k: &str| e.get(k).and_then(Value::as_str).map(str::to_string);
    let mut found = Snippets::default();
    let entries = attached.as_array().context(
        "\"attached_snippets\" is not a list of mappings with a string \"folder\" and a list \
         of strings \"snippets\"",
    )?;
    for (i, e) in entries.iter().enumerate() {
        let pair = text(e, "folder").zip(e.get("snippets").and_then(string_list));
        let (folder, names) = pair.with_context(|| {
            format!(
                "attached_snippets[{i}] is not a mapping with a string \"folder\" and a list of \
                 strings \"snippets\""
            )
        })?;
        if found.attached.insert(folder, names).is_some() {
            bail!("attached_snippets[{i}] repeats the folder of an earlier entry");
        }
    }
    if let Some(list) = v.get("snippets") {
        let entries = list
            .as_array()
            .context("\"snippets\" is not a list of mappings with string \"name\" and \"dir\"")?;
        for (i, e) in entries.iter().enumerate() {
            let (name, dir) = text(e, "name").zip(text(e, "dir")).with_context(|| {
                format!("snippets[{i}] is not a mapping with string \"name\" and \"dir\"")
            })?;
            found.exported.push(SnippetEntry { name, dir });
        }
    }
    if let Some(list) = v.get("skipped_snippets") {
        found.skipped =
            string_list(list).context("\"skipped_snippets\" is not a list of strings")?;
    }
    if let Some(list) = v.get("snippet_collections") {
        found.collections =
            string_list(list).context("\"snippet_collections\" is not a list of strings")?;
        // A name this version does not know would be a file that is never
        // read, so its objects would drop out of every comparison unseen.
        for (i, name) in found.collections.iter().enumerate() {
            if crate::client::snippet_collection_named(name).is_none() {
                bail!(
                    "snippet_collections[{i}] is not a collection this version of scmuggler \
                     reads for a snippet (a collection that is not bound to folders, or the \
                     pre rule collection of a rulebase, such as `security-rules`)"
                );
            }
        }
    }
    Ok(Some(found))
}

/// True for a directory name `folders::dir_name` can write: not empty, no
/// `.` or space at either end, no manifest file name, no device name
/// Windows reserves (with or without an extension), and only ASCII letters,
/// digits, `-`, `_`, `%`, space, and `.`.
pub(super) fn is_plain_dir(f: &str) -> bool {
    let edge = |c: Option<char>| matches!(c, None | Some(' ' | '.'));
    !edge(f.chars().next())
        && !edge(f.chars().last())
        && !f.eq_ignore_ascii_case(MANIFEST)
        && !f.eq_ignore_ascii_case(OLD_MANIFEST)
        && !crate::folders::is_windows_device(f)
        && f.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_% .".contains(c))
}

/// Each entry of `files` is the path of a collection file below the
/// snapshot root: one to three parts joined with `/`, each a plain
/// directory name, the last ending in `.yaml`, so no entry can name a file
/// outside the snapshot. The list is sorted and holds no entry twice.
pub(super) fn check_files(m: &Manifest) -> Result<()> {
    let Some(files) = &m.files else {
        return Ok(());
    };
    // Without `collections` a reader falls back to the collections of the
    // first exports, and a file list would make each of their missing
    // files an empty collection; no export writes that combination.
    if m.collections.is_empty() {
        bail!("the manifest has `files` and no `collections`, so it cannot be told which collections its places hold; export again");
    }
    for (i, f) in files.iter().enumerate() {
        let parts: Vec<&str> = f.split('/').collect();
        let named = parts.last().and_then(|l| l.strip_suffix(".yaml"));
        let plain = (parts.len() == 2 || [SNIPPETS_DIR, TENANT_DIR].contains(&parts[0]))
            && (2..=3).contains(&parts.len())
            && parts[..parts.len() - 1].iter().all(|p| is_plain_dir(p))
            && named.is_some_and(is_plain_dir);
        if !plain {
            bail!(
                "files[{i}] is no path of a collection file (a folder directory, or \
                 `snippets/<dir>` or `tenant/<api>`, and a file name that ends in .yaml)"
            );
        }
    }
    if files.windows(2).any(|w| w[0] >= w[1]) {
        bail!("\"files\" is not sorted, or names a file twice");
    }
    Ok(())
}

/// A snippet's `dir` becomes a directory name under `snippets/`, so it
/// follows the rules of a folder's `dir`. Two entries may not share a name
/// or a directory. When the snapshot holds snippet rules, no folder may use
/// the directory `snippets`; `folders::dir_name` never writes that name.
pub(super) fn check_snippets(m: &Manifest) -> Result<()> {
    let Some(snippets) = &m.snippets else {
        return Ok(());
    };
    for (i, entry) in snippets.exported.iter().enumerate() {
        if !is_plain_dir(&entry.dir) {
            bail!(
                "snippets[{i}] has no plain directory name (the rules are those of a folder's \
                 `dir`)"
            );
        }
        if entry.name.is_empty() {
            bail!("snippets[{i}] has an empty name");
        }
    }
    let named = snippets
        .exported
        .iter()
        .map(|e| (e.name.as_str(), e.dir.as_str()));
    if let Some(repeat) = first_repeat(named) {
        match repeat {
            Repeat::Name(i, j) => bail!("snippets[{i}] has the same name as snippets[{j}]"),
            Repeat::Dir(i, j) => bail!(
                "snippets[{i}] has the same directory as snippets[{j}], or one that differs \
                 only in letter case"
            ),
        }
    }
    // A snippet the manifest says it left out as predefined content cannot
    // be one whose objects it holds: a comparison would take that
    // snippet's objects and folder copies out, and a real change in them
    // would read as no difference.
    let locked: HashSet<&str> = m
        .without_predefined
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    if let Some(i) = snippets
        .exported
        .iter()
        .position(|e| locked.contains(e.name.as_str()))
    {
        bail!(
            "snippets[{i}] is also listed under `predefined_snippets`, which names the snippets \
             this snapshot left out; a snapshot cannot hold a snippet it left out, so export it \
             again"
        );
    }
    if !snippets.exported.is_empty() {
        if let Some(i) = m
            .folders
            .iter()
            .position(|f| f.dir.eq_ignore_ascii_case(SNIPPETS_DIR))
        {
            bail!(
                "folders[{i}] uses the directory `{SNIPPETS_DIR}`, which holds the snippet rules \
                 of this snapshot"
            );
        }
    }
    Ok(())
}

/// A folder's `dir` becomes a directory name under the snapshot root, so it
/// may hold only what `folders::dir_name` writes: ASCII letters, digits,
/// `-`, `_`, `%`, and a space or `.` that is neither first nor last. That
/// leaves out path separators, a Windows drive prefix (`C:x`, which
/// `Path::join` would take as a new base), and every character
/// `text::printable` would escape. A re-export deletes the directories the
/// previous manifest lists, so a `dir` that starts with `.` (`.git`) or is a
/// manifest file name is refused as well. Two entries may not share a name,
/// and their directories must differ in more than letter case, so that no
/// two folders read or replace the same directory. The error gives the
/// index, not the text, because the text may hold such characters.
pub(super) fn check_folders(folders: &[FolderEntry]) -> Result<()> {
    for (i, entry) in folders.iter().enumerate() {
        if !is_plain_dir(&entry.dir) {
            bail!(
                "folders[{i}] has no plain directory name: it is empty, starts or ends \
                 with `.` or a space, is a manifest file name, or has a character other \
                 than ASCII letters, digits, `-`, `_`, `%`, space, and `.` (a path \
                 separator, `:`, a control character, or a character outside ASCII, \
                 for example)"
            );
        }
        if entry.name.is_empty() {
            bail!("folders[{i}] has an empty name");
        }
    }
    let named = folders.iter().map(|e| (e.name.as_str(), e.dir.as_str()));
    match first_repeat(named) {
        Some(Repeat::Name(i, j)) => bail!("folders[{i}] has the same name as folders[{j}]"),
        Some(Repeat::Dir(i, j)) => bail!(
            "folders[{i}] has the same directory as folders[{j}], or one that differs only in \
             letter case"
        ),
        None => Ok(()),
    }
}

/// The first entry, by index, whose name or lower-case directory an earlier
/// entry has, with the index of that earlier entry. A name is checked
/// before a directory, as the pairwise check did.
enum Repeat {
    Name(usize, usize),
    Dir(usize, usize),
}

fn first_repeat<'a>(entries: impl Iterator<Item = (&'a str, &'a str)>) -> Option<Repeat> {
    let mut names: HashMap<&str, usize> = HashMap::new();
    let mut dirs: HashMap<String, usize> = HashMap::new();
    for (i, (name, dir)) in entries.enumerate() {
        if let Some(&j) = names.get(name) {
            return Some(Repeat::Name(i, j));
        }
        let lower = dir.to_lowercase();
        if let Some(&j) = dirs.get(&lower) {
            return Some(Repeat::Dir(i, j));
        }
        names.insert(name, i);
        dirs.insert(lower, i);
    }
    None
}
