use super::*;

/// One side of a diff: a manifest and the collections it describes.
pub struct Snapshot {
    pub(super) shown: String,
    /// What decides how this side hands out a listing, with the listings
    /// handed out so far (`kept::Kept`).
    kept: kept::Kept,
}

/// Everything of a side that decides what it holds and how it hands a
/// listing out. A `Snapshot` reads these through `Deref` and changes
/// them only through `Snapshot::change`, which empties what was kept.
pub struct Inputs {
    pub(super) manifest: Manifest,
    pub(super) source: Source,
    /// The folders `renamed` gave another name, each with the name it had
    /// when the side was read. A collection that is bound to named folders
    /// is not compared in them: the folder it belongs to is the one the
    /// export read. A folder that a later rename gives its first name
    /// again is not in the map.
    renamed: BTreeMap<String, String>,
    /// True for a tenant side that was read for named folders. Such a side
    /// can hold no folder, when the tenant lists none of them, and is still
    /// no side of snippets alone: a folder it lacks is not in the tenant.
    pub(super) asked_folders: bool,
    /// Which folder is below which in the tenant this side was read from.
    /// A snapshot directory has no such tree of its own (`folder_tree`).
    pub(super) tree: Option<folders::Tree>,
    /// What this side recorded of the tenant-level objects it left out as
    /// predefined content, by API (`snapshot::LEFT_OUT_FILE`). An API it
    /// has no entry for left nothing out: a side that holds predefined
    /// content, or a tenant read into memory, which keeps its listings
    /// whole.
    left_out: BTreeMap<String, Recorded>,
    /// Folders a tenant side read only to see what they list for a folder
    /// it lacks (`Wanted::parents`); they are not compared.
    pub(super) lookup_only: BTreeSet<String>,
    /// True for a snapshot whose `filter` took the folders below it along
    /// (`snapshot::FILTER_CHILDREN`).
    pub(super) filter_children: bool,
    /// For such a snapshot, the folders below its `filter` by the tree of
    /// the other side (`covered_by`): a folder of these that it lacks was in
    /// its scope, so it is not in its tenant, and not merely not exported.
    covered_below: BTreeSet<String>,
    /// The collections a tenant side was found not to serve at all.
    unserved: BTreeSet<&'static str>,
    /// The parents this side did not read a tenant-level collection for,
    /// because their listing was refused (`snapshot::UNREAD_PARENTS`).
    unread_parents: snapshot::UnreadParents,
    /// For a tenant side read for an import, the items scoped to a device
    /// that the folder listings held (`Pulled::device_scoped`). No
    /// comparison sees them; the import's delete check does.
    device_scoped: Vec<crate::export::DeviceScoped>,
    /// Whether the items of this side are handed out with the placeholder
    /// at every secret path, whatever the files or the pull hold. Off only
    /// for a side that keeps stored secrets (`Manifest::secrets_kept`)
    /// while the side it is compared with keeps them too
    /// (`secrets_as`).
    hide_secrets: bool,
    /// True when this side hands out its tenant-level items with the
    /// placeholder at their secret paths: unless its manifest has
    /// `tenant_secrets` and the side it is compared with has too.
    hide_tenant: bool,
    /// For an import: this side hands out the tenant-level secrets the API
    /// listed as text in the plain form (`snapshot::listed_form`), because
    /// both sides hold them.
    send_tenant: bool,
    /// For an import: how this side hands out the secrets no request can
    /// carry as the snapshot holds them (`MissingSecrets`).
    missing: Option<std::sync::Arc<MissingSecrets>>,
    /// The directory this side was opened from, also after a rename of
    /// its folders put its files into memory.
    root: Option<PathBuf>,
}

mod kept {
    use super::{Handed, Inputs};

    /// The inputs of a side next to the listings it handed out from them.
    /// The fields are private to this module, so the only way to change an
    /// input is `change`, which starts with an empty store: a listing
    /// handed out before may look different afterwards.
    pub(super) struct Kept {
        inputs: Inputs,
        handed: Handed,
    }

    impl Kept {
        pub(super) fn new(inputs: Inputs) -> Self {
            Kept {
                inputs,
                handed: Handed::default(),
            }
        }

        pub(super) fn inputs(&self) -> &Inputs {
            &self.inputs
        }

        pub(super) fn handed(&self) -> &Handed {
            &self.handed
        }

        pub(super) fn change(&mut self) -> &mut Inputs {
            self.handed = Handed::default();
            &mut self.inputs
        }

        pub(super) fn into_inputs(self) -> Inputs {
            self.inputs
        }
    }
}

impl std::ops::Deref for Snapshot {
    type Target = Inputs;

    fn deref(&self) -> &Inputs {
        self.kept.inputs()
    }
}

/// The items of one listing as a side hands them out, shared with the
/// side's own store of them: a clone of it copies no item.
pub type SharedItems = std::sync::Arc<Vec<Value>>;

/// The listings a side read and handed out so far, so that each is read,
/// parsed, and put into its handed-out form once. What a listing looks
/// like depends on the settings of the side (whether secrets are hidden,
/// the file of missing secrets, the manifest), so a change of one of them
/// starts with an empty store (`Snapshot::change`).
/// A read that fails is not kept: the next read fails again. A lock and
/// not a `RefCell`, so that a side can be shared between threads as it
/// could before; the lock is never held while a listing is read.
#[derive(Default)]
struct Handed {
    /// By the directory of a folder and the collection. `None` is a
    /// collection the side has no file of.
    folders: Store<Option<SharedItems>>,
    /// By the directory of a snippet and the collection.
    snippets: Store<Option<SharedItems>>,
    /// By the directory of a tenant-level API and the collection.
    tenant: Store<SharedItems>,
    /// How often each listing was read and put into its handed-out form,
    /// by directory and collection.
    #[cfg(test)]
    reads: std::sync::Mutex<BTreeMap<(String, String), usize>>,
}

type Store<T> = std::sync::Mutex<HashMap<String, HashMap<String, T>>>;

impl Handed {
    fn get<T: Clone>(store: &Store<T>, dir: &str, name: &str) -> Option<T> {
        let held = store.lock().unwrap_or_else(|e| e.into_inner());
        held.get(dir).and_then(|names| names.get(name)).cloned()
    }

    /// Keeps `value` unless the listing was kept meanwhile, and gives the
    /// kept one.
    fn keep<T: Clone>(&self, store: &Store<T>, dir: &str, name: &str, value: T) -> T {
        #[cfg(test)]
        {
            let mut reads = self.reads.lock().unwrap_or_else(|e| e.into_inner());
            *reads
                .entry((dir.to_string(), name.to_string()))
                .or_default() += 1;
        }
        let mut held = store.lock().unwrap_or_else(|e| e.into_inner());
        let names = held.entry(dir.to_string()).or_default();
        names.entry(name.to_string()).or_insert(value).clone()
    }
}

/// The secrets of a snapshot that a tenant does not take as the snapshot
/// holds them: the stored form of another tenant (seen live on
/// 2026-12-24: a tenant stores another tenant's `-AQ==` text as the
/// literal secret, or refuses it for its length), and a secret a
/// conversion could not read. Such a secret is handed out as the value
/// the user wrote into `missing-secrets.yaml` for its place, in the plain
/// form, or as the placeholder, which keeps its object from being written.
#[derive(Debug, Default)]
pub struct MissingSecrets {
    /// The values of the file, by place.
    pub values: BTreeMap<String, String>,
    /// True when the stored form is another tenant's.
    pub foreign: bool,
    /// True for the snapshot side, whose places are recorded.
    pub records: bool,
    /// The places that have no value in the file, each with the label
    /// of its object as a plan shows it.
    pub lacking: std::sync::Mutex<BTreeMap<String, String>>,
    /// The places that got their value from the file, with the label.
    pub filled: std::sync::Mutex<BTreeMap<String, String>>,
    /// The certificates that got their private key from a file in this
    /// run, by container and name: the plan is made again with them, so
    /// that what uses such a certificate is written in the same run.
    pub(crate) keyed: std::sync::Mutex<BTreeSet<(String, String)>>,
    /// What earlier imports sent to this tenant for the places of the
    /// file, when the snapshot has a directory to record it in.
    pub sent: Option<SentBefore>,
    /// The places of objects the tenant already has for which nothing was
    /// recorded: the value the file gives for each is noted in the record
    /// and not sent, so that a later change of it is seen. With the label
    /// of the object.
    pub baseline: std::sync::Mutex<BTreeMap<String, String>>,
}

/// The record of the secrets of the file of missing secrets that imports
/// sent to one tenant: a keyed digest by place. The tenant never gives
/// such a secret back, so the record is the only thing that tells a value
/// the user changed in the file from the one that was recorded before.
#[derive(Clone, Default)]
pub struct SentBefore {
    /// The key of the digests, derived from the tenant's client secret.
    pub key: [u8; 32],
    /// The tenant the digests are of.
    pub tsg_id: String,
    /// The digest that was recorded for each place.
    pub digests: BTreeMap<String, String>,
}

impl std::fmt::Debug for SentBefore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SentBefore")
            .field("tsg_id", &self.tsg_id)
            .field("digests", &self.digests.len())
            .finish_non_exhaustive()
    }
}

/// Whether the value the file gives for a place was sent to the tenant
/// before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// This value is the one recorded last.
    Same,
    /// Another value is the one recorded last.
    Other,
    /// Nothing is recorded for the place.
    Never,
}

/// What the values the file gives for the secrets of one object mean for
/// an object the tenant already has and that differs in nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileSecrets {
    /// A value differs from the one recorded: the update is sent.
    Changed,
    /// Nothing is recorded for these places and no value differs from a
    /// recorded one: nothing is sent, and the values are noted.
    Unrecorded(Vec<String>),
    /// Every value is the one recorded.
    Settled,
}

impl FileSecrets {
    /// The rule for the states of the places of one object. A secret that
    /// someone changed in the product must not be overwritten by an older
    /// value of the file, so only a value that is known to have changed
    /// in the file since it was recorded is a reason to send.
    pub fn of(states: Vec<(String, Sent)>) -> FileSecrets {
        if states.iter().any(|(_, state)| *state == Sent::Other) {
            return FileSecrets::Changed;
        }
        let unrecorded: Vec<String> = states
            .into_iter()
            .filter(|(_, state)| *state == Sent::Never)
            .map(|(place, _)| place)
            .collect();
        match unrecorded.is_empty() {
            true => FileSecrets::Settled,
            false => FileSecrets::Unrecorded(unrecorded),
        }
    }
}

/// The place of a tenant-level secret in the file of missing secrets and
/// in the record of what was sent.
pub fn tenant_place(api: &str, collection: &str, object: &str, path: &str) -> String {
    format!("tenant {api}/{collection}/{object}/{path}")
}

/// The place of a secret of a folder or snippet object in those files.
fn folder_place(place: &str, collection: &str, object: &str, path: &str) -> String {
    format!("{place}/{collection}/{object}/{path}")
}

/// The place of the entry that says which key the digests of a tenant
/// were made with. A place of a secret holds a `/`, so this is none.
const CHECK_PLACE: &str = "record-key-check";

impl SentBefore {
    /// The entry and the digest that tie the record of this tenant to
    /// the key of its digests. A record whose check is another one was
    /// made with other credentials, and its digests say nothing.
    pub fn check(&self) -> (String, String) {
        let digest = self.digest(CHECK_PLACE, "scmuggler sent secrets");
        (self.entry(CHECK_PLACE), digest)
    }

    /// The key a place of this tenant has in the record file.
    pub fn entry(&self, place: &str) -> String {
        format!("{} {place}", self.tsg_id)
    }

    /// The digest of `value` at `place`: HMAC-SHA256 under the tenant's
    /// key, over the tenant, the place, and the value, so that equal
    /// values at two places or in two tenants do not show as equal.
    pub fn digest(&self, place: &str, value: &str) -> String {
        let message = format!("{}\0{place}\0{value}", self.tsg_id);
        crate::sha256::hex(&crate::sha256::hmac(&self.key, message.as_bytes()))
    }

    /// Whether `value` is what was last recorded for `place`.
    pub fn state(&self, place: &str, value: &str) -> Sent {
        match self.digests.get(place) {
            None => Sent::Never,
            Some(recorded) => {
                let now = self.digest(place, value);
                match crate::sha256::same(recorded.as_bytes(), now.as_bytes()) {
                    true => Sent::Same,
                    false => Sent::Other,
                }
            }
        }
    }
}

impl MissingSecrets {
    /// Records that the certificate `name` of `container` got its private
    /// key from a file in this run.
    pub fn key_from_file(&self, container: &str, name: &str) {
        let mut keyed = self.keyed.lock().unwrap_or_else(|e| e.into_inner());
        keyed.insert((container.to_string(), name.to_string()));
    }

    /// The certificates that got their key from a file, by container and
    /// name.
    pub fn keys_from_files(&self) -> BTreeSet<(String, String)> {
        self.keyed.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// The keys of the tenant-level objects of one API a side left out, by
/// collection, or why they are not known: a snapshot whose `left_out.yaml`
/// is missing or unreadable, such as one written by the first version of
/// item 32. A comparison then compares no object of that API that only
/// the other side holds.
#[derive(Debug, Clone)]
pub(super) enum Recorded {
    Known(BTreeMap<String, BTreeSet<String>>),
    Unknown(String),
}

pub(super) enum Source {
    /// A snapshot directory; collection files are read when asked for.
    Dir(PathBuf),
    /// Collections by folder directory name and collection name.
    Memory(BTreeMap<(String, String), Vec<Value>>),
}

impl Snapshot {
    /// Reads the manifest of a snapshot directory and checks that every
    /// folder it lists has its directory. A folder that holds no file,
    /// because none of the exported collections is served for it, needs
    /// none.
    pub fn open(root: &Path) -> Result<Self> {
        let (manifest, filter_children, unread_parents) = snapshot::read_manifest_with(root)?;
        let shown = printable(&root.display().to_string());
        for folder in &manifest.folders {
            // `real_dir` runs for every place, so a linked directory is
            // refused also where no file is listed in it.
            let present = snapshot::real_dir(root, &folder.dir)?;
            if manifest.expects_files_in(folder) && !present {
                bail!(
                    "{shown}: manifest.yaml lists folder {}, but the snapshot has no directory \
                     {} for it; the snapshot is incomplete, so export it again",
                    printable(&folder.name),
                    printable(&folder.dir)
                );
            }
        }
        let listed = |rel: &str| manifest.files.is_none() || manifest.lists_files_in(rel);
        for snippet in manifest.snippets.iter().flat_map(|s| &s.exported) {
            let rel = snapshot::snippet_dir(&snippet.dir);
            let present = snapshot::real_dir(root, &rel)?;
            if listed(&rel) && !present {
                bail!(
                    "{shown}: manifest.yaml lists the snippet {}, but the snapshot has no \
                     directory {} for it; the snapshot is incomplete, so export it again",
                    printable(&snippet.name),
                    printable(&snapshot::snippet_dir(&snippet.dir))
                );
            }
        }
        for entry in manifest.tenant.iter().flatten().filter(|t| t.has_dir()) {
            let rel = snapshot::tenant_dir(&entry.api);
            let present = snapshot::real_dir(root, &rel)?;
            if listed(&rel) && !present {
                bail!(
                    "{shown}: manifest.yaml lists tenant-level config of {}, but the snapshot has \
                     no directory {} for it; the snapshot is incomplete, so export it again",
                    printable(&entry.api),
                    printable(&snapshot::tenant_dir(&entry.api))
                );
            }
        }
        let mut left_out = BTreeMap::new();
        let entries = manifest.tenant.iter().flatten().filter(|t| t.has_dir());
        for entry in entries.filter(|_| manifest.without_predefined.is_some()) {
            let dir = snapshot::tenant_dir(&entry.api);
            let recorded = match snapshot::read_left_out(&root.join(&dir)) {
                Ok(Some(keys)) => Recorded::Known(keys),
                Ok(None) => Recorded::Unknown(format!(
                    "it has no file {}/{}.yaml",
                    printable(&dir),
                    snapshot::LEFT_OUT_FILE
                )),
                Err(e) => Recorded::Unknown(format!("{e:#}")),
            };
            left_out.insert(entry.api.clone(), recorded);
        }
        let manifest_keeps = manifest.secrets_kept;
        let tenant_held = manifest.tenant_secrets;
        let inputs = Inputs {
            manifest,
            source: Source::Dir(root.to_path_buf()),
            renamed: BTreeMap::new(),
            asked_folders: false,
            lookup_only: BTreeSet::new(),
            tree: None,
            left_out,
            hide_secrets: !manifest_keeps,
            hide_tenant: !tenant_held,
            send_tenant: false,
            missing: None,
            root: None,
            filter_children,
            unread_parents,
            unserved: BTreeSet::new(),
            covered_below: BTreeSet::new(),
            device_scoped: Vec::new(),
        };
        Ok(Snapshot::of(shown, inputs))
    }

    fn of(shown: String, inputs: Inputs) -> Snapshot {
        Snapshot {
            shown,
            kept: kept::Kept::new(inputs),
        }
    }

    /// The inputs of this side, to change them. Nothing this side handed
    /// out before is kept, because it may look different afterwards.
    pub(super) fn change(&mut self) -> &mut Inputs {
        self.kept.change()
    }

    /// True when this side holds secrets in their stored form: a snapshot
    /// that an export wrote with them, or a tenant read for one.
    pub fn keeps_secrets(&self) -> bool {
        self.manifest.secrets_kept
    }

    /// This side as it is compared with a side that keeps stored secrets
    /// (`other_keeps`) or does not: the stored secrets stay only when both
    /// sides keep them, so a side with the placeholder is never compared
    /// with a side that holds the secret.
    pub fn secrets_as(mut self, other_keeps: bool) -> Snapshot {
        self.change().hide_secrets = !(self.manifest.secrets_kept && other_keeps);
        self
    }

    /// This side as it is compared with a side whose tenant-level files
    /// hold their secrets (`other_holds`) or do not. An import passes
    /// `false`: it never sends a tenant-level secret.
    pub fn tenant_secrets_as(mut self, other_holds: bool) -> Snapshot {
        self.change().hide_tenant = !(self.manifest.tenant_secrets && other_holds);
        self
    }

    /// This side for an import, whose tenant-level secrets are sent when
    /// this side and the other (`other_holds`) both hold them.
    pub fn tenant_secrets_sent(mut self, other_holds: bool) -> Snapshot {
        self.change().send_tenant = self.manifest.tenant_secrets && other_holds;
        self
    }

    /// This side with the secrets no request can carry handed out as
    /// `missing` says.
    pub fn with_missing_secrets(mut self, missing: std::sync::Arc<MissingSecrets>) -> Snapshot {
        self.change().missing = Some(missing);
        self
    }

    /// How often this side read each listing and put it into its
    /// handed-out form since its settings last changed, by directory and
    /// collection.
    #[cfg(test)]
    pub(crate) fn reads(&self) -> BTreeMap<(String, String), usize> {
        let reads = self.kept.handed().reads.lock().unwrap();
        reads.clone()
    }

    /// True when this side is a tenant that does not serve `collection`
    /// at all, so that it holds no object of it anywhere.
    pub fn does_not_serve(&self, collection: &str) -> bool {
        self.unserved.contains(collection)
    }

    /// The parents this side did not read the tenant-level `collection`
    /// of `api` for: their listing was refused while other parents
    /// answered, so what the side holds says nothing about them.
    pub fn unread_parents(&self, api: &str, collection: &str) -> &[String] {
        let place = (api.to_string(), collection.to_string());
        self.unread_parents.get(&place).map_or(&[], Vec::as_slice)
    }

    /// How this side hands out the secrets no request can carry, when an
    /// import set that.
    pub fn missing_secrets(&self) -> Option<&MissingSecrets> {
        self.missing.as_deref()
    }

    /// The directory of a snapshot side that was opened from one.
    pub fn dir(&self) -> Option<&Path> {
        match &self.source {
            Source::Dir(root) => Some(root),
            Source::Memory(_) => self.root.as_deref(),
        }
    }

    /// True when the tenant-level files of this side hold their secrets.
    pub fn holds_tenant_secrets(&self) -> bool {
        self.manifest.tenant_secrets
    }

    /// `items` as this side hands them out (`hide_secrets`).
    fn handed_out(&self, name: &str, listed: &str, mut items: Vec<Value>) -> Vec<Value> {
        let secrets = client::collection_named(name).map_or(&[][..], |(_, c)| c.secret.paths);
        for item in &mut items {
            match self.hide_secrets {
                // What `convert` decrypted or carried over is handed out
                // whatever the manifest says of secrets.
                true if self.manifest.converted_from.is_some() => {
                    snapshot::converted_only(item, secrets)
                }
                true => snapshot::without_stored(item, secrets),
                // Password hashes are compared only between two sides
                // that both hold them (`secrets: all`).
                false if self.hide_tenant => snapshot::keep_sendable_only(item, secrets),
                false => snapshot::keep_stored_only(item, secrets),
            }
            if let Some(missing) = &self.missing {
                self.fill_missing(missing, name, listed, item, secrets);
            }
        }
        items
    }

    /// The place a secret of `item` is filed under in the file of missing
    /// secrets, and whether this side holds the object as its own. Only
    /// what a side holds as its own takes a value of the file and is
    /// recorded: a copy of an object of a folder the snapshot does not hold
    /// is not written from it. An object that names no place (a service
    /// connection) is the one of the listed place.
    fn secret_place(&self, listed: &str, item: &Value) -> (String, bool) {
        let text = |key: &str| item.get(key).and_then(Value::as_str);
        match (text("snippet"), text("folder")) {
            (Some(snippet), _) => {
                let held = self
                    .manifest
                    .snippets
                    .as_ref()
                    .is_some_and(|s| s.entry(snippet).is_some());
                (format!("snippet {snippet}"), held)
            }
            (None, Some(folder)) => (folder.to_string(), self.manifest.folder(folder).is_some()),
            (None, None) => (listed.to_string(), true),
        }
    }

    /// The place key of the secret at `path` of `item`, an object of the
    /// collection `name` listed in `listed`, as the file of missing
    /// secrets names it.
    fn secret_key(&self, c: &Collection, listed: &str, item: &Value, path: &str) -> String {
        let (place, _) = self.secret_place(listed, item);
        let object = c.key_of(item).unwrap_or_default();
        folder_place(&place, c.name, &object, path)
    }

    /// True when the secret at `path` of `item`, an object of the
    /// collection `name` listed in `listed`, got its value from the file
    /// of missing secrets in this run.
    pub fn secret_from_file(&self, name: &str, listed: &str, item: &Value, path: &str) -> bool {
        let (Some(missing), Some((_, c))) = (&self.missing, client::collection_named(name)) else {
            return false;
        };
        let filled = missing.filled.lock().unwrap_or_else(|e| e.into_inner());
        filled.contains_key(&self.secret_key(c, listed, item, path))
    }

    /// For each secret of `item` that got its value from the file of
    /// missing secrets in this run, its place and whether that value is
    /// the one recorded for the tenant. `None` when nothing records what
    /// was sent (a snapshot without a directory, or a record that is not
    /// trusted), so that nothing can be told.
    pub fn file_secrets_sent(
        &self,
        name: &str,
        listed: &str,
        item: &Value,
    ) -> Option<Vec<(String, Sent)>> {
        let (missing, (_, c)) = (self.missing.as_ref()?, client::collection_named(name)?);
        let sent = missing.sent.as_ref()?;
        let filled = missing.filled.lock().unwrap_or_else(|e| e.into_inner());
        let mut states = Vec::new();
        snapshot::each_secret_mut(&mut item.clone(), c.secret.paths, &[], &mut |path, _| {
            let key = self.secret_key(c, listed, item, path);
            if let (true, Some(value)) = (filled.contains_key(&key), missing.values.get(&key)) {
                let state = sent.state(&key, value);
                states.push((key, state));
            }
            None
        });
        Some(states)
    }

    /// Notes that the values the file gives for `places`, secrets of the
    /// object `label`, are to be recorded without being sent.
    pub fn note_baseline(&self, places: &[String], label: &str) {
        if let Some(missing) = &self.missing {
            let mut baseline = missing.baseline.lock().unwrap_or_else(|e| e.into_inner());
            for place in places {
                baseline.insert(place.clone(), label.to_string());
            }
        }
    }

    /// True when a secret of `item`, an object of the collection `name`
    /// listed in `listed`, got its value from the file of missing secrets
    /// in this run. Such an object is one a comparison hands on also when
    /// nothing shows that it differs, because the other side does not
    /// give its secret out. Never for a converted snapshot, whose import
    /// only creates.
    pub fn holds_secret_from_file(&self, name: &str, listed: &str, item: &Value) -> bool {
        let (Some(missing), Some((_, c))) = (&self.missing, client::collection_named(name)) else {
            return false;
        };
        if self.manifest.converted_from.is_some() {
            return false;
        }
        if missing
            .filled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
        {
            return false;
        }
        let mut found = false;
        snapshot::each_secret_mut(&mut item.clone(), c.secret.paths, &[], &mut |path, _| {
            found = found || self.secret_from_file(name, listed, item, path);
            None
        });
        found
    }

    /// Hands out the secrets of `item` that no request can carry as they
    /// are: the value of the file for the place, in the plain form, or
    /// the placeholder. The secrets a create makes anew and the key of a
    /// certificate have their own ways and are left alone.
    fn fill_missing(
        &self,
        missing: &MissingSecrets,
        name: &str,
        listed: &str,
        item: &mut Value,
        secrets: &[&str],
    ) {
        let Some((_, c)) = client::collection_named(name) else {
            return;
        };
        let (place, own) = self.secret_place(listed, item);
        let records = missing.records && own;
        let object = c.key_of(item).unwrap_or_default();
        let mut skip: Vec<&str> = c.secret.new_secret.into_iter().collect();
        if let Some(keyed) = c.secret.keyed {
            skip.extend([keyed.key, keyed.passphrase]);
        }
        let converted = self.manifest.converted_from.is_some();
        snapshot::each_secret_mut(item, secrets, &skip, &mut |path, value| {
            let stored = snapshot::is_stored_secret(value);
            let unread = value.as_str() == Some(snapshot::SECRET_PLACEHOLDER);
            if !(unread || (stored && missing.foreign)) {
                return None;
            }
            let key = folder_place(&place, name, &object, path);
            let label = format!("{}/{name}/{}", printable(&place), printable(&object));
            match missing.values.get(&key).filter(|v| !v.is_empty()) {
                Some(given) if records => {
                    missing.filled.lock().unwrap().insert(key, label);
                    Some(Value::from(snapshot::plain(given)))
                }
                _ => {
                    // A secret another tenant stored, or one a conversion
                    // could not read, is one the user can give.
                    if records && (stored || converted) {
                        missing.lacking.lock().unwrap().insert(key, label);
                    }
                    Some(Value::from(snapshot::SECRET_PLACEHOLDER))
                }
            }
        });
        // A text in the stored form outside the secret fields the
        // registry knows (a description, or a secret field it does not
        // list) is another tenant's too, and no request may carry it.
        if missing.foreign {
            snapshot::hide_stored_anywhere(item);
        }
    }

    /// The folders this side lacks that are still in its scope: for a
    /// snapshot whose `filter` took the folders below along, every folder
    /// that `other`'s tree has below one of the `filter` folders.
    pub(super) fn covered_by(mut self, other: &Snapshot) -> Result<Snapshot> {
        if self.filter_children {
            if let Some(tree) = other.folder_tree()? {
                let below = tree.below(&self.manifest.filter).into_iter().collect();
                self.change().covered_below = below;
            }
        }
        self.change();
        Ok(self)
    }

    /// The folders of a snapshot that does not cover its whole tenant (an
    /// export limited with `--folder`, or one from before folder
    /// discovery), with the name the snapshot is shown by.
    /// True for a converted snapshot (`converted_from`) that is limited to
    /// its folders (`filter`) and holds tenant-level files: a tenant side
    /// compared with it reads the tenant level too. A manifest that has
    /// `filter` and `tenant` without `converted_from` does not count.
    pub fn limited_with_tenant(&self) -> bool {
        let m = &self.manifest;
        m.converted_from.is_some() && !m.filter.is_empty() && m.tenant.is_some()
    }

    /// True for a side that holds snippets and no folder: an export
    /// limited with `--snippet` and not with `--folder`, or a tenant that
    /// was read for such a comparison. A tenant that was read for named
    /// folders and lists none of them is no such side.
    pub fn snippets_alone(&self) -> bool {
        let m = &self.manifest;
        !m.snippet_filter.is_empty()
            && !self.asked_folders
            && m.filter.is_empty()
            && m.folders.is_empty()
            && m.skipped_folders.is_empty()
    }

    /// False when this side was limited with `--snippet` to other snippets
    /// than `name`, so it says nothing about that one.
    pub fn covers_snippet(&self, name: &str) -> bool {
        let limit = &self.manifest.snippet_filter;
        limit.is_empty() || limit.iter().any(|n| n == name)
    }

    /// Which folder is below which on this side: the tree of the tenant
    /// for a side that was read from one, and for a snapshot the tree its
    /// folder definitions (`tenant/setup/folders.yaml`) give, with the
    /// config names of the folders. `None` for a snapshot without the
    /// definitions (one limited with `--folder`, `--collection`, or
    /// `--snippet`, or from before they were exported).
    pub fn folder_tree(&self) -> Result<Option<folders::Tree>> {
        if self.tree.is_some() {
            return Ok(self.tree.clone());
        }
        let Some(c) = scope::SETUP
            .collections
            .iter()
            .find(|c| c.identity.is_folders)
        else {
            return Ok(None);
        };
        let Some(defined) = self.shared_tenant_listing(&scope::SETUP, c)? else {
            return Ok(None);
        };
        let name_of = |item: &Value, key: &str| -> Option<String> {
            let listed = item.get(key)?.as_str()?;
            Some(config_name(&[self], listed))
        };
        let pairs: Vec<(String, String)> = defined
            .iter()
            .filter_map(|item| Some((name_of(item, "name")?, name_of(item, "parent")?)))
            .collect();
        let pairs = pairs.iter().map(|(n, p)| (n.as_str(), p.as_str()));
        match folders::Tree::from_parents_without_loops(pairs) {
            Some(tree) => Ok(Some(tree)),
            None => bail!(
                "the folder definitions of {} (tenant/setup/folders.yaml) form a loop of parents",
                self.shown
            ),
        }
    }

    pub fn limited_to(&self) -> Option<(String, Vec<String>)> {
        let m = &self.manifest;
        let folders = if !m.filter.is_empty() {
            m.filter.clone()
        } else if m.before_discovery {
            m.folders.iter().map(|f| f.name.clone()).collect()
        } else {
            return None;
        };
        Some((self.shown.clone(), folders))
    }

    /// Names of the collections this side can hold, from its manifest.
    pub fn collections(&self) -> Vec<&str> {
        client::all_collections()
            .map(|c| c.name)
            .filter(|c| self.manifest.may_hold(c))
            .collect()
    }

    /// A tenant's config as `export::pull` returned it.
    /// The items scoped to a device that a tenant side read for an import
    /// left out of its listings, by folder and collection.
    pub fn device_scoped(&self) -> &[crate::export::DeviceScoped] {
        &self.device_scoped
    }

    pub fn pulled(shown: &str, pulled: Pulled) -> Self {
        let left_out = pulled.left_out.into_iter().map(|(api, keys)| {
            let keys = keys
                .into_iter()
                .map(|(c, names)| (c, names.into_iter().collect()))
                .collect();
            (api, Recorded::Known(keys))
        });
        let inputs = Inputs {
            hide_secrets: !pulled.manifest.secrets_kept,
            hide_tenant: !pulled.manifest.tenant_secrets,
            send_tenant: false,
            missing: None,
            root: None,
            device_scoped: pulled.device_scoped,
            left_out: left_out.collect(),
            tree: Some(pulled.tree),
            renamed: BTreeMap::new(),
            asked_folders: false,
            lookup_only: BTreeSet::new(),
            filter_children: false,
            covered_below: BTreeSet::new(),
            unserved: pulled.unserved,
            unread_parents: crate::export::unread_parents(&pulled.refused_parents),
            manifest: pulled.manifest,
            source: Source::Memory(
                pulled
                    .files
                    .into_iter()
                    .map(|(dir, name, items)| ((dir, name.to_string()), items))
                    .collect(),
            ),
        };
        Snapshot::of(printable(shown), inputs)
    }

    /// This tenant side with the rule files of snippets it did not read
    /// because they are locked (`export::read_snippet_rules`): each name
    /// with its rule files becomes a snippet this side holds, with an empty
    /// file for every other collection its snippets hold, and a name the
    /// API refused (`None`) is recorded as skipped. Only a side read into
    /// memory takes them; a snapshot directory is returned as it is.
    pub fn with_snippet_rules(
        mut self,
        read: Vec<(String, Option<crate::export::RuleFiles>)>,
    ) -> Snapshot {
        let held = self.snippet_collections();
        let inputs = self.change();
        let (Source::Memory(files), Some(data)) =
            (&mut inputs.source, &mut inputs.manifest.snippets)
        else {
            return self;
        };
        for (i, (name, rules)) in read.into_iter().enumerate() {
            if data.entry(&name).is_some() || data.skipped.contains(&name) {
                continue;
            }
            let Some(rules) = rules else {
                data.skipped.push(name);
                continue;
            };
            // `#` is in no directory name an export writes, so the key is
            // apart from every other snippet's.
            let dir = format!("#predefined-{i}");
            for c in &held {
                let found = rules.iter().find(|(n, _)| *n == c.name);
                let items = found.map(|(_, items)| items.clone()).unwrap_or_default();
                files.insert((snapshot::snippet_dir(&dir), c.name.to_string()), items);
            }
            data.exported.push(SnippetEntry { name, dir });
        }
        self
    }

    /// Marks folders this side read only for the listings of folders the
    /// other side defines and it lacks; they are not compared.
    /// The side with no tenant-level API but the ones `names` holds and the
    /// setup API, for a comparison limited with `--tenant-api`: a tenant
    /// side reads only those, so the others of a snapshot are no part of
    /// it, and no `?` line names them. No names: the side as it is.
    pub fn with_tenant_apis(mut self, names: &[String]) -> Self {
        if let (false, Some(entries)) = (names.is_empty(), &mut self.change().manifest.tenant) {
            entries.retain(|e| e.api == scope::SETUP.name || names.contains(&e.api));
        }
        self
    }

    /// This snapshot limited to the folders `names` and, unless `exact`,
    /// the folders below them, as an export with `--folder` would have
    /// written it (`import --folder`, item 50): only those folders, the
    /// names as its `filter`, the snippets attached to them or to a folder
    /// above, and no tenant-level config. Which folder is below which comes
    /// from the snapshot's folder definitions; the second value is false
    /// when the folders below were wanted and the snapshot has none, so
    /// only the named folders were taken. A name the snapshot does not
    /// hold is an error that lists its folders.
    pub fn only_folders(mut self, names: &[String], exact: bool) -> Result<(Self, bool)> {
        if names.is_empty() {
            return Ok((self, true));
        }
        if self.manifest.converted_from.is_some() {
            bail!(
                "--folder cannot take folders out of {}, which was converted from a Panorama \
                 config: its folders hold copies of what the folders above them define. \
                 Convert the device groups you want with `convert --device-group`",
                self.shown
            );
        }
        let mut kept: Vec<String> = Vec::new();
        for name in names {
            let found = self
                .manifest
                .folders
                .iter()
                .find(|e| e.name == *name || e.listed_as.as_deref() == Some(name.as_str()));
            let Some(entry) = found else {
                let all: Vec<String> = self
                    .manifest
                    .folders
                    .iter()
                    .map(|e| e.name.clone())
                    .collect();
                bail!(
                    "--folder `{}` is no folder that {} holds; names are case-sensitive. \
                     Folders: {}",
                    printable(name),
                    self.shown,
                    printable(&all.join(", "))
                );
            };
            if !kept.contains(&entry.name) {
                kept.push(entry.name.clone());
            }
        }
        let tree = self.folder_tree()?;
        if let (false, Some(tree)) = (exact, &tree) {
            for below in tree.below(&kept) {
                if !kept.contains(&below) {
                    kept.push(below);
                }
            }
        }
        // The snippets an export of these folders reads: the ones attached
        // to one of them or to a folder above it, and the ones with a marker
        // in a rule listing of one of them (which is how a snippet attached
        // above shows in a snapshot without folder definitions).
        let mut wanted: BTreeSet<String> = BTreeSet::new();
        if let Some(snippets) = &self.manifest.snippets {
            for folder in &kept {
                let line = tree.as_ref().map(|tree| tree.up(folder));
                let alone = line.is_none().then_some(folder.as_str());
                for at in line.into_iter().flatten().chain(alone) {
                    let attached = snippets.attached.get(at).into_iter().flatten();
                    wanted.extend(attached.cloned());
                }
            }
            let rulebases = client::all_collections()
                .filter(|c| c.rulebase() == Some(client::Rulebase::Pre))
                .filter(|c| self.manifest.may_hold(c.name));
            for c in rulebases {
                for folder in &kept {
                    let listed = self.shared_listing(folder, c.name)?;
                    for item in listed.iter().flat_map(|items| items.iter()) {
                        if self.manifest.is_marker(item, folder) {
                            wanted.extend(item["name"].as_str().map(str::to_string));
                        }
                    }
                }
            }
        }
        let inputs = self.change();
        let manifest = &mut inputs.manifest;
        if let Some(snippets) = &mut manifest.snippets {
            snippets.exported.retain(|e| wanted.contains(&e.name));
            snippets.skipped.retain(|name| wanted.contains(name));
        }
        manifest.folders.retain(|e| kept.contains(&e.name));
        manifest.skipped_folders.retain(|f| kept.contains(f));
        manifest.filter = manifest.folders.iter().map(|e| e.name.clone()).collect();
        manifest.tenant = None;
        // An export with `--folder` names no snippet: the snippets follow
        // the folders.
        manifest.snippet_filter = Vec::new();
        inputs.left_out.clear();
        inputs.filter_children = false;
        inputs.covered_below.clear();
        Ok((self, exact || tree.is_some()))
    }

    pub fn with_lookup_only(mut self, folders: BTreeSet<String>) -> Self {
        self.change().lookup_only = folders;
        self
    }

    /// Marks a tenant side that `export::pull` read for named folders
    /// (`asked` is false when no folder was named).
    pub fn asked_for_folders(mut self, asked: bool) -> Self {
        self.change().asked_folders = asked;
        self
    }

    /// True when `--map-folder` gave a folder of this side the name `name`.
    pub fn was_renamed(&self, name: &str) -> bool {
        self.renamed.contains_key(name)
    }

    /// The name this side is shown by, already escaped.
    pub fn shown(&self) -> &str {
        &self.shown
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// True when this side can hold `c` for `folder`: the collection is
    /// not bound to other folders, and a bound one is not looked for in a
    /// folder that was renamed.
    fn serves(&self, c: &Collection, folder: &str) -> bool {
        c.serves(folder) && (c.list.bound_to.is_empty() || !self.renamed.contains_key(folder))
    }

    /// For a bound collection in a folder that was renamed: whether this
    /// side holds an object of it there, read under the folder's first
    /// name. `None` for any other place.
    fn moved(&self, c: &Collection, entry: &FolderEntry) -> Result<Option<bool>> {
        let Some(first) = self.renamed.get(&entry.name) else {
            return Ok(None);
        };
        if c.list.bound_to.is_empty() {
            return Ok(None);
        }
        let readable = c.serves(first)
            && self.manifest.may_hold(c.name)
            && !entry.unavailable.iter().any(|u| u == c.name);
        let holds = readable
            && self
                .shared_items(entry, c.name)?
                .is_some_and(|i| !i.is_empty());
        Ok(Some(holds))
    }

    /// The parent of each folder this side defines (`tenant/setup`).
    pub fn defined_parents(&self) -> Result<BTreeMap<String, String>> {
        let mut parents = BTreeMap::new();
        let Some(c) = scope::SETUP
            .collections
            .iter()
            .find(|c| c.identity.is_folders)
        else {
            return Ok(parents);
        };
        let defined = self.shared_tenant_listing(&scope::SETUP, c)?;
        for item in defined.iter().flat_map(|items| items.iter()) {
            let name = item.get("name").and_then(Value::as_str);
            let parent = c
                .content
                .parent_key
                .and_then(|k| item.get(k))
                .and_then(Value::as_str);
            if let (Some(name), Some(parent)) = (name, parent) {
                parents.insert(name.to_string(), parent.to_string());
            }
        }
        Ok(parents)
    }

    /// The items of one collection of `folder` in file order, or `None`
    /// when this side does not list the folder or holds no data for the
    /// collection there.
    #[cfg(test)]
    pub fn listing(&self, folder: &str, collection: &str) -> Result<Option<Vec<Value>>> {
        let shared = self.shared_listing(folder, collection)?;
        Ok(shared.map(|items| items.to_vec()))
    }

    /// `listing` without a copy of the items: the listing as this side
    /// keeps it, read and put into its handed-out form at the first call.
    pub fn shared_listing(&self, folder: &str, collection: &str) -> Result<Option<SharedItems>> {
        let Some(entry) = self.manifest.folder(folder) else {
            return Ok(None);
        };
        let unserved =
            client::collection_named(collection).is_some_and(|(_, c)| !self.serves(c, folder));
        if entry.unavailable.iter().any(|u| u == collection)
            || !self.manifest.may_hold(collection)
            || unserved
        {
            return Ok(None);
        }
        self.shared_items(entry, collection)
    }

    /// This side with folders renamed: each `(from, to)` pair gives the
    /// folder called `from` the name `to`, in the manifest and in the
    /// `folder` field of every object, inherited copies included. The
    /// collections are read into memory; nothing on disk changes. A `from`
    /// this side does not list, a `from` named twice, and a rename that
    /// gives two folders one name are errors. So is a `to` that objects of
    /// this side already name as their folder without the side listing it
    /// (copies inherited from an ancestor an export with `--folder` left
    /// out): the renamed folder's objects would look like those copies.
    pub fn renamed(self, renames: &[(String, String)]) -> Result<Snapshot> {
        self.rename_with(renames, true)
    }

    /// As `renamed`, for the names a tenant's folders listing shows
    /// (`Prisma Access`) in place of the config names (`Shared`). The
    /// folder definitions keep the listed names, as the API gives them.
    pub fn with_config_names(self, renames: &[(String, String)]) -> Result<Snapshot> {
        self.rename_with(renames, false)
    }

    /// This side with the folder definitions renamed: each pair gives the
    /// folder a `--map-folder` target names by its config name (`Shared`)
    /// the name the tenant's folders listing has for it (`Prisma Access`),
    /// so that it pairs with the tenant's definition of that folder.
    pub fn with_listed_definitions(mut self, pairs: &[(String, String)]) -> Result<Snapshot> {
        if pairs.is_empty() {
            return Ok(self);
        }
        let inputs = self.change();
        let mut files = match std::mem::replace(&mut inputs.source, Source::Memory(BTreeMap::new()))
        {
            Source::Memory(files) => files,
            dir @ Source::Dir(_) => {
                inputs.source = dir;
                return Ok(self);
            }
        };
        for api in scope::TENANT_APIS {
            for c in api.collections.iter().filter(|c| c.identity.is_folders) {
                let key = (snapshot::tenant_dir(api.name), c.name.to_string());
                for item in files.get_mut(&key).into_iter().flatten() {
                    for field in [Some(c.name_key), c.content.parent_key]
                        .into_iter()
                        .flatten()
                    {
                        let now = item.get(field).and_then(Value::as_str);
                        let to = now.and_then(|n| pairs.iter().find(|(config, _)| config == n));
                        if let (Some((_, listed)), Some(fields)) = (to, item.as_object_mut()) {
                            let listed = Value::from(listed.as_str());
                            fields.insert(field.to_string(), listed);
                        }
                    }
                }
            }
        }
        self.change().source = Source::Memory(files);
        Ok(self)
    }

    fn rename_with(self, renames: &[(String, String)], definitions: bool) -> Result<Snapshot> {
        if renames.is_empty() {
            return Ok(self);
        }
        let target = |name: &str| -> String {
            renames
                .iter()
                .find(|(from, _)| from == name)
                .map_or(name, |(_, to)| to.as_str())
                .to_string()
        };
        for (i, (from, _)) in renames.iter().enumerate() {
            if self.manifest.folder(from).is_none() {
                let known: Vec<String> = self
                    .manifest
                    .folders
                    .iter()
                    .map(|f| printable(&f.name))
                    .collect();
                bail!(
                    "{} has no folder `{}` to rename; names are case-sensitive. Folders: {}",
                    self.shown,
                    printable(from),
                    known.join(", ")
                );
            }
            if renames[..i].iter().any(|(earlier, _)| earlier == from) {
                bail!("folder `{}` is renamed twice", printable(from));
            }
        }
        let taken = |name: &str| renames.iter().any(|(from, to)| to == name && from != name);
        let mut files = BTreeMap::new();
        let mut inherited: BTreeMap<String, usize> = BTreeMap::new();
        for entry in &self.manifest.folders {
            for c in client::all_collections() {
                let Some(mut items) = self.items(entry, c.name)? else {
                    continue;
                };
                for item in &mut items {
                    let folder = item.get("folder").and_then(Value::as_str);
                    if let Some(name) = folder.filter(|f| taken(f) && target(f) == *f) {
                        *inherited.entry(name.to_string()).or_default() += 1;
                    }
                    let renamed = folder.map(target).map(Value::from);
                    if let (Some(to), Some(fields)) = (renamed, item.as_object_mut()) {
                        fields.insert("folder".to_string(), to);
                    }
                }
                files.insert((entry.dir.clone(), c.name.to_string()), items);
            }
        }
        for entry in self.manifest.snippets.iter().flat_map(|s| &s.exported) {
            for c in self.snippet_collections() {
                let items = self.snippet_items(entry, c.name)?;
                files.insert(
                    (snapshot::snippet_dir(&entry.dir), c.name.to_string()),
                    items,
                );
            }
        }
        // The folder definitions carry the names of the folders listing,
        // so a folder is looked up by its config name before it is renamed.
        let config_name = |listed: &str| -> String {
            let entries = self.manifest.folders.iter();
            let found = entries
                .into_iter()
                .find(|f| f.listed_as.as_deref() == Some(listed));
            found.map_or(listed, |f| f.name.as_str()).to_string()
        };
        for api in scope::TENANT_APIS {
            for c in api.collections {
                let TenantHave::Items(mut items) = self.tenant_have(api, c)? else {
                    continue;
                };
                for item in items
                    .iter_mut()
                    .filter(|_| c.identity.is_folders && definitions)
                {
                    for key in [Some(c.name_key), c.content.parent_key]
                        .into_iter()
                        .flatten()
                    {
                        let Some(now) = item.get(key).and_then(Value::as_str) else {
                            continue;
                        };
                        let known = config_name(now);
                        let to = target(&known);
                        if let (true, Some(fields)) = (to != known, item.as_object_mut()) {
                            fields.insert(key.to_string(), Value::from(to));
                        }
                    }
                }
                files.insert((snapshot::tenant_dir(api.name), c.name.to_string()), items);
            }
        }
        let root = self.dir().map(Path::to_path_buf);
        let shown = self.shown;
        let this = self.kept.into_inputs();
        let mut manifest = this.manifest;
        if let Some(snippets) = &mut manifest.snippets {
            let mut attached: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (folder, names) in std::mem::take(&mut snippets.attached) {
                attached.entry(target(&folder)).or_default().extend(names);
            }
            snippets.attached = attached;
        }
        // Every folder is looked up under the name it has before this call,
        // so two folders that swap names do not take each other's entry.
        let mut renamed = BTreeMap::new();
        for entry in &mut manifest.folders {
            let to = target(&entry.name);
            let first = this.renamed.get(&entry.name).unwrap_or(&entry.name);
            if *first != to {
                renamed.insert(to.clone(), first.clone());
            }
            if to != entry.name {
                entry.name = to;
                entry.listed_as = None;
            }
        }
        for name in manifest
            .skipped_folders
            .iter_mut()
            .chain(&mut manifest.filter)
        {
            *name = target(name);
        }
        for (i, entry) in manifest.folders.iter().enumerate() {
            if manifest.folders[..i].iter().any(|e| e.name == entry.name) {
                bail!(
                    "the renames give two folders of {} the name `{}`",
                    shown,
                    printable(&entry.name)
                );
            }
        }
        if let Some((name, count)) = inherited.iter().next() {
            bail!(
                "cannot rename a folder of {0} to `{1}`: {0} holds {count} object(s) inherited \
                 from a folder of that name, and they could not be told apart from the renamed \
                 folder's own objects; choose another target folder",
                shown,
                printable(name)
            );
        }
        let inputs = Inputs {
            manifest,
            source: Source::Memory(files),
            renamed,
            asked_folders: this.asked_folders,
            lookup_only: this.lookup_only,
            // The tree has the names from before the renames; only `diff`
            // reads it, and it renames nothing. The same holds for the
            // folders covered below a filter.
            tree: None,
            left_out: this.left_out,
            hide_secrets: this.hide_secrets,
            hide_tenant: this.hide_tenant,
            send_tenant: this.send_tenant,
            missing: this.missing.clone(),
            root,
            filter_children: this.filter_children,
            covered_below: BTreeSet::new(),
            unserved: this.unserved,
            unread_parents: this.unread_parents,
            device_scoped: this.device_scoped,
        };
        Ok(Snapshot::of(shown, inputs))
    }

    /// The items of one collection of a folder this side lists, or `None`
    /// when it has no file for it. An unreadable or malformed file is an
    /// error.
    fn items(&self, entry: &FolderEntry, name: &str) -> Result<Option<Vec<Value>>> {
        let shared = self.shared_items(entry, name)?;
        Ok(shared.map(|items| items.to_vec()))
    }

    /// `items` without a copy: the listing as this side keeps it.
    fn shared_items(&self, entry: &FolderEntry, name: &str) -> Result<Option<SharedItems>> {
        let store = &self.kept.handed().folders;
        if let Some(kept) = Handed::get(store, &entry.dir, name) {
            return Ok(kept);
        }
        let read = self.read_items(entry, name)?.map(SharedItems::new);
        Ok(self.kept.handed().keep(store, &entry.dir, name, read))
    }

    /// Reads the items of one collection of a folder and puts them into
    /// the form this side hands out.
    fn read_items(&self, entry: &FolderEntry, name: &str) -> Result<Option<Vec<Value>>> {
        let mut held = self.items_as_held(entry, name)?;
        // A snapshot from before the own settings of a folder were stored
        // as its own object holds them as the API lists them, with the
        // snippet their inherited form comes from.
        let by_folder = client::collection_named(name)
            .is_some_and(|(_, c)| c.write.address == client::Address::Folder);
        if let (true, Some(items)) = (by_folder, held.as_mut()) {
            let attached = self
                .manifest
                .snippets
                .as_ref()
                .and_then(|s| s.attached.get(&entry.name))
                .map(Vec::as_slice)
                .unwrap_or_default();
            items
                .iter_mut()
                .for_each(|item| snapshot::own_settings(item, &entry.name, attached));
        }
        // What an export strips at a path today is no part of an older
        // snapshot either. A converted snapshot keeps it, so that a plan
        // can say what it does not write.
        let strip = client::collection_named(name).map_or(&[][..], |(_, c)| c.canon.strip);
        if let (None, Some(items)) = (&self.manifest.converted_from, held.as_mut()) {
            items
                .iter_mut()
                .for_each(|item| snapshot::strip_nested(item, strip));
        }
        Ok(held.map(|items| self.handed_out(name, &entry.name, items)))
    }

    fn items_as_held(&self, entry: &FolderEntry, name: &str) -> Result<Option<Vec<Value>>> {
        match &self.source {
            Source::Dir(root) => {
                let held = self.manifest.may_hold(name)
                    && !entry.unavailable.iter().any(|u| u == name)
                    && client::collection_named(name).is_some_and(|(_, c)| c.serves(&entry.name));
                let files = self.manifest.files.as_deref();
                snapshot::read_listed(root, &entry.dir, name, files, held)
            }
            Source::Memory(files) => Ok(files.get(&(entry.dir.clone(), name.to_string())).cloned()),
        }
    }

    /// The collections this side holds a file of for every exported
    /// snippet, in rank order. A name the registry does not know is left
    /// out.
    pub fn snippet_collections(&self) -> Vec<&'static Collection> {
        let Some(data) = &self.manifest.snippets else {
            return Vec::new();
        };
        let held = data.held();
        client::all_collections()
            .filter(|c| held.contains(&c.name) && c.in_snippets())
            .collect()
    }

    /// The rules of one rulebase of a snippet this side's manifest lists.
    /// A missing file means a damaged snapshot.
    fn snippet_items(&self, entry: &SnippetEntry, name: &str) -> Result<Vec<Value>> {
        let shared = self.shared_snippet_items(entry, name)?;
        Ok(shared.to_vec())
    }

    /// `snippet_items` without a copy.
    fn shared_snippet_items(&self, entry: &SnippetEntry, name: &str) -> Result<SharedItems> {
        let dir = snapshot::snippet_dir(&entry.dir);
        let store = &self.kept.handed().snippets;
        let found = match Handed::get(store, &dir, name) {
            Some(kept) => kept,
            None => {
                let found = match &self.source {
                    Source::Dir(root) => {
                        let files = self.manifest.files.as_deref();
                        snapshot::read_listed(root, &dir, name, files, true)?
                    }
                    Source::Memory(files) => files.get(&(dir.clone(), name.to_string())).cloned(),
                };
                let listed = format!("snippet {}", entry.name);
                let found = found.map(|items| self.handed_out(name, &listed, items));
                self.kept
                    .handed()
                    .keep(store, &dir, name, found.map(SharedItems::new))
            }
        };
        found.with_context(|| {
            format!(
                "{}: manifest.yaml lists the snippet {}, but the snapshot has no {name} file \
                 for it; the snapshot is incomplete, so export it again",
                self.shown,
                printable(&entry.name)
            )
        })
    }

    /// The rules of the snippet `name` in listed order, one list per rule
    /// collection this side holds, or `None` when this side does not hold
    /// the snippet.
    pub fn snippet_rules(&self, name: &str) -> Result<Option<SnippetRules>> {
        let Some(entry) = self.manifest.snippets.as_ref().and_then(|s| s.entry(name)) else {
            return Ok(None);
        };
        let mut rules = Vec::new();
        for c in self.snippet_collections() {
            rules.push((c, self.snippet_items(entry, c.name)?));
        }
        Ok(Some(rules))
    }

    /// `snippet_listing` without a copy of the items.
    pub fn shared_snippet_listing(
        &self,
        name: &str,
        collection: &str,
    ) -> Result<Option<SharedItems>> {
        let Some(data) = &self.manifest.snippets else {
            return Ok(None);
        };
        let Some(entry) = data.entry(name) else {
            return Ok(None);
        };
        // What `snippet_collections` holds, asked for one name: a
        // registry collection that a snippet can hold and this side's
        // snippets have a file of.
        let in_snippets =
            client::collection_named(collection).is_some_and(|(_, c)| c.in_snippets());
        if !in_snippets || !data.held().contains(&collection) {
            return Ok(None);
        }
        self.shared_snippet_items(entry, collection).map(Some)
    }

    /// The objects of one collection of the snippet `name` in file order,
    /// or `None` when this side does not hold the snippet or holds no file
    /// of that collection for its snippets.
    #[cfg(test)]
    pub fn snippet_listing(&self, name: &str, collection: &str) -> Result<Option<Vec<Value>>> {
        let shared = self.shared_snippet_listing(name, collection)?;
        Ok(shared.map(|items| items.to_vec()))
    }

    /// The tenant's snippet definitions as this side holds them (the
    /// `snippets` collection of `scope::SETUP`), or `None` when it has
    /// none. A side with definitions read every snippet that is not locked,
    /// so a snippet it does not define is not in its tenant.
    pub fn snippet_definitions(&self) -> Result<Option<Vec<Value>>> {
        let shared = self.shared_snippet_definitions()?;
        Ok(shared.map(|items| items.to_vec()))
    }

    /// `snippet_definitions` without a copy of the items.
    pub fn shared_snippet_definitions(&self) -> Result<Option<SharedItems>> {
        match scope::SETUP.collection(scope::SETUP_SNIPPETS) {
            Some(c) => self.shared_tenant_listing(&scope::SETUP, c),
            None => Ok(None),
        }
    }

    /// True when this side's tenant has no snippet called `name`: the side
    /// holds the snippet definitions, and none has that name.
    pub(super) fn lacks_snippet(&self, name: &str) -> Result<bool> {
        if !self.covers_snippet(name) {
            return Ok(false);
        }
        let Some(defined) = self.shared_snippet_definitions()? else {
            return Ok(false);
        };
        let named = |v: &Value| v.get("name").and_then(Value::as_str) == Some(name);
        Ok(!defined.iter().any(named))
    }

    /// What this side holds for one collection of a tenant-level API. A
    /// collection the manifest says it holds must have its file.
    pub(super) fn tenant_have(&self, api: &TenantApi, c: &TenantCollection) -> Result<TenantHave> {
        Ok(match self.shared_tenant_have(api, c)? {
            Ok(items) => TenantHave::Items(items.to_vec()),
            Err(other) => other,
        })
    }

    /// `tenant_have` without a copy: the items as this side keeps them,
    /// or what it holds in their place (never `TenantHave::Items`).
    fn shared_tenant_have(
        &self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<std::result::Result<SharedItems, TenantHave>> {
        if self.manifest.tenant.is_none() {
            return Ok(Err(TenantHave::NoTenantData));
        }
        let Some(entry) = self.manifest.tenant_entry(api.name) else {
            return Ok(Err(TenantHave::ApiNotExported));
        };
        if entry.unavailable.iter().any(|u| u == c.name) {
            return Ok(Err(TenantHave::Not(NoData::Refused)));
        }
        if !entry.collections.iter().any(|n| n == c.name) {
            return Ok(Err(TenantHave::Not(NoData::NotExported)));
        }
        let dir = snapshot::tenant_dir(api.name);
        let store = &self.kept.handed().tenant;
        if let Some(kept) = Handed::get(store, &dir, c.name) {
            return Ok(Ok(kept));
        }
        let found = match &self.source {
            Source::Dir(root) => {
                snapshot::read_listed(root, &dir, c.name, self.manifest.files.as_deref(), true)?
            }
            Source::Memory(files) => files.get(&(dir.clone(), c.name.to_string())).cloned(),
        };
        let items = found.with_context(|| {
            format!(
                "{}: manifest.yaml lists the tenant-level collection {}/{}, but the snapshot has \
                 no file for it; the snapshot is incomplete, so export it again",
                self.shown, api.name, c.name
            )
        })?;
        let items = match self.hide_tenant {
            _ if self.send_tenant => items
                .into_iter()
                .map(|i| c.with_listed_secrets(i))
                .collect(),
            true => items.into_iter().map(|i| c.without_secrets(i)).collect(),
            false => items,
        };
        let items = SharedItems::new(items);
        Ok(Ok(self.kept.handed().keep(store, &dir, c.name, items)))
    }

    /// `tenant_listing` without a copy of the items.
    pub fn shared_tenant_listing(
        &self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Option<SharedItems>> {
        Ok(self.shared_tenant_have(api, c)?.ok())
    }

    /// The current objects of one tenant-level collection, or `None` when
    /// this side holds no data for it.
    pub fn tenant_listing(
        &self,
        api: &TenantApi,
        c: &TenantCollection,
    ) -> Result<Option<Vec<Value>>> {
        Ok(match self.tenant_have(api, c)? {
            TenantHave::Items(items) => Some(items),
            _ => None,
        })
    }

    /// The snippets whose rules matter for a comparison of `folders`: with
    /// `marked_only`, the ones attached to one of those folders or with a
    /// marker in one of its rule listings, otherwise every snippet the
    /// manifest names. A manifest does not record which folder is above
    /// which, so a snippet that is attached to a folder above and has no
    /// marker is not in the scope of a folder selection.
    pub(super) fn snippets_in_scope(
        &self,
        folders: &[&str],
        marked_only: bool,
    ) -> Result<BTreeSet<String>> {
        let Some(data) = &self.manifest.snippets else {
            return Ok(BTreeSet::new());
        };
        if !marked_only {
            let held = data.exported.iter().map(|e| e.name.clone());
            return Ok(held.chain(data.skipped.iter().cloned()).collect());
        }
        let mut names = BTreeSet::new();
        for folder in folders {
            if self.manifest.folder(folder).is_some() {
                names.extend(data.attached.get(*folder).into_iter().flatten().cloned());
            }
            for c in EXPORT_PATHS.iter().filter(|c| c.is_ordered()) {
                let listed = self.shared_listing(folder, c.name)?;
                for item in listed.iter().flat_map(|items| items.iter()) {
                    if self.manifest.is_marker(item, folder) {
                        names.extend(item.get("name").and_then(Value::as_str).map(String::from));
                    }
                }
            }
        }
        Ok(names)
    }

    pub(super) fn snippet_state(&self, name: &str) -> Result<SnippetState> {
        let Some(data) = &self.manifest.snippets else {
            return Ok(SnippetState::Absent);
        };
        if let Some(entry) = data.entry(name) {
            let mut rules = SharedRules::new();
            for c in self.snippet_collections() {
                rules.push((c, self.shared_snippet_items(entry, c.name)?));
            }
            return Ok(SnippetState::Held(rules));
        }
        Ok(match data.skipped.iter().any(|s| s == name) {
            true => SnippetState::Skipped,
            false => SnippetState::Absent,
        })
    }

    /// Only `NotInTenant` says something about the tenant; the others
    /// mean this side has no data for the folder, so its objects must
    /// not be reported as added or deleted.
    pub(super) fn why_absent(&self, folder: &str) -> Absent {
        if self.manifest.skipped_folders.iter().any(|s| s == folder) {
            Absent::Skipped
        } else if self.snippets_alone() {
            Absent::SnippetsAlone
        } else if !self.manifest.filter.is_empty() && !self.covered_below.contains(folder) {
            Absent::NotSelected
        } else if self.manifest.before_discovery {
            Absent::BeforeDiscovery
        } else {
            Absent::NotInTenant
        }
    }

    /// What this side holds for one collection of `folder`. A folder the
    /// manifest does not list has no objects.
    pub(super) fn have(
        &self,
        folder: &str,
        c: &Collection,
        flag_markers: bool,
        shipped: Option<(&Shipped, &mut LeftOut)>,
        warnings: &mut Vec<String>,
    ) -> Result<Have> {
        let Some(entry) = self.manifest.folder(folder) else {
            return Ok(Have::Items(Loaded::default()));
        };
        if let Some(holds) = self.moved(c, entry)? {
            return Ok(Have::Moved(holds));
        }
        if !self.serves(c, folder) {
            return Ok(Have::Unserved);
        }
        // A tenant that does not serve the collection at all holds no
        // object of it, which is something known: what the other side
        // holds there is a difference.
        if self.does_not_serve(c.name) {
            return Ok(Have::Items(Loaded::default()));
        }
        if entry.unavailable.iter().any(|u| u == c.name) {
            return Ok(Have::Not(NoData::Refused));
        }
        // An older export read such a collection for the root folder alone.
        let elsewhere = c.everywhere_since.is_some_and(|since| {
            folder != "All" && !snapshot::written_since(&self.manifest.tool_version, since)
        });
        if elsewhere || !self.manifest.may_hold(c.name) {
            return Ok(Have::Not(NoData::NotExported));
        }
        let Some(shared) = self.shared_items(entry, c.name)? else {
            if self.manifest.collections.is_empty() {
                return Ok(Have::Not(NoData::NoFile));
            }
            bail!(
                "{}: manifest.yaml lists the collection {}, but folder {} has no file for it; \
                 the snapshot is incomplete, so export it again",
                self.shown,
                c.name,
                printable(folder)
            );
        };
        // An object of a snippet this side itself counts as shipped is
        // counted; one of a snippet only the other side locks is the
        // user's, and the snippet gets a line of its own.
        let kept: Option<Vec<usize>> = shipped.map(|(shipped, left_out)| {
            let mut stays = |item: &Value| {
                if !shipped.folder_item(item) {
                    return true;
                }
                match left_out.own.folder_item(item) {
                    true => left_out.folder_objects += 1,
                    false => {
                        let name = item.get("snippet").and_then(Value::as_str);
                        left_out.foreign.extend(name.map(str::to_string));
                    }
                }
                false
            };
            (0..shared.len()).filter(|&at| stays(&shared[at])).collect()
        });
        let place = Place {
            folder: folder.to_string(),
            collection: c.name,
            scope: Scope::Folder,
        };
        let flag = flag_markers && c.is_ordered();
        self.load_kept(&shared, kept.as_deref(), &place, flag, warnings)
            .map(Have::Items)
    }

    /// The items of one file by key. Two named objects with one key are an
    /// error, and objects without a name give a warning. With
    /// `flag_markers`, a snippet marker gets a key of its own.
    pub(super) fn load(
        &self,
        items: Vec<Value>,
        place: &Place,
        flag_markers: bool,
        warnings: &mut Vec<String>,
    ) -> Result<Loaded> {
        let items = items.into_iter().map(Held::Own).collect();
        self.load_held(items, place, flag_markers, warnings)
    }

    /// `load` for the items of a listing this side keeps, of which no
    /// copy is made: all of them, or the ones at the indexes `only`.
    pub(super) fn load_kept(
        &self,
        items: &SharedItems,
        only: Option<&[usize]>,
        place: &Place,
        flag_markers: bool,
        warnings: &mut Vec<String>,
    ) -> Result<Loaded> {
        let kept = |at: usize| Held::Kept(items.clone(), at);
        let items = match only {
            Some(only) => only.iter().copied().map(kept).collect(),
            None => (0..items.len()).map(kept).collect(),
        };
        self.load_held(items, place, flag_markers, warnings)
    }

    fn load_held(
        &self,
        items: Vec<Held>,
        place: &Place,
        flag_markers: bool,
        warnings: &mut Vec<String>,
    ) -> Result<Loaded> {
        let mut loaded = Loaded::default();
        let mut copies: BTreeMap<String, usize> = BTreeMap::new();
        let mut nameless = 0usize;
        // Tenant-level keys that more than one locked object holds: such
        // copies are never written, so they are matched by their content.
        let mut by_content: BTreeSet<String> = BTreeSet::new();
        if let Some(c) = place.tenant_collection() {
            let mut seen: BTreeMap<String, (usize, bool)> = BTreeMap::new();
            for v in &items {
                if let Some(key) = c.key_of(v) {
                    let entry = seen.entry(key).or_insert((0, true));
                    entry.0 += 1;
                    entry.1 &= c.is_locked(v);
                }
            }
            by_content = seen
                .into_iter()
                .filter(|(_, (n, locked))| *n > 1 && *locked)
                .map(|(key, _)| key)
                .collect();
        }
        for v in items {
            let mut object = match place.tenant_collection() {
                // A tenant-level object has its own key and no folder.
                Some(c) => ObjectKey {
                    name: c.key_of(&v),
                    folder: String::new(),
                    snippet: None,
                },
                None => ObjectKey::keyed(place.collection, &v, place.listed()),
            };
            // Every rule of a snippet's file names that snippet.
            if place.scope == Scope::Snippet
                && object.snippet.as_deref() == Some(place.folder.as_str())
            {
                object.snippet = None;
            }
            let content = match &object.name {
                Some(key) if by_content.contains(key) => {
                    let text = v.to_string();
                    let seen = copies.entry(text.clone()).or_default();
                    *seen += 1;
                    Some((text, *seen - 1))
                }
                Some(_) => None,
                None => {
                    nameless += 1;
                    let text = v.to_string();
                    let seen = copies.entry(text.clone()).or_default();
                    *seen += 1;
                    Some((text, *seen - 1))
                }
            };
            let k = Key {
                object,
                content,
                marker: flag_markers && self.manifest.is_marker(&v, place.listed()),
            };
            if loaded.objects.contains_key(&k) {
                bail!(
                    "{}: duplicate object {}/{}/{} in one collection; diff cannot tell the copies apart",
                    self.shown,
                    place.shown(),
                    place.collection,
                    k.label(place.listed())
                );
            }
            loaded.order.push(k.clone());
            loaded.objects.insert(k, v);
        }
        if nameless > 0 {
            warnings.push(format!(
                "{}: {}/{} holds {nameless} object(s) without a name; they are matched by \
                 their whole content, so a changed one is reported as deleted and added",
                self.shown,
                place.shown(),
                place.collection
            ));
        }
        Ok(loaded)
    }
}

/// What a comparison left out of one side because the other side holds no
/// predefined content.
#[derive(Debug, Default)]
pub(super) struct LeftOut {
    /// Objects of predefined snippets in the listings of folders.
    pub(super) folder_objects: usize,
    /// Predefined snippets the side holds.
    pub(super) snippets: BTreeSet<String>,
    /// Locked tenant-level objects.
    pub(super) tenant_objects: usize,
    /// The snippets this side itself counts as shipped: the ones its
    /// manifest left out, the ones its own definitions lock, and the fixed
    /// names.
    pub(super) own: Shipped,
    /// Snippets whose objects or folder copies this side holds as its own
    /// and that only the other side counts as shipped. Each gets a line.
    pub(super) foreign: BTreeSet<String>,
}

impl Snapshot {
    /// What counts as shipped content in a comparison of `a` and `b`, or
    /// `None` when both sides hold that content and it is compared. The
    /// locked snippets are the ones either manifest recorded when it left
    /// them out and the ones the snippet definitions of either side lock.
    /// Each side's `LeftOut` starts with the snippets that side itself
    /// counts as shipped.
    pub(super) fn shipped_between(
        a: &Snapshot,
        b: &Snapshot,
    ) -> Result<Option<(Shipped, [LeftOut; 2])>> {
        let left_out = |s: &Snapshot| s.manifest.without_predefined.is_some();
        if !left_out(a) && !left_out(b) {
            return Ok(None);
        }
        // `None` for a side that cannot say which snippets it counts as
        // shipped: it holds predefined content and no snippet definitions
        // (an export limited with --folder, or an older one). Such a side
        // is taken to agree with the other.
        let own = |side: &Snapshot| -> Result<Option<BTreeSet<String>>> {
            let recorded = side.manifest.without_predefined.as_ref();
            let defined = side.shared_snippet_definitions()?;
            if recorded.is_none() && defined.is_none() {
                return Ok(None);
            }
            let mut names: BTreeSet<String> = recorded.into_iter().flatten().cloned().collect();
            let defined = defined.as_deref().map_or(&[][..], Vec::as_slice);
            names.extend(Shipped::locked_snippets(defined));
            Ok(Some(names))
        };
        let (own_a, own_b) = (own(a)?, own(b)?);
        let names: BTreeSet<String> = own_a.iter().chain(&own_b).flatten().cloned().collect();
        let side = |own: Option<BTreeSet<String>>| LeftOut {
            own: Shipped::with(own.unwrap_or_else(|| names.clone())),
            ..LeftOut::default()
        };
        Ok(Some((
            Shipped::with(names.clone()),
            [side(own_a), side(own_b)],
        )))
    }

    /// The keys this side recorded of the objects of the tenant-level
    /// collection `collection` of `api` it left out, or why they are not
    /// known. A side with no entry for the API left nothing out of it.
    pub(super) fn recorded(
        &self,
        api: &str,
        collection: &str,
    ) -> std::result::Result<BTreeSet<String>, String> {
        match self.left_out.get(api) {
            None => Ok(BTreeSet::new()),
            Some(Recorded::Unknown(why)) => Err(why.clone()),
            Some(Recorded::Known(keys)) => keys.get(collection).cloned().ok_or_else(|| {
                format!(
                    "its {}/{}.yaml has no entry for this collection",
                    snapshot::tenant_dir(api),
                    snapshot::LEFT_OUT_FILE
                )
            }),
        }
    }

    /// The names of the locked objects of `parent` this side lists.
    pub(super) fn locked_parents(
        &self,
        api: &TenantApi,
        parent: &TenantCollection,
    ) -> Result<BTreeSet<String>> {
        let listed = self.shared_tenant_listing(api, parent)?;
        let listed = listed.as_deref().map_or(&[][..], Vec::as_slice);
        Ok(parent.locked_names(listed))
    }
}
