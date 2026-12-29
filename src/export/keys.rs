use crate::client::{self, ClientError, Collection, ScmClient};
use crate::error::{Context, Result};
use crate::json::Value;
use crate::snapshot;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// What `GET <path>/<id>` gave for the `secrets_by_id` keys of the objects
/// read so far, by collection and id. A folder lists the objects of the
/// folders above it with the same ids, so each object is read once.
pub(super) type SecretsById = BTreeMap<(&'static str, String), Vec<(&'static str, Value)>>;

/// Puts into each item of a collection with `secrets_by_id` the values the
/// answer by id holds for those keys, in place of what the listing shows
/// there (a mask). An item without a UUID id, or without any of the keys,
/// is left as listed, and so is a key the answer does not hold.
pub(super) fn read_secrets_by_id(
    client: &mut ScmClient,
    c: &Collection,
    items: &mut [Value],
    read: &mut SecretsById,
) -> Result<()> {
    if c.secret.by_id.is_empty() {
        return Ok(());
    }
    for item in items.iter_mut() {
        let Some(id) = item.get("id").and_then(Value::as_str).map(str::to_string) else {
            continue;
        };
        let masked = c.secret.by_id.iter().any(|key| item.get(key).is_some());
        if !masked || !client::is_uuid(&id) {
            continue;
        }
        let key = (c.name, id);
        if !read.contains_key(&key) {
            let found = client
                .secrets_by_id(c, &key.1)
                .with_context(|| format!("read the secret of one object of {}", c.name))?;
            read.insert(key.clone(), found);
        }
        if let (Some(fields), Some(found)) = (item.as_object_mut(), read.get(&key)) {
            for (name, value) in found {
                fields.insert((*name).to_string(), value.clone());
            }
        }
    }
    Ok(())
}

/// The private keys an export read for the objects of `keyed` collections
/// (certificates), by collection and id, under one passphrase made for
/// this run. A folder lists the certificates of the folders above it with
/// the same ids, so each is exported once.
pub(super) struct KeysRead {
    passphrase: String,
    /// True for the tenant side of an import: an object without a key
    /// gets a `null` under the key.
    mark_keyless: bool,
    keys: BTreeMap<(&'static str, String), Option<String>>,
    refused: BTreeMap<&'static str, usize>,
    /// The objects whose key export the API refused: whether they have a
    /// key is not known.
    unknown: BTreeSet<(&'static str, String)>,
    /// The same objects as a snapshot file tells them (`same_object`).
    refused_objects: BTreeSet<String>,
}

/// What tells an object of a keyed collection in a snapshot file: the
/// collection, where the object is defined, its name, and its public part.
fn same_object(collection: &str, keyed: &client::Keyed, item: &Value) -> String {
    let parts = ["name", "folder", "snippet", keyed.public].map(|key| item[key].clone());
    Value::Array(
        std::iter::once(Value::from(collection))
            .chain(parts)
            .collect(),
    )
    .to_string()
}

impl KeysRead {
    pub(super) fn new(mark_keyless: bool) -> Result<Self> {
        Ok(KeysRead {
            mark_keyless,
            passphrase: snapshot::key_passphrase(&random_bytes()?),
            keys: BTreeMap::new(),
            refused: BTreeMap::new(),
            unknown: BTreeSet::new(),
            refused_objects: BTreeSet::new(),
        })
    }

    /// Puts the encrypted private key and the passphrase into each item
    /// that has a key. An object without a key stays as listed. An export
    /// the API refuses with HTTP 400 (a key that may not be exported)
    /// leaves the object without its key and is counted for a warning.
    pub(super) fn read(
        &mut self,
        client: &mut ScmClient,
        c: &Collection,
        items: &mut [Value],
        left_out: &dyn Fn(&Value) -> bool,
    ) -> Result<()> {
        let Some(keyed) = c.secret.keyed else {
            return Ok(());
        };
        for item in items.iter_mut().filter(|item| !left_out(item)) {
            let Some(id) = item.get("id").and_then(Value::as_str).map(str::to_string) else {
                continue;
            };
            if !client::is_uuid(&id) {
                continue;
            }
            let at = (c.name, id);
            if !self.keys.contains_key(&at) {
                let key = match client.export_key(c, &at.1, &self.passphrase) {
                    Ok(key) => key,
                    // Refused for this object: a key that may not be
                    // exported (400), a service account that may only read
                    // (403), or an object that went away since the listing
                    // (404). The export goes on without that key.
                    Err(ClientError::Status {
                        status: 400 | 403 | 404,
                        ..
                    }) => {
                        *self.refused.entry(c.name).or_default() += 1;
                        // Nothing is known about this object's key.
                        self.unknown.insert(at.clone());
                        None
                    }
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("export the key of one object of {}", c.name))
                    }
                };
                self.keys.insert(at.clone(), key);
            }
            if self.unknown.contains(&at) {
                self.refused_objects
                    .insert(same_object(c.name, &keyed, item));
            }
            match (item.as_object_mut(), self.keys.get(&at)) {
                (Some(fields), Some(Some(key))) => {
                    fields.insert(keyed.key.to_string(), Value::from(key.as_str()));
                    fields.insert(
                        keyed.passphrase.to_string(),
                        Value::from(self.passphrase.as_str()),
                    );
                }
                // For an import the tenant side says which of its objects
                // were asked and have no key, so that one the API left
                // behind without its key is told from one that matches.
                (Some(fields), Some(None)) if self.mark_keyless && !self.unknown.contains(&at) => {
                    fields.insert(keyed.key.to_string(), Value::Null);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The objects whose key export the API refused (`same_object`).
    pub(super) fn refused_objects(&self) -> BTreeSet<String> {
        self.refused_objects.clone()
    }

    pub(super) fn warnings(&self) -> Vec<String> {
        self.refused
            .iter()
            .map(|(name, count)| {
                format!(
                    "warning: the API refused to export {count} object(s) of {name}; each is in \
                     this snapshot without its private key"
                )
            })
            .collect()
    }
}

/// Keeps the private key and passphrase the previous snapshot holds for a
/// certificate that did not change. The API encrypts a key anew for every
/// export, so without this two exports of one tenant state would differ
/// in every certificate with a key. A certificate whose key export the API
/// refused this time (`refused`) keeps the key the previous snapshot holds
/// for it too: the refusal may pass, and nobody who lacks the right to
/// export the key can read it again. Returns how many keys were kept that
/// way.
pub(super) fn reuse_keys(
    previous: &Path,
    files: &mut [(String, &'static str, Vec<Value>)],
    refused: &BTreeSet<String>,
) -> usize {
    let mut kept = 0;
    for (dir, name, items) in files.iter_mut() {
        let Some(keyed) = client::collection_named(name).and_then(|(_, c)| c.secret.keyed) else {
            continue;
        };
        let was_refused = |item: &Value| refused.contains(&same_object(name, &keyed, item));
        if !items
            .iter()
            .any(|i| i.get(keyed.key).is_some() || was_refused(i))
        {
            continue;
        }
        let Ok(Some(before)) = snapshot::read_collection_in(previous, dir, name) else {
            continue;
        };
        for item in items.iter_mut() {
            let same = |old: &&Value| {
                ["name", "folder", "snippet", keyed.public]
                    .iter()
                    .all(|key| old.get(key) == item.get(key))
                    && snapshot::is_key_block(&old[keyed.key])
                    && snapshot::is_key_passphrase(&old[keyed.passphrase])
            };
            let lost = item.get(keyed.key).is_none();
            if lost && !refused.contains(&same_object(name, &keyed, item)) {
                continue;
            }
            if let Some(old) = before.iter().find(same) {
                kept += usize::from(lost);
                let (key, passphrase) = (old[keyed.key].clone(), old[keyed.passphrase].clone());
                if let Some(fields) = item.as_object_mut() {
                    fields.insert(keyed.key.to_string(), key);
                    fields.insert(keyed.passphrase.to_string(), passphrase);
                }
            }
        }
    }
    kept
}

/// 12 random bytes: from `/dev/urandom` where that exists, and otherwise
/// from the keys the standard library seeds its hash maps with, which
/// come from the operating system's random source too.
pub(crate) fn random_bytes() -> Result<[u8; 12]> {
    use std::hash::{BuildHasher, Hasher};
    use std::io::Read;
    let mut bytes = [0u8; 12];
    let read = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes));
    if read.is_err() {
        for chunk in bytes.chunks_mut(4) {
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_u64(0);
            chunk.copy_from_slice(&hasher.finish().to_le_bytes()[..chunk.len()]);
        }
    }
    Ok(bytes)
}
