//! Whether the tenant will hold an object of a collection with private
//! keys (a certificate) with its key once the plan ran.

use super::pass::Pass;
use crate::client::Keyed;
use crate::error::Result;
use crate::import::keys_files::{defined_in, is_ca, issuer_absent, Arrivals};
use crate::import::{listing_of, ContainerRef, ObjectAt, ObjectAtRef};
use crate::json::Value;
use std::collections::BTreeSet;

/// The question for one name, as a write in `folder` resolves it in the
/// collection `collection`.
pub(super) struct KeyCheck<'c, 'a> {
    pub(super) pass: Pass<'c, 'a>,
    pub(super) folder: &'c str,
    pub(super) collection: &'static str,
    pub(super) keyed: Keyed,
    pub(super) name: &'c str,
    /// The creates and updates this pass plans.
    pub(super) writes: &'c BTreeSet<ObjectAt>,
}

impl KeyCheck<'_, '_> {
    /// True when the object of the name will be in the tenant without its
    /// private key.
    pub(super) fn keyless(&self) -> Result<bool> {
        let live = self.pass.inp.live;
        // The tenant did not list this collection for the folder (a
        // folder the plan creates, a refusal): only an object the
        // snapshot holds as the folder's own is known, because the plan
        // creates it as the snapshot has it.
        match listing_of(live, self.folder, self.collection)? {
            None => self.keyless_unlisted(),
            Some(_) => self.keyless_listed(),
        }
    }

    fn home(&self, v: &Value) -> String {
        defined_in(v, self.folder)
    }

    /// The object a side lists under the name for the folder. The folder's
    /// own object is the one a name resolves to there, before a copy from
    /// a folder above or a snippet.
    fn of(&self, side: &crate::diff::Snapshot) -> Result<Option<Value>> {
        let own = |v: &Value| {
            v.get("snippet").is_none()
                && v.get("folder").and_then(Value::as_str) == Some(self.folder)
        };
        Ok(
            listing_of(side, self.folder, self.collection)?.and_then(|items| {
                let named = |v: &&Value| v.get("name").and_then(Value::as_str) == Some(self.name);
                items
                    .iter()
                    .filter(named)
                    .find(|v| own(v))
                    .or_else(|| items.iter().find(named))
                    .cloned()
            }),
        )
    }

    /// A key the user gave from a file in this run counts like a key of
    /// the snapshot.
    fn given_by_file(&self, v: &Value) -> bool {
        let given = &self.pass.inp.keys_from_files;
        given.contains(&(self.home(v), self.name.to_string()))
    }

    /// A key of the snapshot counts only when this pass plans a create
    /// or an update of the object. That the object is in scope is not
    /// enough: a write the client would refuse, or one that is left out
    /// for another reason, carries no key.
    fn written(&self, v: &Value) -> bool {
        self.writes_at(&self.home(v), self.name)
    }

    fn writes_at(&self, home: &str, name: &str) -> bool {
        let at = ObjectAtRef::new(ContainerRef::of(home), self.collection, name);
        self.writes.contains(at.key())
    }

    /// True when the tenant will hold the snapshot's object `v` with its
    /// key. Only a key block is a key (a placeholder is none), and a key
    /// counts only when the tenant will keep it: the API drops the key of
    /// a certificate whose issuing CA it lacks.
    fn has_key(&self, v: &Value) -> bool {
        let inp = self.pass.inp;
        let block = v.get(self.keyed.key);
        let arrivals = Arrivals {
            sides: (inp.live, inp.snap),
            written: &|home, name| self.writes_at(home, name),
            keys: &inp.keys_from_files,
        };
        // The API drops the key for the folder the certificate is in, not
        // for the one that names it.
        let home = self.home(v);
        (block.is_some_and(|k| crate::snapshot::is_key_block(k) && self.written(v))
            || self.given_by_file(v))
            && !issuer_absent(v, (self.collection, &home), &arrivals).unwrap_or(false)
    }

    /// The tenant's read says that an object has no key only when it
    /// asked for the keys, and never for a CA: the key export never gives
    /// the key of a CA (seen live), so a CA the tenant holds may have one.
    fn read_keyless(&self, theirs: &Value) -> bool {
        theirs.get(self.keyed.key) == Some(&Value::Null) && !is_ca(theirs)
    }

    fn keyless_unlisted(&self) -> Result<bool> {
        let inp = self.pass.inp;
        let Some(ours) = self.of(inp.snap)? else {
            return Ok(false);
        };
        let above = self.home(&ours);
        if above == self.folder {
            return Ok(!self.has_key(&ours));
        }
        // A copy from a folder above: what the tenant's read says of the
        // object where it is defined.
        let named = |v: &&Value| {
            v.get("name").and_then(Value::as_str) == Some(self.name) && self.home(v) == above
        };
        let cx = self.pass.cx;
        match listing_of(inp.live, &above, self.collection)? {
            // What the tenant holds there stays or gets the snapshot's
            // key, and what it lacks there the plan creates as the
            // snapshot has it.
            Some(items) => Ok(match items.iter().find(named) {
                Some(theirs) => self.read_keyless(theirs) && !self.has_key(&ours),
                None => !self.has_key(&ours),
            }),
            // The folder or snippet above is one the plan creates too,
            // however many new folders up: the object arrives as the
            // snapshot has it.
            None if cx.is_fresh(ContainerRef::of(&above)) => Ok(!self.has_key(&ours)),
            None => Ok(false),
        }
    }

    fn keyless_listed(&self) -> Result<bool> {
        let inp = self.pass.inp;
        Ok(match (self.of(inp.live)?, self.of(inp.snap)?) {
            // The snapshot's object of the name is another object than
            // the one the tenant lists there (an override of a copy from
            // above): the plan creates it, with the key the snapshot or a
            // file gives.
            (Some(theirs), Some(ours))
                if self.home(&theirs) != self.home(&ours) && self.written(&ours) =>
            {
                !self.has_key(&ours)
            }
            (Some(theirs), ours) => {
                // A key of the snapshot is added by this plan. The name
                // resolves to the snapshot's object once the plan is
                // applied, and to the tenant's where the snapshot has
                // none.
                let given = match &ours {
                    Some(ours) if self.home(ours) == self.home(&theirs) => self.has_key(ours),
                    _ => self.given_by_file(&theirs),
                };
                self.read_keyless(&theirs) && !given
            }
            // The plan creates it from the snapshot, without a key when
            // the snapshot holds none.
            (None, Some(ours)) => !self.has_key(&ours),
            (None, None) => false,
        })
    }
}
