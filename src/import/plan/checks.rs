//! The reference checks of a pass: a write must not name an object the
//! tenant will not have, and a delete must not leave a referrer behind.

use super::containers::Containers;
use super::pass::{Pass, PassState};
use super::state::{has_listing, named, Changes, Kind, Listing, Pending, Views};
use super::{Dependent, Inherited};
use crate::client::{self, Reference};
use crate::diff::{self, Item, Snapshot};
use crate::error::Result;
use crate::import::{
    at_of, collection_named, listing_of, references, shown_container, snippet_key, snippet_of,
    target_label, Place, Target, REFERRERS_SHOWN,
};
use crate::json::Value;
use crate::snapshot::ObjectKey;
use crate::text::printable;
use std::collections::{BTreeMap, BTreeSet};

/// The names of the objects the snapshot lists in a collection of a
/// container, read once per pass; `None` where the snapshot has no listing.
pub(super) type SnapshotNames<'p> = BTreeMap<(&'p str, &'static str), Option<BTreeSet<String>>>;

/// The rules of folders that the plan deletes, by collection, folder, and
/// name.
pub(super) type RuleDeletes<'p> = BTreeSet<(&'static str, &'p str, &'p str)>;

/// Collects the folder rules among the planned deletes.
pub(super) fn rule_deletes(pending: &[Pending]) -> RuleDeletes<'_> {
    pending
        .iter()
        .filter(|p| p.kind == Kind::Delete)
        .map(|p| at_of(&p.op))
        .filter(|at| at.tenant.is_none() && snippet_of(&at.folder).is_none())
        .filter(|at| collection_named(at.collection).1.rulebase().is_some())
        .map(|at| (at.collection, at.folder.as_str(), at.name.as_str()))
        .collect()
}

/// The objects a converted snapshot holds that the tenant provides from
/// above with other content, by name.
struct InheritedNames<'r> {
    /// The ones that are not created, each with its folder, its collection,
    /// and why. A write that names one would use the tenant's object.
    shadowed: BTreeMap<&'r str, Vec<(&'r str, &'static str, String)>>,
    /// With `--use-inherited`: the ones a write names on purpose, each with
    /// where the tenant's object comes from and how it differs.
    used: BTreeMap<&'r str, Vec<(&'r str, &'static str, String, String)>>,
}

impl<'r> InheritedNames<'r> {
    /// Reads the provided items of other content from the report.
    fn of(report: &'r diff::Report, inherited: Inherited) -> InheritedNames<'r> {
        // The objects a converted snapshot holds that are not created because a
        // folder above holds one of their name with other content, or in the
        // other collection of a pair that shares names. A write that names one
        // would use the tenant's object, so it is held back with it.
        let mut shadowed: BTreeMap<&str, Vec<(&str, &'static str, String)>> = BTreeMap::new();
        // With `--use-inherited`: the same objects, which a write names on
        // purpose, each with where the tenant's object comes from and how it
        // differs, for one note per write that uses it.
        let mut used: BTreeMap<&str, Vec<(&str, &'static str, String, String)>> = BTreeMap::new();
        for item in &report.items {
            let Item::Provided {
                place,
                key,
                value,
                by,
                by_collection,
                same: false,
                locked,
                ..
            } = item
            else {
                continue;
            };
            let Some(name) = key.object.name.as_deref() else {
                continue;
            };
            if key.object.folder != place.folder || key.object.snippet.is_some() {
                continue;
            }
            let same_collection = *by_collection == place.collection;
            // With `--use-inherited` a write names the tenant's object on
            // purpose; a name the other collection of a pair holds is still
            // held back, because the write would name another kind of object.
            if same_collection && inherited == Inherited::Use {
                used.entry(name).or_default().push((
                    place.folder.as_str(),
                    place.collection,
                    diff::provided_by(by, *locked),
                    diff::provided_diff(place.collection, value, by),
                ));
                continue;
            }
            let cause = match same_collection {
                true => "a folder above holds with other content".to_string(),
                false => format!("a folder above holds as an object of {by_collection}"),
            };
            shadowed.entry(name).or_default().push((
                place.folder.as_str(),
                place.collection,
                cause,
            ));
        }
        InheritedNames { shadowed, used }
    }
}

/// What the check of the planned writes reads.
pub(super) struct WriteCheck<'c, 'a, 'p> {
    pub(super) pass: Pass<'c, 'a>,
    pub(super) views: &'c Views<'c>,
    pub(super) rule_deletes: &'c RuleDeletes<'p>,
}

impl<'p> WriteCheck<'_, '_, 'p> {
    /// A write that names an object the snapshot holds and the tenant will
    /// not have (a snippet object, or one from a folder the import does not
    /// cover) is planned, with a note. A member that names no object in the
    /// snapshot either is a literal such as `any` or an address.
    pub(super) fn check_writes(
        &self,
        report: &diff::Report,
        pending: &'p [Pending],
        st: &mut PassState,
    ) -> Result<SnapshotNames<'p>> {
        let mut snapshot_names: SnapshotNames = BTreeMap::new();
        let provided = InheritedNames::of(report, self.pass.inp.inherited);
        for p in pending.iter().filter(|p| p.kind != Kind::Delete) {
            let at = at_of(&p.op);
            for (reference, name) in references(at.collection, &p.value) {
                self.reference(&provided, (p, reference, name), &mut snapshot_names, st)?;
            }
        }
        Ok(snapshot_names)
    }

    /// True when the write is the create of a rule whose twin in the other
    /// rulebase this plan deletes: the delete goes right before the create,
    /// so without the create the delete must go too, or the tenant loses
    /// the rule.
    fn swaps_rulebase(&self, p: &Pending) -> bool {
        let at = at_of(&p.op);
        let twin = collection_named(at.collection).1.other_rulebase();
        twin.is_some_and(|twin| {
            p.kind == Kind::Create
                && self
                    .rule_deletes
                    .contains(&(twin.name, at.folder.as_str(), at.name.as_str()))
        })
    }

    /// Checks one name a pending write holds in a reference field: a note
    /// for a name that uses the tenant's object on purpose, and a hold-back
    /// for one that would use it by accident, that needs a key the
    /// certificate lacks, or that the tenant will not have.
    fn reference(
        &self,
        provided: &InheritedNames,
        (p, reference, name): (&'p Pending, &'static Reference, &str),
        snapshot_names: &mut SnapshotNames<'p>,
        st: &mut PassState,
    ) -> Result<()> {
        let cx = self.pass.cx;
        let (shadowed, used) = (&provided.shadowed, &provided.used);
        let at = at_of(&p.op);
        let shadow = shadowed
            .get(name)
            .into_iter()
            .flatten()
            .find(|(home, c, _)| reference.to.contains(c) && cx.can_name(&at.folder, home));
        let uses = used
            .get(name)
            .into_iter()
            .flatten()
            .find(|(home, c, ..)| reference.to.contains(c) && cx.can_name(&at.folder, home));
        if let Some((_, c, provider, diff)) = uses {
            st.notes.push(format!(
                "{}: its `{}` names `{}`, which {provider} holds with other content than the \
                 converted {c} object; this write uses the tenant's object (--use-inherited). \
                 `-` is the converted object, `+` the tenant's:\n{}",
                target_label(at),
                reference.field,
                printable(name),
                diff.trim_end()
            ));
        }
        if let Some((_, _, cause)) = shadow {
            st.risky
                .dependents
                .entry((at.folder.clone(), at.collection, at.name.clone()))
                .or_insert(Dependent {
                    field: reference.field,
                    names: name.to_string(),
                    cause: cause.clone(),
                    shadowed: true,
                    keyless: false,
                });
            return Ok(());
        }
        if self.lacks_key(at, reference, name)? {
            // A rule that changes its rulebase is deleted right before it
            // is created. Without the create the delete must go too, or
            // the tenant loses the rule.
            if self.swaps_rulebase(p) {
                st.risky.rules.insert(
                    (at.folder.clone(), at.collection, at.name.clone()),
                    format!(
                        "the create needs the private key of the certificate `{}` (`{}`), \
                         which the tenant would hold without that key, so the tenant would \
                         refuse it and would then be without the rule",
                        printable(name),
                        reference.field
                    ),
                );
                return Ok(());
            }
            st.risky
                .dependents
                .entry((at.folder.clone(), at.collection, at.name.clone()))
                .or_insert(Dependent {
                    field: reference.field,
                    names: name.to_string(),
                    cause: KEYLESS_CAUSE.to_string(),
                    shadowed: false,
                    keyless: true,
                });
            return Ok(());
        }
        self.missing(p, reference, name, snapshot_names, st)
    }

    /// True when the field uses a certificate with its private key and the
    /// certificate of that name will be in the tenant without one.
    fn lacks_key(&self, at: &Target, reference: &'static Reference, name: &str) -> Result<bool> {
        let (live, snap) = (self.pass.inp.live, self.pass.inp.snap);
        let keys_from_files = &self.pass.inp.keys_from_files;
        // A field that uses a certificate with its private key, and a
        // certificate the tenant will hold without one: the API
        // refuses that write (seen live for an inbound inspection
        // rule), so it is left out until the certificate has its key.
        let needs_key = client::KEY_USERS
            .iter()
            .any(|(c, field)| *c == at.collection && *field == reference.field);
        if !needs_key {
            return Ok(false);
        }
        let mut keyless = false;
        for t in reference.to {
            let Some(keyed) = collection_named(t).1.keyed else {
                continue;
            };
            let of = |side: &Snapshot| -> Result<Option<Value>> {
                // The folder's own certificate of the name is the
                // one a name resolves to there, before a copy from
                // a folder above or a snippet.
                let own = |v: &Value| {
                    v.get("snippet").is_none()
                        && v.get("folder").and_then(Value::as_str) == Some(&at.folder)
                };
                Ok(listing_of(side, &at.folder, t)?.and_then(|items| {
                    let named = |v: &&Value| v.get("name").and_then(Value::as_str) == Some(name);
                    items
                        .iter()
                        .filter(named)
                        .find(|v| own(v))
                        .or_else(|| items.iter().find(named))
                        .cloned()
                }))
            };
            // The tenant did not list this collection for the
            // folder (a folder the plan creates, a refusal):
            // nothing is known about the certificate there.
            if listing_of(live, &at.folder, t)?.is_none() {
                continue;
            }
            // The key export never gives the key of a CA (seen
            // live), so a CA the tenant holds may have one.
            let ca = |v: &Value| {
                matches!(v.get("ca"), Some(Value::Bool(true)))
                    || v.get("ca").and_then(Value::as_str) == Some("true")
            };
            // A key the user gave from a file in this run counts
            // like a key of the snapshot.
            let home = |v: &Value| match v.get("snippet").and_then(Value::as_str) {
                Some(snippet) => snippet_key(snippet),
                None => v
                    .get("folder")
                    .and_then(Value::as_str)
                    .unwrap_or(&at.folder)
                    .to_string(),
            };
            let from_file = |v: &Value| keys_from_files.contains(&(home(v), name.to_string()));
            let has_key =
                |v: &Value| v.get(keyed.key).is_some_and(|k| k.as_str().is_some()) || from_file(v);
            keyless |= match (of(live)?, of(snap)?) {
                // The snapshot's certificate of the name is another
                // object than the one the tenant lists there (an
                // override of a copy from above): the plan creates
                // it, with the key the snapshot or a file gives.
                (Some(theirs), Some(ours)) if home(&theirs) != home(&ours) => !has_key(&ours),
                // The tenant's read says that a certificate has no
                // key only when it asked for the keys.
                (Some(theirs), ours) => {
                    // A key of the snapshot is added by this plan.
                    // The name resolves to the snapshot's
                    // certificate once the plan is applied, and
                    // to the tenant's where the snapshot has none.
                    let given = match &ours {
                        Some(ours) => has_key(ours),
                        None => from_file(&theirs),
                    };
                    theirs.get(keyed.key) == Some(&Value::Null) && !ca(&theirs) && !given
                }
                // The plan creates it from the snapshot, without a
                // key when the snapshot holds none.
                (None, Some(ours)) => !has_key(&ours),
                (None, None) => false,
            };
        }
        Ok(keyless)
    }

    /// A collection neither side holds (one that is read on request only)
    /// says nothing about a name.
    fn either_holds(&self, collection: &str) -> bool {
        let (live, snap) = (self.pass.inp.live, self.pass.inp.snap);
        live.manifest().may_hold(collection) || snap.manifest().may_hold(collection)
    }

    /// Whether the snapshot lists `name` for the folder of the write in a
    /// collection the reference can name, and whether the tenant listed
    /// every such collection for that folder.
    fn listed_for(
        &self,
        p: &'p Pending,
        reference: &'static Reference,
        name: &str,
        snapshot_names: &mut SnapshotNames<'p>,
    ) -> Result<(bool, bool)> {
        let (live, snap) = (self.pass.inp.live, self.pass.inp.snap);
        let before_names = &self.views.before_names;
        let at = at_of(&p.op);
        let mut in_snapshot = false;
        let mut tenant_read = true;
        for t in reference.to.iter().filter(|t| self.either_holds(t)) {
            let place = (at.folder.as_str(), *t);
            if let std::collections::btree_map::Entry::Vacant(e) = snapshot_names.entry(place) {
                e.insert(listing_of(snap, &at.folder, t)?.map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.get("name").and_then(Value::as_str))
                        .map(str::to_string)
                        .collect()
                }));
            }
            in_snapshot |= snapshot_names[&place]
                .as_ref()
                .is_some_and(|names| names.contains(name));
            // A tenant that does not serve the collection holds no
            // object of it, which is as good as a listing.
            tenant_read &= has_listing(before_names, &at.folder, t) || live.does_not_serve(t);
        }
        Ok((in_snapshot, tenant_read))
    }

    /// Holds back a write whose name the snapshot lists and the tenant will
    /// not have after the plan, or notes it where the API does not check.
    fn missing(
        &self,
        p: &'p Pending,
        reference: &'static Reference,
        name: &str,
        snapshot_names: &mut SnapshotNames<'p>,
        st: &mut PassState,
    ) -> Result<()> {
        let held_back = self.pass.inp.held_back;
        let cx = self.pass.cx;
        let after_names = &self.views.after_names;
        let at = at_of(&p.op);
        let (in_snapshot, tenant_read) = self.listed_for(p, reference, name, snapshot_names)?;
        let resolves = reference
            .to
            .iter()
            .any(|t| !named(after_names, &at.folder, t, name).is_empty());
        // The named object is one this plan decided not to create.
        // The tenant would refuse this write, so the next pass leaves
        // it out as well. That holds also where the tenant did not list
        // one of the collections the reference can name: the name is
        // the one of the object that was left out, and no listing that
        // was read resolves it.
        let cause = st.not_created.iter().find(|((home, collection, held), _)| {
            held == name && reference.to.contains(collection) && cx.can_name(&at.folder, home)
        });
        // A field that holds only object names and a few words: a
        // member that is neither, anywhere, is a name the API refuses.
        let nowhere = !in_snapshot
            && reference.to.iter().any(|t| self.either_holds(t))
            && !reference.words.is_empty()
            && !reference.words.contains(&name);
        if (in_snapshot || nowhere) && (tenant_read || cause.is_some()) && !resolves {
            let leaves = self.swaps_rulebase(p);
            if leaves {
                st.risky.rules.insert(
                    (at.folder.clone(), at.collection, at.name.clone()),
                    format!(
                        "the create names an object the tenant will not have after this plan \
                         (`{}` names `{}`), so the tenant may refuse it and would then be \
                         without the rule",
                        reference.field,
                        printable(name)
                    ),
                );
            }
            // A rule that would be deleted and created again for its
            // place stays as it is when its create may be refused.
            let again =
                p.kind == Kind::Create && held_back.recreates(&at.folder, at.collection, &at.name);
            if again {
                st.risky
                    .no_recreate
                    .insert((at.folder.clone(), at.collection, at.name.clone()));
                return Ok(());
            }
            // The API refuses a write that names an object the tenant
            // does not have (seen live), and an apply stops there. So
            // whatever the reason the snapshot's object is not written
            // (a secret that cannot be sent, a collection that is never
            // written, a create an earlier rule left out), the write
            // that names it is left out of the next pass too.
            // A field the API was seen not to check (the zones of a
            // rule) holds a write back only behind a recorded cause.
            if !leaves && (cause.is_some() || !reference.unchecked) {
                let cause = match cause {
                    Some((_, cause)) => cause.clone(),
                    None if nowhere => NOWHERE_CAUSE.to_string(),
                    None => NOT_WRITTEN_CAUSE.to_string(),
                };
                st.risky
                    .dependents
                    .entry((at.folder.clone(), at.collection, at.name.clone()))
                    .or_insert(Dependent {
                        field: reference.field,
                        names: name.to_string(),
                        cause,
                        shadowed: false,
                        keyless: false,
                    });
            }
            st.notes.push(format!(
                "{}: its `{}` names `{}`, which the tenant will not have after this plan \
                 (the snapshot's object of that name is not written); the {} stays in the \
                 plan, and the tenant may refuse it",
                target_label(at),
                reference.field,
                printable(name),
                if p.kind == Kind::Create {
                    "create"
                } else {
                    "update"
                }
            ));
        }
        Ok(())
    }

    /// What names a held-back create is held back in the next pass, and so
    /// on down a chain. Each next level is found here from the writes of
    /// this pass, so that one more pass, and not one per level, plans
    /// without them: a write is held back when every object its name
    /// resolves to is a create held back so far, as the next pass would
    /// find once that create is gone.
    pub(super) fn held_back_chain(
        &self,
        pending: &[Pending],
        snapshot_names: &SnapshotNames,
        st: &mut PassState,
    ) -> Result<()> {
        let (snap, held_back) = (self.pass.inp.snap, self.pass.inp.held_back);
        let cx = self.pass.cx;
        let after_names = &self.views.after_names;
        let cause_of = |d: &Dependent| match d.shadowed {
            true => format!(
                "its `{}` names `{}`, which {}",
                d.field,
                printable(&d.names),
                d.cause
            ),
            false => format!(
                "its `{}` names `{}`, which this plan does not create",
                d.field,
                printable(&d.names)
            ),
        };
        let mut naming: BTreeMap<&str, Vec<(&Pending, &'static Reference)>> = BTreeMap::new();
        for p in pending.iter().filter(|p| p.kind != Kind::Delete) {
            for (reference, name) in references(at_of(&p.op).collection, &p.value) {
                naming.entry(name).or_default().push((p, reference));
            }
        }
        let mut held: BTreeSet<(&'static str, String, String)> = BTreeSet::new();
        let mut work: Vec<(&'static str, String, String, String)> = Vec::new();
        for p in pending.iter().filter(|p| p.kind == Kind::Create) {
            let at = at_of(&p.op);
            let key = (at.folder.clone(), at.collection, at.name.clone());
            if let Some(d) = st.risky.dependents.get(&key) {
                held.insert((at.collection, at.folder.clone(), at.name.clone()));
                work.push((
                    at.collection,
                    at.folder.clone(),
                    at.name.clone(),
                    cause_of(d),
                ));
            }
        }
        while let Some((collection, home, name, cause)) = work.pop() {
            for (p, reference) in naming.get(name.as_str()).into_iter().flatten() {
                let at = at_of(&p.op);
                let key = (at.folder.clone(), at.collection, at.name.clone());
                if st.risky.dependents.contains_key(&key) || st.risky.rules.contains_key(&key) {
                    continue;
                }
                if !reference.to.contains(&collection) || !cx.can_name(&at.folder, &home) {
                    continue;
                }
                if self.swaps_rulebase(p) {
                    continue;
                }
                if p.kind == Kind::Create
                    && held_back.recreates(&at.folder, at.collection, &at.name)
                {
                    st.risky.no_recreate.insert((
                        at.folder.clone(),
                        at.collection,
                        at.name.clone(),
                    ));
                    continue;
                }
                let only_held = reference.to.iter().all(|t| {
                    named(after_names, &at.folder, t, &name).iter().all(|k| {
                        k.snippet.is_none() && held.contains(&(*t, k.folder.clone(), name.clone()))
                    })
                });
                let in_snapshot = match snapshot_names.get(&(at.folder.as_str(), collection)) {
                    Some(names) => names.as_ref().is_some_and(|n| n.contains(&name)),
                    None => listing_of(snap, &at.folder, collection)?.is_some_and(|items| {
                        items
                            .iter()
                            .any(|v| v.get("name").and_then(Value::as_str) == Some(name.as_str()))
                    }),
                };
                if !only_held || !in_snapshot {
                    continue;
                }
                let d = Dependent {
                    field: reference.field,
                    names: name.clone(),
                    cause: cause.clone(),
                    shadowed: false,
                    keyless: false,
                };
                if p.kind == Kind::Create
                    && held.insert((at.collection, at.folder.clone(), at.name.clone()))
                {
                    work.push((
                        at.collection,
                        at.folder.clone(),
                        at.name.clone(),
                        cause_of(&d),
                    ));
                }
                st.risky.dependents.insert(key, d);
            }
        }
        Ok(())
    }
}

/// A delete must not leave a remaining object that names the deleted
/// one. An inherited object is listed in every folder that sees it, so
/// the folder a referrer is listed in says which object its member
/// names. Where the tenant did not list the collection of a deleted
/// object for the referrer's folder, the member is taken to name that
/// object when the folder is the object's own or below it.
pub(super) fn check_deletes(
    pass: Pass,
    views: &Views,
    pending: &[Pending],
    changes: &Changes,
    st: &mut PassState,
) {
    let mut deletes_named: BTreeMap<(&'static str, &str), Vec<&Pending>> = BTreeMap::new();
    for p in pending.iter().filter(|p| p.kind == Kind::Delete) {
        let at = at_of(&p.op);
        deletes_named
            .entry((at.collection, at.name.as_str()))
            .or_default()
            .push(p);
    }
    let candidates = candidates(pass.inp.live, pass.cx, views.after);
    let (referrers, detached_referrers) =
        find_referrers(pass.cx, views, changes, &deletes_named, candidates);
    for ((collection, key), found) in &detached_referrers {
        st.problems.push(format!(
            "cannot detach {}: its {collection}/{} is still referenced by {}, which the plan \
             leaves in place; {}",
            shown_container(&key.folder),
            printable(key.name.as_deref().unwrap_or_default()),
            shown_referrers(found),
            remedy(found, DETACH_KEEP)
        ));
    }
    for p in pending.iter().filter(|p| p.kind == Kind::Delete) {
        let at = at_of(&p.op);
        let Some(found) = referrers.get(&(at.collection, &p.key)) else {
            continue;
        };
        st.problems.push(format!(
            "cannot delete {}: still referenced by {}, which the plan leaves in place; {}",
            target_label(at),
            shown_referrers(found),
            remedy(found, "keep the object")
        ));
    }
}

/// Every object that stays in the tenant with each folder whose listings
/// its references are resolved in: the folder, the collection, a label, and
/// the object.
fn candidates<'x>(
    live: &'x Snapshot,
    cx: &'x Containers,
    after: &'x BTreeMap<Place, Listing>,
) -> Vec<(&'x str, &'static str, String, &'x Value)> {
    let tree = &cx.tree;
    let listed_folders: BTreeSet<&str> = after.keys().map(|(folder, _)| folder.as_str()).collect();
    // The folders each snippet is attached to once the plan ran.
    let mut attached_in: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let attaching = live
        .manifest()
        .snippets
        .iter()
        .flat_map(|s| s.attached.keys());
    let attaching: BTreeSet<&str> = attaching
        .chain(cx.attached_after.keys())
        .map(String::as_str)
        .collect();
    for folder in attaching {
        for name in cx.attached_final(folder) {
            attached_in.entry(name).or_default().push(folder);
        }
    }
    let mut candidates: Vec<(&str, &'static str, String, &Value)> = Vec::new();
    for ((folder, collection), listing) in after {
        for (referrer, value) in listing {
            let label = format!(
                "{}/{}/{}",
                shown_container(&referrer.folder),
                collection,
                printable(referrer.name.as_deref().unwrap_or("(no name)"))
            );
            candidates.push((folder, collection, label.clone(), value));
            // The objects and rules of a snippet take effect in the folder
            // the snippet is attached to and in every folder below it, so
            // they are referrers in each of those folders' listings.
            if let Some(snippet) = snippet_of(folder) {
                for attached_to in attached_in.get(snippet).into_iter().flatten() {
                    for lower in listed_folders.iter().filter(|f| tree.sees(f, attached_to)) {
                        candidates.push((lower, collection, label.clone(), value));
                    }
                }
                continue;
            }
            // A collection that is bound to a folder is listed there only,
            // and some of them are not listed by folder at all (the auto
            // VPN clusters are stored under `All`). Its objects can name
            // an object of a folder below, so they are referrers there too.
            if collection_named(collection).1.bound_to.is_empty() {
                continue;
            }
            for lower in listed_folders
                .iter()
                .filter(|f| **f != folder.as_str() && tree.sees(f, folder))
            {
                candidates.push((lower, collection, label.clone(), value));
            }
        }
    }
    // The objects scoped to a device are in no snapshot, but they stay in
    // the tenant and can name what the plan deletes. Their name and their
    // device can be a serial number, so the label names neither.
    for (folder, collection, items) in live.device_scoped() {
        let label = format!(
            "{DEVICE_REFERRER} ({}/{collection}, {} such object(s))",
            shown_container(folder),
            items.len()
        );
        for value in items {
            candidates.push((folder.as_str(), collection, label.clone(), value));
        }
    }
    candidates
}

/// The labels of the referrers that still name a deleted object, by that
/// object, and the same for a copy a folder loses with a detached snippet.
type Referrers<'x> = BTreeMap<(&'static str, &'x ObjectKey), BTreeSet<String>>;

/// Finds for each candidate what it names that the plan deletes or
/// detaches while nothing of that name is left for it.
fn find_referrers<'x>(
    cx: &Containers,
    views: &'x Views,
    changes: &Changes<'x>,
    deletes_named: &BTreeMap<(&'static str, &str), Vec<&'x Pending>>,
    candidates: Vec<(&str, &'static str, String, &Value)>,
) -> (Referrers<'x>, Referrers<'x>) {
    let (before_names, after_names) = (&views.before_names, &views.after_names);
    let (deleted, gone) = (&changes.deleted, views.gone);
    let mut referrers: BTreeMap<(&'static str, &ObjectKey), BTreeSet<String>> = BTreeMap::new();
    // The same for the copies of a snippet's objects that a folder loses
    // when the plan detaches the snippet.
    let mut detached_referrers: BTreeMap<(&'static str, &ObjectKey), BTreeSet<String>> =
        BTreeMap::new();
    for (folder, collection, label, value) in candidates {
        for (reference, name) in references(collection, value) {
            let mut left: Vec<(&'static str, &ObjectKey)> = Vec::new();
            let mut lost: Vec<(&'static str, &ObjectKey)> = Vec::new();
            for t in reference.to {
                if has_listing(before_names, folder, t) {
                    let listed = named(before_names, folder, t, name).iter();
                    for hit in listed.map(|key| (*t, *key)) {
                        if deleted.contains(&hit) {
                            left.push(hit);
                        } else if gone.contains(&(folder.to_string(), hit.0, hit.1.clone())) {
                            lost.push(hit);
                        }
                    }
                } else {
                    left.extend(
                        deletes_named
                            .get(&(*t, name))
                            .into_iter()
                            .flatten()
                            .filter(|p| cx.can_name(folder, &p.key.folder))
                            .map(|p| (*t, &p.key)),
                    );
                }
            }
            let still_resolves = reference
                .to
                .iter()
                .any(|t| !named(after_names, folder, t, name).is_empty());
            if still_resolves {
                continue;
            }
            let label = format!("{label} ({})", reference.field);
            for hit in left {
                referrers.entry(hit).or_default().insert(label.clone());
            }
            for hit in lost {
                let found = detached_referrers.entry(hit).or_default();
                found.insert(label.clone());
            }
        }
    }
    (referrers, detached_referrers)
}

/// What to do about a referrer: one the snapshot's source holds is
/// changed there, one scoped to a device only in the tenant.
fn remedy(found: &BTreeSet<String>, keep: &str) -> String {
    let device = found
        .iter()
        .filter(|l| l.starts_with(DEVICE_REFERRER))
        .count();
    if device == 0 && keep == DETACH_KEEP {
        format!("{keep} or remove the reference in the snapshot's source")
    } else if device == 0 {
        format!("remove the reference in the snapshot's source or {keep}")
    } else if device == found.len() {
        format!(
            "the tenant has an object scoped to a device that names it, which no snapshot \
             holds; change that object in the tenant first or {keep}"
        )
    } else {
        format!(
            "remove the reference in the snapshot's source, change the object scoped to a \
             device in the tenant first, or {keep}"
        )
    }
}

/// The first referrers of a refusal, and how many more there are.
fn shown_referrers(found: &BTreeSet<String>) -> String {
    let mut names: Vec<String> = found.iter().take(REFERRERS_SHOWN).cloned().collect();
    if found.len() > REFERRERS_SHOWN {
        names.push(format!("{} more", found.len() - REFERRERS_SHOWN));
    }
    names.join(", ")
}

/// The start of the label of a referrer scoped to a device.
pub(super) const DEVICE_REFERRER: &str = "an object scoped to a device";

/// The remedy of a refused detach that keeps the attachment.
pub(super) const DETACH_KEEP: &str = "keep the snippet attached";

/// Why a write is held back when the object it names is in the snapshot
/// and is not written for a reason its own note gives.
pub(super) const KEYLESS_CAUSE: &str =
    "the API refuses such a write; give the key file when an apply at a \
                             terminal asks for it, or import the certificate with its key by \
                             hand, and run the import again";

pub(super) const NOWHERE_CAUSE: &str =
    "no object of that name is in the snapshot or in the tenant, and the \
                             field takes nothing else but a few fixed words";

pub(super) const NOT_WRITTEN_CAUSE: &str =
    "the snapshot's object of that name is not written by this plan";
