//! The reference checks of a pass: a write must not name an object the
//! tenant will not have, and a delete must not leave a referrer behind.

use super::containers::Containers;
use super::pass::{Pass, PassState};
use super::state::{has_listing, named, Changes, Kind, Listing, Pending, Views};
use super::{Dependent, DependentWhy, Inherited};
use crate::client::{self, Reference};
use crate::diff::{self, Item, Snapshot};
use crate::error::Result;
use crate::import::{
    at_of, collection_named, home_of, listing_of, references, snippet_key, target_label,
    ContainerRef, ObjectAt, ObjectAtRef, Place, PlaceRef, Target, REFERRERS_SHOWN,
};
use crate::json::Value;
use crate::snapshot::ObjectKey;
use crate::text::printable;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

/// The names of the objects the snapshot lists in a collection of a
/// container, read once per pass; `None` where the snapshot has no listing.
pub(super) type SnapshotNames<'p> = BTreeMap<PlaceRef<'p>, Option<BTreeSet<String>>>;

/// The rules of folders that the plan deletes.
pub(super) type RuleDeletes<'p> = BTreeSet<ObjectAtRef<'p>>;

/// Collects the folder rules among the planned deletes.
pub(super) fn rule_deletes(pending: &[Pending]) -> RuleDeletes<'_> {
    pending
        .iter()
        .filter(|p| p.kind == Kind::Delete)
        .map(|p| at_of(&p.op))
        .filter(|at| at.tenant.is_none() && !at.container().is_snippet())
        .filter(|at| collection_named(at.collection).1.rulebase().is_some())
        .map(ObjectAtRef::of)
        .collect()
}

/// The objects a converted snapshot holds that the tenant provides from
/// above with other content, by name.
struct InheritedNames<'r> {
    /// The ones that are not created. A write that names one would use the
    /// tenant's object.
    shadowed: BTreeMap<&'r str, Vec<Shadowed<'r>>>,
    /// With `--use-inherited`: the ones a write names on purpose.
    used: BTreeMap<&'r str, Vec<Used<'r>>>,
}

/// A converted object that is not created because the tenant provides one
/// of its name.
struct Shadowed<'r> {
    /// The folder and the collection of the converted object.
    home: &'r str,
    collection: &'static str,
    /// Why it is not created, as a note says it.
    cause: String,
}

/// A converted object whose name a write uses for the tenant's object.
struct Used<'r> {
    /// The folder and the collection of the converted object.
    home: &'r str,
    collection: &'static str,
    /// Where the tenant's object comes from.
    provider: String,
    /// How the tenant's object differs from the converted one.
    diff: String,
}

impl<'r> InheritedNames<'r> {
    /// Reads the provided items of other content from the report.
    fn of(report: &'r diff::Report, inherited: Inherited) -> InheritedNames<'r> {
        // The objects a converted snapshot holds that are not created because a
        // folder above holds one of their name with other content, or in the
        // other collection of a pair that shares names. A write that names one
        // would use the tenant's object, so it is held back with it.
        let mut shadowed: BTreeMap<&str, Vec<Shadowed>> = BTreeMap::new();
        // With `--use-inherited`: the same objects, which a write names on
        // purpose, each with where the tenant's object comes from and how it
        // differs, for one note per write that uses it.
        let mut used: BTreeMap<&str, Vec<Used>> = BTreeMap::new();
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
                used.entry(name).or_default().push(Used {
                    home: place.folder.as_str(),
                    collection: place.collection,
                    provider: diff::provided_by(by, *locked),
                    diff: diff::provided_diff(place.collection, value, by),
                });
                continue;
            }
            let cause = match same_collection {
                true => "a folder above holds with other content".to_string(),
                false => format!("a folder above holds as an object of {by_collection}"),
            };
            shadowed.entry(name).or_default().push(Shadowed {
                home: place.folder.as_str(),
                collection: place.collection,
                cause,
            });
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
                && self.rule_deletes.contains(&ObjectAtRef::new(
                    at.container(),
                    twin.name,
                    &at.name,
                ))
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
        let shadow = shadowed.get(name).into_iter().flatten().find(|s| {
            reference.to.contains(&s.collection)
                && cx.can_name(at.container(), ContainerRef::of(s.home))
        });
        let uses = used.get(name).into_iter().flatten().find(|u| {
            reference.to.contains(&u.collection)
                && cx.can_name(at.container(), ContainerRef::of(u.home))
        });
        if let Some(Used {
            collection: c,
            provider,
            diff,
            ..
        }) = uses
        {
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
        if let Some(Shadowed { cause, .. }) = shadow {
            st.risky
                .dependents
                .entry(ObjectAt::of(at))
                .or_insert(Dependent {
                    field: reference.field,
                    names: name.to_string(),
                    cause: cause.clone(),
                    why: DependentWhy::Shadowed,
                });
            return Ok(());
        }
        if self.lacks_key(at, reference, name)? {
            // A rule that changes its rulebase is deleted right before it
            // is created. Without the create the delete must go too, or
            // the tenant loses the rule.
            if self.swaps_rulebase(p) {
                st.risky.rules.insert(
                    ObjectAt::of(at),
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
                .entry(ObjectAt::of(at))
                .or_insert(Dependent {
                    field: reference.field,
                    names: name.to_string(),
                    cause: KEYLESS_CAUSE.to_string(),
                    why: DependentWhy::Keyless,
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
        let (scope, cx) = (self.pass.scope, self.pass.cx);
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
            let Some(keyed) = collection_named(t).1.secret.keyed else {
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
            // folder (a folder the plan creates, a refusal): only a
            // certificate the snapshot holds as the folder's own is
            // known, because the plan creates it as the snapshot has it.
            let unlisted = listing_of(live, &at.folder, t)?.is_none();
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
            // A key counts only when the tenant will keep it: the API
            // drops the key of a certificate whose issuing CA it lacks.
            // A key of the snapshot counts only when this plan writes the
            // certificate: its collection and its folder or snippet are
            // compared. Only a key block is a key (a placeholder is none).
            let written = |v: &Value| {
                let home = home(v);
                let home = ContainerRef::of(&home);
                let compared = match home.is_snippet() {
                    true => &scope.of_snippets,
                    false => &scope.in_scope,
                };
                compared.iter().any(|c| c.name == *t) && cx.compared(home)
            };
            let has_key = |v: &Value| {
                (v.get(keyed.key)
                    .is_some_and(|k| crate::snapshot::is_key_block(k) && written(v))
                    || from_file(v))
                    && !crate::import::keys_files::issuer_absent(
                        v,
                        (t, &at.folder),
                        (live, snap),
                        keys_from_files,
                    )
                    .unwrap_or(false)
            };
            if unlisted {
                let Some(ours) = of(snap)? else { continue };
                let above = home(&ours);
                if above == at.folder {
                    keyless |= !has_key(&ours);
                    continue;
                }
                // A copy from a folder above: what the tenant's read
                // says of the certificate where it is defined.
                let named = |v: &&Value| {
                    v.get("name").and_then(Value::as_str) == Some(name) && home(v) == above
                };
                if let Some(items) = listing_of(live, &above, t)? {
                    keyless |= items.iter().find(named).is_some_and(|theirs| {
                        theirs.get(keyed.key) == Some(&Value::Null)
                            && !ca(theirs)
                            && !has_key(&ours)
                    });
                }
                continue;
            }
            keyless |= match (of(live)?, of(snap)?) {
                // The snapshot's certificate of the name is another
                // object than the one the tenant lists there (an
                // override of a copy from above): the plan creates
                // it, with the key the snapshot or a file gives.
                (Some(theirs), Some(ours)) if home(&theirs) != home(&ours) && written(&ours) => {
                    !has_key(&ours)
                }
                // The tenant's read says that a certificate has no
                // key only when it asked for the keys.
                (Some(theirs), ours) => {
                    // A key of the snapshot is added by this plan.
                    // The name resolves to the snapshot's
                    // certificate once the plan is applied, and
                    // to the tenant's where the snapshot has none.
                    let given = match &ours {
                        Some(ours) if home(ours) == home(&theirs) => has_key(ours),
                        _ => from_file(&theirs),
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
            let place = PlaceRef::new(at.container(), t);
            let names = match snapshot_names.entry(place) {
                Entry::Occupied(read) => read.into_mut(),
                Entry::Vacant(unread) => {
                    unread.insert(listing_of(snap, &at.folder, t)?.map(|items| {
                        items
                            .iter()
                            .filter_map(|v| v.get("name").and_then(Value::as_str))
                            .map(str::to_string)
                            .collect()
                    }))
                }
            };
            in_snapshot |= names.as_ref().is_some_and(|names| names.contains(name));
            // A tenant that does not serve the collection holds no
            // object of it, which is as good as a listing.
            tenant_read &= has_listing(before_names, at.container(), t) || live.does_not_serve(t);
        }
        Ok((in_snapshot, tenant_read))
    }

    /// True for a write in a snippet whose name a folder that lists the
    /// snippet will hold after the plan, in a collection the reference can
    /// name. The snippet's own listing does not show such an object.
    fn held_where_listed(&self, at: &Target, reference: &'static Reference, name: &str) -> bool {
        let after_names = &self.views.after_names;
        let Some(snippet) = at.container().snippet() else {
            return false;
        };
        self.pass.cx.listed_by(snippet).any(|folder| {
            let folder = ContainerRef::of(folder);
            let holds = |t: &&str| !named(after_names, folder, t, name).is_empty();
            reference.to.iter().any(holds)
        })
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
            .any(|t| !named(after_names, at.container(), t, name).is_empty());
        // The named object is one this plan decided not to create.
        // The tenant would refuse this write, so the next pass leaves
        // it out as well. That holds also where the tenant did not list
        // one of the collections the reference can name: the name is
        // the one of the object that was left out, and no listing that
        // was read resolves it.
        let cause = st.not_created.named(name).find(|(held, _)| {
            reference.to.contains(&held.collection)
                && cx.can_name(at.container(), held.container.as_ref())
        });
        // A field that holds only object names and a few words: a
        // member that is neither, anywhere, is a name the API refuses.
        let nowhere = !in_snapshot
            && reference.to.iter().any(|t| self.either_holds(t))
            && !reference.words.is_empty()
            && !reference.words.contains(&name)
            && !self.held_where_listed(at, reference, name);
        if (in_snapshot || nowhere) && (tenant_read || cause.is_some()) && !resolves {
            let leaves = self.swaps_rulebase(p);
            if leaves {
                st.risky.rules.insert(
                    ObjectAt::of(at),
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
            let again = p.kind == Kind::Create && held_back.recreates(ObjectAtRef::of(at));
            if again {
                st.risky.no_recreate.insert(ObjectAt::of(at));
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
                    .entry(ObjectAt::of(at))
                    .or_insert(Dependent {
                        field: reference.field,
                        names: name.to_string(),
                        cause,
                        why: DependentWhy::NotCreated,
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
        let cause_of = |d: &Dependent| match d.why {
            DependentWhy::Shadowed => format!(
                "its `{}` names `{}`, which {}",
                d.field,
                printable(&d.names),
                d.cause
            ),
            DependentWhy::Keyless | DependentWhy::NotCreated => format!(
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
        // The creates held back so far, and the ones whose referrers are
        // still to be looked at, each with its cause.
        let mut held: BTreeSet<ObjectAt> = BTreeSet::new();
        let mut work: Vec<(ObjectAt, String)> = Vec::new();
        for p in pending.iter().filter(|p| p.kind == Kind::Create) {
            let at = at_of(&p.op);
            if let Some(d) = st.risky.dependents.get(ObjectAtRef::of(at).key()) {
                held.insert(ObjectAt::of(at));
                work.push((ObjectAt::of(at), cause_of(d)));
            }
        }
        while let Some((left_out, cause)) = work.pop() {
            let ObjectAt {
                container: home,
                collection,
                name,
            } = left_out;
            for (p, reference) in naming.get(name.as_str()).into_iter().flatten() {
                let at = at_of(&p.op);
                let key = ObjectAtRef::of(at);
                if st.risky.dependents.contains_key(key.key())
                    || st.risky.rules.contains_key(key.key())
                {
                    continue;
                }
                if !reference.to.contains(&collection)
                    || !cx.can_name(at.container(), home.as_ref())
                {
                    continue;
                }
                if self.swaps_rulebase(p) {
                    continue;
                }
                if p.kind == Kind::Create && held_back.recreates(ObjectAtRef::of(at)) {
                    st.risky.no_recreate.insert(ObjectAt::of(at));
                    continue;
                }
                let only_held = reference.to.iter().all(|t| {
                    named(after_names, at.container(), t, &name)
                        .iter()
                        .all(|k| {
                            k.snippet.is_none()
                                && held.contains(ObjectAtRef::new(home_of(k), t, &name).key())
                        })
                });
                let in_snapshot =
                    match snapshot_names.get(&PlaceRef::new(at.container(), collection)) {
                        Some(names) => names.as_ref().is_some_and(|n| n.contains(&name)),
                        None => listing_of(snap, &at.folder, collection)?.is_some_and(|items| {
                            items.iter().any(|v| {
                                v.get("name").and_then(Value::as_str) == Some(name.as_str())
                            })
                        }),
                    };
                if !only_held || !in_snapshot {
                    continue;
                }
                let d = Dependent {
                    field: reference.field,
                    names: name.clone(),
                    cause: cause.clone(),
                    why: DependentWhy::NotCreated,
                };
                if p.kind == Kind::Create && held.insert(ObjectAt::of(at)) {
                    work.push((ObjectAt::of(at), cause_of(&d)));
                }
                st.risky.dependents.insert(ObjectAt::of(at), d);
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
            home_of(key).shown(),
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

/// An object that stays in the tenant, with one container whose listings
/// its references are resolved in.
struct Candidate<'x> {
    resolved_in: ContainerRef<'x>,
    collection: &'static str,
    label: String,
    value: &'x Value,
}

/// Every object that stays in the tenant with each folder whose listings
/// its references are resolved in.
fn candidates<'x>(
    live: &'x Snapshot,
    cx: &'x Containers,
    after: &'x BTreeMap<Place, Listing>,
) -> Vec<Candidate<'x>> {
    let tree = &cx.tree;
    let listed_folders: BTreeSet<ContainerRef> =
        after.keys().map(|p| p.container.as_ref()).collect();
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
    let mut candidates: Vec<Candidate> = Vec::new();
    for (place, listing) in after {
        let (folder, collection) = (place.container.as_ref(), place.collection);
        for (referrer, value) in listing {
            let label = format!(
                "{}/{}/{}",
                home_of(referrer).shown(),
                collection,
                printable(referrer.name.as_deref().unwrap_or("(no name)"))
            );
            let seen_from = |resolved_in: ContainerRef<'x>| Candidate {
                resolved_in,
                collection,
                label: label.clone(),
                value,
            };
            candidates.push(seen_from(folder));
            // The objects and rules of a snippet take effect in the folder
            // the snippet is attached to and in every folder below it, so
            // they are referrers in each of those folders' listings.
            if let Some(snippet) = folder.snippet() {
                for attached_to in attached_in.get(snippet).into_iter().flatten() {
                    let lower = listed_folders.iter();
                    for lower in lower.filter(|f| tree.sees(f.as_str(), attached_to)) {
                        candidates.push(seen_from(*lower));
                    }
                }
                continue;
            }
            // A collection that is bound to a folder is listed there only,
            // and some of them are not listed by folder at all (the auto
            // VPN clusters are stored under `All`). Its objects can name
            // an object of a folder below, so they are referrers there too.
            if collection_named(collection).1.list.bound_to.is_empty() {
                continue;
            }
            for lower in listed_folders
                .iter()
                .filter(|f| **f != folder && tree.sees(f.as_str(), folder.as_str()))
            {
                candidates.push(seen_from(*lower));
            }
        }
    }
    // The objects scoped to a device are in no snapshot, but they stay in
    // the tenant and can name what the plan deletes. Their name and their
    // device can be a serial number, so the label names neither.
    for (folder, collection, items) in live.device_scoped() {
        let label = format!(
            "{DEVICE_REFERRER} ({}/{collection}, {} such object(s))",
            ContainerRef::of(folder).shown(),
            items.len()
        );
        for value in items {
            candidates.push(Candidate {
                resolved_in: ContainerRef::of(folder),
                collection,
                label: label.clone(),
                value,
            });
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
    candidates: Vec<Candidate>,
) -> (Referrers<'x>, Referrers<'x>) {
    let (before_names, after_names) = (&views.before_names, &views.after_names);
    let (deleted, gone) = (&changes.deleted, views.gone);
    let mut referrers: BTreeMap<(&'static str, &ObjectKey), BTreeSet<String>> = BTreeMap::new();
    // The same for the copies of a snippet's objects that a folder loses
    // when the plan detaches the snippet.
    let mut detached_referrers: BTreeMap<(&'static str, &ObjectKey), BTreeSet<String>> =
        BTreeMap::new();
    for candidate in candidates {
        let Candidate {
            resolved_in: folder,
            collection,
            label,
            value,
        } = candidate;
        for (reference, name) in references(collection, value) {
            let mut left: Vec<(&'static str, &ObjectKey)> = Vec::new();
            let mut lost: Vec<(&'static str, &ObjectKey)> = Vec::new();
            for t in reference.to {
                if has_listing(before_names, folder, t) {
                    let listed = named(before_names, folder, t, name).iter();
                    for hit in listed.map(|key| (*t, *key)) {
                        if deleted.contains(&hit) {
                            left.push(hit);
                        } else if gone
                            .contains(&(Place::new(folder.to_key(), hit.0), hit.1.clone()))
                        {
                            lost.push(hit);
                        }
                    }
                } else {
                    left.extend(
                        deletes_named
                            .get(&(*t, name))
                            .into_iter()
                            .flatten()
                            .filter(|p| cx.can_name(folder, home_of(&p.key)))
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
