//! The phases of an import before its plan is printed: the snapshot as
//! the flags limit it, the read of the tenant, the two sides as they are
//! compared, and the plan.

use super::*;

/// The snapshot an import reads, as the flags limit and rename it.
pub(super) struct Source {
    pub(super) snap: Snapshot,
    pub(super) renames: Vec<(String, String)>,
    /// The collections `--collection` names.
    pub(super) named: Option<Vec<&'static Collection>>,
}

/// Opens the snapshot and applies `--folder`, `--map-folder`, and the
/// checks of `--snippet`, before anything is asked of the tenant.
pub(super) fn open_source(
    from: &str,
    limits: &Limits,
    plan_out: Option<&Path>,
    notices: &mut dyn Write,
) -> Result<Source> {
    let renames = parse_renames(limits.map_folders)?;
    let named = match limits.collections {
        [] => None,
        names => Some(client::select_collections(names).map_err(crate::error::Error::msg)?),
    };
    let (snap, with_children) =
        Snapshot::open(Path::new(from))?.only_folders(limits.folders, limits.exact_folders)?;
    if !with_children {
        writeln!(
            notices,
            "note: {} does not record which folder is below which, so only the named folders \
             are imported",
            snap.shown()
        )?;
    }
    let snap = snap.renamed(&renames)?;
    if let Some(path) = plan_out {
        crate::planfile::prepare(path)?;
    }
    if let (false, Some(named)) = (limits.snippets.is_empty(), &named) {
        if client::snippet_collections(named).is_empty() {
            bail!("{}", diff::NO_SNIPPET_COLLECTION);
        }
    }
    let held_snippets = snap.manifest().snippets.iter().flat_map(|s| &s.exported);
    let held_snippets: Vec<&str> = held_snippets.map(|e| e.name.as_str()).collect();
    if let Some(unknown) = limits
        .snippets
        .iter()
        .find(|name| !held_snippets.contains(&name.as_str()))
    {
        let all: Vec<String> = held_snippets.iter().map(|n| printable(n)).collect();
        bail!(
            "--snippet `{}` is not a snippet that {} holds; names are case-sensitive. \
             Snippets: {}",
            printable(unknown),
            snap.shown(),
            match all.is_empty() {
                true => "(none)".to_string(),
                false => all.join(", "),
            }
        );
    }
    Ok(Source {
        snap,
        renames,
        named,
    })
}

/// What the tenant is read for: the collections and the scope of the
/// pull, and the folders it is limited to.
pub(super) fn tenant_reading(
    snap: &Snapshot,
    limits: &Limits,
    named: &Option<Vec<&'static Collection>>,
) -> Result<(export::Wanted, Vec<String>)> {
    // The tenant is read for the snippets that were named, or else for the
    // ones the snapshot is limited to.
    let limited: &[String] = match limits.snippets {
        [] => &snap.manifest().snippet_filter,
        named => named,
    };
    // The tenant is read for every collection the snapshot holds, also
    // with `--collection`, because an object of another collection can
    // refer to one the plan deletes.
    // A converted snapshot only creates, in its own folders, and holds no
    // snippet. Nothing of it can be deleted or changed, so the folders
    // below its folders are not read for references to what goes, and of a
    // snippet only the rules are read, which say whether a converted rule
    // is already there (`diff::rule_provider`).
    let converted = snap.manifest().converted_from.is_some();
    let collections = collections_to_read(&snap.collections(), named.as_deref());
    let snippet_rules = converted.then(|| {
        client::snippet_collections(&collections)
            .into_iter()
            .filter(|c| c.rulebase().is_some())
            .collect()
    });
    let reading = export::Wanted {
        collections,
        tenant_level: named.as_deref().is_none_or(client::covers_default),
        snippets: snippet_rules,
        tenant_with_folders: snap.limited_with_tenant(),
        only_snippets: Vec::new(),
        parents: snap.defined_parents()?,
        exact_folders: converted,
        predefined: limits.with_predefined || snap.manifest().without_predefined.is_none(),
    }
    .with_snippets(limited);
    // With `--snippet` the folders are chosen by the pull: the ones that
    // list the objects of the named snippets.
    let wanted = match limits.snippets {
        [] => snap.limited_to().map(|(_, folders)| folders),
        _ => None,
    }
    .unwrap_or_default();
    Ok((reading, wanted))
}

/// The tenant as it was read for an import.
pub(super) struct TenantRead {
    pub(super) client: ScmClient,
    pub(super) tsg_id: String,
    pub(super) live: Snapshot,
    pub(super) ids: crate::snapshot::IdMap,
    pub(super) tree: crate::folders::Tree,
    /// Whether both sides hold tenant-level secrets.
    pub(super) tenant_secrets: bool,
}

/// Connects and reads the tenant side.
pub(super) fn read_tenant(
    tenant_name: &str,
    snap: &Snapshot,
    (reading, wanted): (&export::Wanted, &[String]),
    connect: &mut diff::Connect,
) -> Result<TenantRead> {
    let (client, tsg_id) = connect(tenant_name)?;
    // A snapshot with stored secrets is compared with the tenant's stored
    // secrets, and only its import may send that form.
    let keeps_secrets = snap.keeps_secrets();
    let mut client = client.with_stored_secrets(keeps_secrets);
    // A tenant-level API the snapshot does not hold has nothing to compare
    // and nothing to plan, and its listing can be long (the application
    // catalog of the browser), so it is not read, also when `--tenant-api`
    // names it.
    // The subscription still decides whether a product it holds is asked.
    if let Some(entries) = &snap.manifest().tenant {
        client = client.with_compared_apis(entries.iter().map(|e| e.api.clone()).collect());
    }
    let mut pulled = export::pull(&mut client, &tsg_id, wanted, reading, Purpose::Import)
        .with_context(|| format!("read tenant {}", printable(tenant_name)))?;
    let ids = std::mem::take(&mut pulled.ids);
    let tree = std::mem::take(&mut pulled.tree);
    let tenant_secrets = pulled.manifest.tenant_secrets && snap.manifest().tenant_secrets;
    let live = Snapshot::pulled(&format!("tenant:{tenant_name}"), pulled)
        .asked_for_folders(!wanted.is_empty())
        .secrets_as(keeps_secrets)
        .tenant_secrets_as(false)
        .tenant_secrets_sent(tenant_secrets);
    Ok(TenantRead {
        client,
        tsg_id,
        live,
        ids,
        tree,
        tenant_secrets,
    })
}

/// Gives both sides the secrets they hand out and the snapshot side the
/// folder names of the tenant: the tenant side, the snapshot side, and
/// the secrets of `missing-secrets.yaml`.
pub(super) fn pair_sides(
    (mut live, snap): (Snapshot, Snapshot),
    (tsg_id, tenant_secrets): (&str, bool),
    sent: Option<diff::SentBefore>,
    renames: &[(String, String)],
    mode: &mut Mode,
    notices: &mut dyn Write,
) -> Result<(Snapshot, Snapshot, std::sync::Arc<diff::MissingSecrets>)> {
    // A tenant stores another tenant's stored secret as the literal
    // secret, or refuses it (seen live), so such a secret is never sent:
    // both sides hand it out as the placeholder, and the snapshot side
    // takes the value the user wrote into the snapshot's file of missing
    // secrets where there is one.
    let foreign = snap.manifest().tsg_id != tsg_id;
    let mut values = read_missing_secrets(&snap)?;
    if let Mode::Apply(Consent::Ask(input)) | Mode::Apply(Consent::YesAsking(input)) = mode {
        ask_for_training_files(&snap, &live, &mut **input, &mut values, notices)?;
        if foreign {
            ask_for_uploaded_files(&snap, &live, &mut **input, &mut values, notices)?;
        }
    }
    let given = std::sync::Arc::new(diff::MissingSecrets {
        values,
        foreign,
        records: true,
        sent,
        ..Default::default()
    });
    if foreign {
        live = live.with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            foreign,
            ..Default::default()
        }));
    }
    let snap = snap
        .with_config_names(&listed_names(renames, live.manifest()))?
        .tenant_secrets_as(false)
        .tenant_secrets_sent(tenant_secrets)
        .with_missing_secrets(given.clone());
    // A target given by its config name is defined under its listed name.
    let listed: Vec<(String, String)> = renames
        .iter()
        .filter_map(|(_, to)| {
            let entry = live.manifest().folder(to)?;
            Some((to.clone(), entry.listed_as.clone()?))
        })
        .collect();
    let snap = snap.with_listed_definitions(&listed)?;
    Ok((live, snap, given))
}

/// The two sides of an import with what a plan of them is made from.
pub(super) struct Planning<'a> {
    pub(super) live: Snapshot,
    pub(super) snap: &'a Snapshot,
    pub(super) ids: &'a crate::snapshot::IdMap,
    pub(super) tree: &'a crate::folders::Tree,
    pub(super) scope: (Option<&'a [&'static Collection]>, &'a [String]),
    pub(super) over: Inherited,
}

impl Planning<'_> {
    pub(super) fn plan(&self) -> Result<Plan> {
        plan_with(
            &self.live, self.snap, self.ids, self.tree, self.scope, self.over,
        )
    }

    /// Makes the plan, and makes it again with the rules of the locked
    /// snippets when it deletes something.
    pub(super) fn first_plan(
        mut self,
        tenant_name: &str,
        client: &mut ScmClient,
        collections: &[&'static Collection],
        given: &std::sync::Arc<diff::MissingSecrets>,
        notices: &mut dyn Write,
    ) -> Result<(Self, Plan)> {
        let mut plan = match self.plan() {
            Ok(plan) => plan,
            Err(e) => {
                // A plan can fail for a secret that is missing, so the places
                // go into the file all the same.
                let _ = write_missing_template(self.snap, given, None, notices);
                return Err(e);
            }
        };
        // A plan that deletes something checks the references from the rules
        // of the locked snippets too, which a tenant read without predefined
        // content did not read: they are read now and the plan is made again.
        let deletes = plan.ops.iter().any(|op| matches!(op, Op::Delete { .. }));
        let unread = unread_locked_snippets(self.live.manifest());
        if deletes && !unread.is_empty() {
            let rulebases: Vec<&'static Collection> = client::snippet_collections(collections)
                .into_iter()
                .filter(|c| c.rulebase().is_some())
                .collect();
            let mut read = Vec::new();
            for name in unread {
                let rules = export::read_snippet_rules(client, &name, &rulebases)
                    .with_context(|| format!("read tenant {}", printable(tenant_name)))?;
                read.push((name, rules));
            }
            self.live = self.live.with_snippet_rules(read);
            plan = self.plan()?;
        }
        Ok((self, plan))
    }

    /// Asks for the private keys the snapshot does not hold and makes the
    /// plan again when one was given. The number is how many were.
    pub(super) fn with_supplied_keys(
        &self,
        mut plan: Plan,
        given: &std::sync::Arc<diff::MissingSecrets>,
        mode: &mut Mode,
        notices: &mut dyn Write,
    ) -> Result<(Plan, usize)> {
        // Private keys the snapshot does not hold: at a terminal, from the files
        // the user names when asked.
        let asked = match mode {
            Mode::Apply(Consent::Ask(input)) | Mode::Apply(Consent::YesAsking(input)) => {
                Some(&mut **input)
            }
            _ => None,
        };
        let supplied = supply_keys(&mut plan, self.snap, asked, notices)
            .context("nothing was sent to the tenant")?;
        if supplied > 0 {
            plan = with_keys_given(plan, given, || self.plan())?;
        }
        Ok((plan, supplied))
    }
}
