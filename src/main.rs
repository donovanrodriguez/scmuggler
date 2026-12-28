mod auth;
mod browser;
mod client;
mod config;
mod diff;
mod error;
mod export;
mod folders;
mod http;
mod import;
mod interrupt;
mod json;
mod linediff;
mod mkey;
mod panorama;
#[cfg(test)]
mod permute;
mod planfile;
mod probe;
mod reqwest_transport;
mod retry;
mod scope;
#[cfg(test)]
mod scratch;
mod sdwan;
mod sha256;
#[cfg(test)]
mod sim;
mod snapshot;
mod text;
mod toml;
mod trace;
mod xml;
mod yaml;

use clap::{Parser, Subcommand};
use config::Config;
use error::Result;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

const LONG_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\n\n", include_str!("logo.txt"));

/// scmuggler: smuggles Palo Alto Strata Cloud Manager configs across tenant borders.
#[derive(Parser)]
#[command(name = "scmuggler", version, long_version = LONG_VERSION, about)]
struct Cli {
    /// Config file to use instead of ~/.config/scmuggler/config.toml
    #[arg(short, long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Verbose output, and from -vv on a trace of every HTTP request on
    /// stderr, one line each behind `trace:`. `-v` lists what `diff` left
    /// out (the `?` and `=` lines), prints the full plan, progress, and
    /// report of `import`, and lists what `convert` left unconverted. `-vv`
    /// adds the trace with method, URL, status, and whether it was a
    /// retry; `-vvv` adds header names and the shape of each body (key
    /// names, types, array lengths) without config values; `-vvvv` writes
    /// the bodies in full, without the values scmuggler knows as secrets.
    /// No level writes a token
    #[arg(short = 'v', global = true, action = clap::ArgAction::Count)]
    trace: u8,
    /// With -vv or more, write the trace to this file and not to stderr.
    /// The file is created or emptied, with mode 600
    #[arg(long, global = true, value_name = "FILE", requires = "trace")]
    trace_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List tenants defined in the scmuggler config file
    Tenants,
    /// Check a tenant's credentials by fetching an OAuth2 token
    Check {
        /// Tenant name from the config file
        #[arg(long)]
        tenant: String,
    },
    /// Make one small read-only request per endpoint and print the response
    /// structure (status, field names, types) without config values
    Probe {
        /// Tenant name from the config file
        #[arg(long)]
        tenant: String,
        /// Folder to query collections in
        #[arg(long, default_value = "Shared")]
        folder: String,
    },
    /// List a tenant's config folders in export order, children indented
    Folders {
        /// Tenant name from the config file
        #[arg(long)]
        tenant: String,
    },
    /// Export a tenant's config to a snapshot directory
    Export {
        /// Tenant name from the config file
        #[arg(long)]
        tenant: String,
        /// Output snapshot directory (created if missing)
        #[arg(long, default_value = "./snapshot")]
        out: String,
        /// Export only this folder and every folder below it (repeatable).
        /// The name must match exactly. Without it, every folder the tenant
        /// lists is exported. `scmuggler folders` shows the names
        #[arg(long = "folder", value_name = "NAME")]
        folders: Vec<String>,
        /// Export only the folders --folder names, without the folders
        /// below them
        #[arg(long, requires = "folders")]
        no_children: bool,
        /// Export only this collection (repeatable), named as its snapshot
        /// file without `.yaml`. `default` stands for every collection an
        /// export reads without this flag, so `--collection default
        /// --collection vulnerability-protection-signatures` adds the one
        /// that is read only on request. Tenant-level config is left out when the
        /// selection lacks a collection of the standard kind (the first
        /// table in docs/collections.md)
        #[arg(long = "collection", value_name = "NAME")]
        collections: Vec<String>,
        /// Export this snippet (repeatable): its objects, its rules, and
        /// its definition. Without --folder nothing else is exported, no
        /// folder and no other tenant-level config; with --folder the named
        /// folders are exported as well. The name must match exactly
        #[arg(long = "snippet", value_name = "NAME")]
        snippets: Vec<String>,
        /// Also export what SCM ships with: the predefined and read-only
        /// snippets, their objects in the folder listings, and the locked
        /// tenant-level objects (predefined DLP patterns, posture checks,
        /// and the like). Without it they are left out, and the snapshot
        /// says so
        #[arg(long)]
        with_predefined: bool,
        /// Read only this tenant-level API (repeatable, by its name under
        /// `tenant/`, such as `dlp` or `sdwan`), whatever the tenant's
        /// subscription says; the folder and snippet definitions (`setup`)
        /// are always read. Without it every API is considered, and one the
        /// subscription shows the tenant does not have is not asked
        #[arg(long = "tenant-api", value_name = "NAME", value_parser = parse_tenant_api)]
        tenant_apis: Vec<String>,
        /// List requests sent at the same time while a folder is read, from
        /// 1 to 8. Each of them goes over a connection that stays open for
        /// the list requests of that folder
        #[arg(long, value_name = "N", default_value_t = client::DEFAULT_JOBS as u8,
              value_parser = clap::value_parser!(u8).range(1..=client::MAX_JOBS as i64))]
        jobs: u8,
    },
    /// Diff two sides, each a snapshot directory or a live tenant
    ///
    /// Exit status: 0 when there are no differences, 1 when there are
    /// differences or something could not be compared (a `?` line), 2 on an
    /// error. A tenant side is read from the API and held in memory; no file
    /// is written. The config file is read only when a side is tenant:<name>.
    Diff {
        /// Left side: snapshot directory or tenant:<name>
        a: String,
        /// Right side: snapshot directory or tenant:<name>
        b: String,
        /// Compare only this folder and the folders below it (repeatable),
        /// named as in the snapshot manifests or the tenant. The folders
        /// below come from a tenant side or from a snapshot that was
        /// exported without --folder. Without it, every folder either side
        /// lists is compared
        #[arg(long = "folder", value_name = "NAME")]
        folders: Vec<String>,
        /// Compare only the folders --folder names, without the folders
        /// below them
        #[arg(long, requires = "folders")]
        no_children: bool,
        /// Compare only this collection (repeatable); a tenant side then
        /// reads no other. Without it, a tenant side reads the collections
        /// the snapshot on the other side holds
        #[arg(long = "collection", value_name = "NAME")]
        collections: Vec<String>,
        /// Compare only this snippet (repeatable) and its definition, and
        /// the folders --folder names, if any. A tenant side then reads no
        /// other snippet and, without --folder, no folder
        #[arg(long = "snippet", value_name = "NAME")]
        snippets: Vec<String>,
        /// Read a tenant side with what SCM ships with (predefined and
        /// read-only snippets, locked tenant-level objects). Without it a
        /// tenant side is read as the snapshot on the other side was
        /// written, and two tenants are compared without that content
        #[arg(long)]
        with_predefined: bool,
        /// Read only this tenant-level API (repeatable, by its name under
        /// `tenant/`, such as `dlp` or `sdwan`), whatever the tenant's
        /// subscription says; the folder and snippet definitions (`setup`)
        /// are always read. Without it every API is considered, and one the
        /// subscription shows the tenant does not have is not asked
        #[arg(long = "tenant-api", value_name = "NAME", value_parser = parse_tenant_api)]
        tenant_apis: Vec<String>,
        /// List requests sent at the same time while a folder is read, from
        /// 1 to 8. Each of them goes over a connection that stays open for
        /// the list requests of that folder
        #[arg(long, value_name = "N", default_value_t = client::DEFAULT_JOBS as u8,
              value_parser = clap::value_parser!(u8).range(1..=client::MAX_JOBS as i64))]
        jobs: u8,
    },
    /// Import a snapshot into a tenant (dry-run by default)
    Import {
        /// Target tenant name from the config file
        #[arg(long)]
        tenant: String,
        /// Snapshot directory to import from
        #[arg(long, required_unless_present = "apply_plan")]
        from: Option<String>,
        /// With a dry run: also write the plan to this file, for a later
        /// `--apply-plan`. The file holds the planned config and is written
        /// with mode 600
        #[arg(long, value_name = "FILE", conflicts_with_all = ["apply", "apply_plan"])]
        plan_out: Option<PathBuf>,
        /// Send the plan a dry run saved with `--plan-out`, exactly as it
        /// was printed then, without reading the tenant again. The plan
        /// must be for this tenant and at most 24 hours old. Asks for a `y`
        /// like `--apply`, or takes `--yes`
        #[arg(long, value_name = "FILE", group = "sends", conflicts_with_all = [
            "from", "map_folders", "collections", "snippets", "with_predefined",
            "tenant_apis", "override_inherited", "use_inherited", "folders",
        ])]
        apply_plan: Option<PathBuf>,
        /// Import only this folder of the snapshot and every folder below
        /// it (repeatable), as a snapshot that was exported with --folder
        /// is imported: no tenant-level config, and no folder is created.
        /// The name must match exactly
        #[arg(long = "folder", value_name = "NAME", conflicts_with = "snippets")]
        folders: Vec<String>,
        /// Import only the folders --folder names, without the folders
        /// below them
        #[arg(long, requires = "folders")]
        no_children: bool,
        /// Import a folder of the snapshot into a tenant folder with another
        /// name (repeatable): <folder in the snapshot>=<folder in the tenant>
        #[arg(long = "map-folder", value_name = "FROM=TO")]
        map_folders: Vec<String>,
        /// Plan operations only for this collection (repeatable). The
        /// tenant is still read for every collection the snapshot holds,
        /// because the reference check needs them
        #[arg(long = "collection", value_name = "NAME")]
        collections: Vec<String>,
        /// Plan operations only for this snippet of the snapshot
        /// (repeatable): its objects, its rules, and its definition. The
        /// tenant is read for these snippets and for the folders they are
        /// attached to and the folders below those, because the reference
        /// check needs them. No folder, label, or other snippet is written
        #[arg(long = "snippet", value_name = "NAME")]
        snippets: Vec<String>,
        /// Read the tenant with what SCM ships with also when the snapshot
        /// left that content out, so the rules of the predefined snippets
        /// are read for the delete check. Without it the tenant is read as
        /// the snapshot was written. Predefined content is never written
        #[arg(long)]
        with_predefined: bool,
        /// Read only this tenant-level API (repeatable, by its name under
        /// `tenant/`, such as `dlp` or `sdwan`), whatever the tenant's
        /// subscription says; the folder and snippet definitions (`setup`)
        /// are always read. Without it every API is considered, and one the
        /// subscription shows the tenant does not have is not asked
        #[arg(long = "tenant-api", value_name = "NAME", value_parser = parse_tenant_api)]
        tenant_apis: Vec<String>,
        /// For a converted snapshot: also create an object that the tenant
        /// already lists in its folder with other content, defined in a
        /// folder above or in a snippet, so the new one overrides it.
        /// Without it such an object gets a note and no create; one with the
        /// same content is never created
        #[arg(long)]
        override_inherited: bool,
        /// For a converted snapshot: create what names such an object (a
        /// rule that names an address group a snippet provides), so it uses
        /// the tenant's object, which is not created. Without it such a
        /// write is held back
        #[arg(long, conflicts_with = "override_inherited")]
        use_inherited: bool,
        /// Send the plan to the tenant after printing it. Asks for a `y` when
        /// run in a terminal; anywhere else it also needs --yes. Stops at
        /// the first operation that fails and reports what was applied.
        /// Without this flag, prints the plan only and sends nothing but
        /// list requests. Config is never pushed
        #[arg(long, group = "sends")]
        apply: bool,
        /// With --apply or --apply-plan, send the plan without asking
        #[arg(long, requires = "sends")]
        yes: bool,
        /// List requests sent at the same time while a folder is read, from
        /// 1 to 8. Each of them goes over a connection that stays open for
        /// the list requests of that folder
        #[arg(long, value_name = "N", default_value_t = client::DEFAULT_JOBS as u8,
              value_parser = clap::value_parser!(u8).range(1..=client::MAX_JOBS as i64))]
        jobs: u8,
    },
    /// Convert a Panorama config (XML) into a snapshot directory
    ///
    /// Reads a running or candidate config exported from Panorama and writes
    /// a snapshot that `diff` and `import` read like an export. No tenant is
    /// contacted. `shared` becomes one folder and every device group a folder
    /// below it, following the device-group tree. The snapshot records that it
    /// was converted, so `diff` does not compare what only the tenant holds
    /// and `import` never deletes. Stderr gets the folders, the counts of
    /// what was converted, and one line that counts what was not;
    /// `--verbose` lists each part and field that was not converted.
    Convert {
        /// Panorama config file (XML)
        #[arg(long, value_name = "FILE")]
        from: String,
        /// Output snapshot directory (created if missing). A non-empty
        /// directory is replaced only when it holds a converted snapshot
        #[arg(long, value_name = "DIR")]
        out: String,
        /// Folder that `shared` becomes. The default is the root of the
        /// tenant's folders (Global in the SCM UI), which every firewall
        /// folder sees; rules there also apply to Prisma Access
        #[arg(long, value_name = "NAME", default_value = panorama::DEFAULT_SHARED_FOLDER)]
        shared_folder: String,
        /// Also define the shared folder below this folder, so that an import
        /// creates it when the tenant lacks it. Without it the shared folder
        /// must exist in the tenant. Not with the root as the shared folder
        #[arg(long, value_name = "NAME")]
        shared_parent: Option<String>,
        /// Tenant folder the top device groups go below. It must exist in
        /// the tenant; convert never defines it. The default is ngfw-shared
        /// (All Firewalls in the SCM UI) when `shared` goes to the root, and
        /// the shared folder otherwise
        #[arg(long, value_name = "NAME")]
        device_group_parent: Option<String>,
        /// Put a device group into a folder of another name (repeatable):
        /// <device group>=<folder>. The folder may be a path, A/B/C, which
        /// puts the folder C below B in the tenant
        #[arg(long = "map-device-group", value_name = "FROM=TO")]
        map_device_groups: Vec<String>,
        /// Also define the folders of a --map-device-group path above the
        /// device group's folder, so an import creates them when the tenant
        /// lacks them. The first one is defined below the device-group
        /// parent, unless it is the root, the shared folder, or that parent
        #[arg(long, requires = "map_device_groups")]
        create_parents: bool,
        /// Put this text in front of the folder name of every device group
        /// that --map-device-group does not name
        #[arg(long, value_name = "TEXT", default_value = "")]
        device_group_prefix: String,
        /// Convert only this device group, the device groups below it, and
        /// what it inherits from: the device groups above it and `shared`
        /// (repeatable). The name is the Panorama name
        #[arg(long = "device-group", value_name = "NAME")]
        device_groups: Vec<String>,
        /// With --device-group, leave out the content of `shared` and of
        /// the device groups above the selected ones; their folders are
        /// kept so the selected folders have a place
        #[arg(long, requires = "device_groups")]
        device_group_only: bool,
        /// With --device-group, keep of `shared` and of the device groups
        /// above the selected ones their rules and only the objects that the
        /// selected folders and those rules name, followed through groups,
        /// profile groups, tags, and the tags of dynamic address groups
        #[arg(long, requires = "device_groups", conflicts_with = "device_group_only")]
        shared_needed: bool,
        /// Leave an object out of the conversion (repeatable):
        /// <collection>/<name> for every folder, or
        /// <folder>/<collection>/<name> for one converted folder. The name
        /// is the one in the Panorama config (`settings` for a settings
        /// object). A value that matches nothing is an error
        #[arg(long = "exclude", value_name = "OBJECT")]
        exclude: Vec<String>,
        /// List every part and field of the config that was not converted,
        /// with the reason
        #[arg(long)]
        verbose: bool,
    },
}

/// Exit status of `diff` when the two sides differ or could not be compared
/// in full.
const EXIT_DIFFERENT: u8 = 1;

/// Exit status of `diff` when it fails. Other commands exit with 1 on an
/// error, and clap exits with 2 for a usage error.
const EXIT_DIFF_ERROR: u8 = 2;

fn main() -> ExitCode {
    let mut cli = Cli::parse();
    let level = trace_level(cli.trace);
    if cli.trace_file.is_some() && level == 0 {
        use clap::CommandFactory;
        Cli::command()
            .error(
                clap::error::ErrorKind::MissingRequiredArgument,
                "--trace-file needs a trace, which starts at -vv",
            )
            .exit();
    }
    if let Command::Convert { verbose, .. } = &mut cli.command {
        *verbose |= cli.trace > 0;
    }
    // The trace is set up before anything is read or sent, so a trace file
    // that cannot be made costs no token request.
    if level > 0 {
        let sink = match &cli.trace_file {
            None => trace::Sink::stderr(level),
            Some(path) => match trace::Sink::create(path, level) {
                Ok(sink) => sink,
                Err(e) => {
                    eprintln!("Error: {e:?}");
                    return match cli.command {
                        Command::Diff { .. } => ExitCode::from(EXIT_DIFF_ERROR),
                        _ => ExitCode::FAILURE,
                    };
                }
            },
        };
        trace::install(sink);
        if level >= trace::VALUES_LEVEL {
            eprintln!("{}", trace_values_warning(cli.trace_file.as_deref()));
        }
    }
    interrupt::install();
    let config = cli.config.clone();
    let load = move || config::load(config.as_deref());
    if let Command::Diff {
        a,
        b,
        folders,
        no_children,
        collections,
        snippets,
        with_predefined,
        tenant_apis,
        jobs,
    } = &cli.command
    {
        let limits = diff::Limits {
            folders,
            exact: *no_children,
            collections,
            snippets,
            leave_out_predefined: !*with_predefined,
        };
        if !tenant_apis.is_empty() && ![a, b].iter().any(|s| s.starts_with("tenant:")) {
            eprintln!(
                "note: --tenant-api limits what is read from a tenant, and neither side is one, so \
                 it has no effect"
            );
        }
        let all = cli.trace > 0;
        return diff_status(a, b, limits, ((*jobs).into(), tenant_apis), all, &load);
    }
    let verbose = cli.trace > 0;
    match run(cli.command, verbose, &load) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}

/// A `--tenant-api` value: the name of a tenant-level API, as its directory
/// under `tenant/` and its manifest entry are called.
fn parse_tenant_api(name: &str) -> std::result::Result<String, String> {
    match scope::api(name) {
        Some(api) => Ok(api.name.to_string()),
        None => {
            let names: Vec<&str> = scope::TENANT_APIS.iter().map(|a| a.name).collect();
            Err(format!(
                "no tenant-level API is called {}; the names are {}",
                text::printable(name),
                names.join(", ")
            ))
        }
    }
}

/// The trace level of a `-v` count: the first `v` is verbose output, and
/// each one after it raises the trace by one level.
fn trace_level(count: u8) -> u8 {
    count.saturating_sub(1)
}

/// What `-vvvv` prints before anything is sent.
fn trace_values_warning(file: Option<&std::path::Path>) -> String {
    let place = match file {
        Some(path) => text::printable(&path.display().to_string()),
        None => "stderr".to_string(),
    };
    format!(
        "warning: -vvvv writes request and response bodies to {place}; that output holds tenant \
         config, so review it before you share it"
    )
}

/// 0 when the sides are the same, 1 when they differ or something was not
/// compared, 2 on an error. The config file is read only for a `tenant:`
/// side.
fn diff_status(
    a: &str,
    b: &str,
    limits: diff::Limits,
    (jobs, tenant_apis): (usize, &[String]),
    all: bool,
    load: &dyn Fn() -> Result<Config>,
) -> ExitCode {
    let mut connect = |name: &str| {
        let cfg = load()?;
        let tenant = cfg.tenant(name)?;
        let client = client::ScmClient::connect(tenant)?
            .with_jobs(jobs)
            .with_tenant_apis(tenant_apis);
        Ok((client, tenant.tsg_id.clone()))
    };
    let out = &mut std::io::stdout().lock();
    match diff::run_listing(a, b, limits, &mut connect, out, all) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(EXIT_DIFFERENT),
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::from(EXIT_DIFF_ERROR)
        }
    }
}

/// Whether `import --apply` can ask for its confirmation. The answer is read
/// from stdin, the plan is printed on stdout, and the question and the
/// warnings go to stderr, so all three must be a terminal.
fn asks_at_a_terminal(stdin: bool, stdout: bool, stderr: bool) -> bool {
    stdin && stdout && stderr
}

/// What `import` does for its flags. Only `--yes` gives `Consent::Yes`, so
/// `--apply` alone never writes without a typed answer.
fn import_mode<'a>(
    apply: bool,
    yes: bool,
    interactive: bool,
    input: &'a mut dyn std::io::BufRead,
) -> import::Mode<'a> {
    match (apply, yes) {
        (false, _) => import::Mode::DryRun,
        // With `--yes` at a terminal the plan is not confirmed, and the
        // key file of a certificate is still asked for.
        (true, true) if interactive => import::Mode::Apply(import::Consent::YesAsking(input)),
        (true, true) => import::Mode::Apply(import::Consent::Yes),
        (true, false) if interactive => import::Mode::Apply(import::Consent::Ask(input)),
        (true, false) => import::Mode::Apply(import::Consent::Unavailable),
    }
}

fn run(command: Command, verbose: bool, load: &dyn Fn() -> Result<Config>) -> Result<()> {
    match command {
        Command::Tenants => {
            for t in load()?.tenant_names() {
                println!("{t}");
            }
            Ok(())
        }
        Command::Check { tenant } => {
            let cfg = load()?;
            let t = cfg.tenant(&tenant)?;
            let info = client::ScmClient::for_tenant(t)?.authenticate()?;
            println!(
                "tenant {tenant} (tsg {}): token ok, valid for {}s",
                t.tsg_id,
                info.lifetime.as_secs()
            );
            Ok(())
        }
        Command::Probe { tenant, folder } => probe::run(&load()?, &tenant, &folder),
        Command::Folders { tenant } => folders::run(&load()?, &tenant),
        Command::Export {
            tenant,
            out,
            folders,
            no_children,
            collections,
            snippets,
            with_predefined,
            tenant_apis,
            jobs,
        } => export::run(
            &load()?,
            &tenant,
            &out,
            (&folders, no_children),
            &collections,
            (&snippets, with_predefined),
            (jobs.into(), &tenant_apis),
        ),
        Command::Diff { .. } => unreachable!("diff is handled in main"),
        Command::Convert {
            from,
            out,
            shared_folder,
            shared_parent,
            device_group_parent,
            map_device_groups,
            create_parents,
            device_group_prefix,
            device_groups,
            device_group_only,
            shared_needed,
            exclude,
            verbose,
        } => panorama::run(
            &from,
            &out,
            &panorama::Options {
                shared_folder,
                shared_parent,
                device_group_parent,
                device_groups: panorama::parse_maps(&map_device_groups)?,
                prefix: device_group_prefix,
                only_groups: device_groups,
                selected_only: device_group_only,
                shared_needed,
                create_parents,
                exclude,
            },
            verbose,
        ),
        Command::Import {
            tenant,
            from,
            map_folders,
            collections,
            snippets,
            with_predefined,
            tenant_apis,
            override_inherited,
            use_inherited,
            apply,
            yes,
            jobs,
            plan_out,
            apply_plan,
            folders,
            no_children,
        } => {
            let mut connect = |name: &str| {
                let cfg = load()?;
                let tenant = cfg.tenant(name)?;
                let client = client::ScmClient::connect(tenant)?
                    .with_jobs(jobs.into())
                    .with_tenant_apis(&tenant_apis);
                Ok((client, tenant.tsg_id.clone()))
            };
            let stdin = std::io::stdin();
            let mut input = stdin.lock();
            let interactive = asks_at_a_terminal(
                stdin.is_terminal(),
                std::io::stdout().is_terminal(),
                std::io::stderr().is_terminal(),
            );
            if let Some(path) = apply_plan {
                let consent = match import_mode(true, yes, interactive, &mut input) {
                    import::Mode::Apply(consent) => consent,
                    import::Mode::DryRun => import::Consent::Unavailable,
                };
                return import::run_saved(
                    &tenant,
                    &path,
                    consent,
                    !verbose,
                    &mut connect,
                    &mut std::io::stdout().lock(),
                    &mut std::io::stderr(),
                );
            }
            let mode = import_mode(apply, yes, interactive, &mut input);
            let from = from.unwrap_or_default();
            import::run_saving(
                &tenant,
                &from,
                &import::Limits {
                    map_folders: &map_folders,
                    collections: &collections,
                    snippets: &snippets,
                    with_predefined,
                    override_inherited,
                    use_inherited,
                    brief: !verbose,
                    folders: &folders,
                    exact_folders: no_children,
                },
                mode,
                plan_out.as_deref(),
                &mut connect,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use import::{Consent, Mode};

    fn mode_name(apply: bool, yes: bool, interactive: bool) -> &'static str {
        let mut input = std::io::Cursor::new(b"y\n".to_vec());
        match import_mode(apply, yes, interactive, &mut input) {
            Mode::DryRun => "dry run",
            Mode::Apply(Consent::Yes) => "apply",
            Mode::Apply(Consent::YesAsking(_)) => "apply, asking for key files",
            Mode::Apply(Consent::Ask(_)) => "ask",
            Mode::Apply(Consent::Unavailable) => "refuse",
        }
    }

    mod rev40_mut {
        use super::*;

        /// clap refuses `--use-inherited` next to `--override-inherited`
        /// as a usage error, before any config is read.
        #[test]
        fn use_inherited_conflicts_with_override_inherited() {
            use clap::Parser;
            let args = [
                "scmuggler",
                "import",
                "--tenant",
                "lab",
                "--from",
                "a",
                "--override-inherited",
                "--use-inherited",
            ];
            let e = Cli::try_parse_from(args).err().expect("a usage error");
            assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict);
            assert!(Cli::try_parse_from(&args[..7]).is_ok());
            let mut one = args[..6].to_vec();
            one.push("--use-inherited");
            assert!(Cli::try_parse_from(one).is_ok());
        }
    }

    /// `--tenant-api` takes the name of a tenant-level API on each command
    /// that reads a tenant and refuses any other name before anything is
    /// read, with the names it knows.
    #[test]
    fn the_tenant_api_flag_takes_known_names_only() {
        for cmd in [
            vec!["scmuggler", "export", "--tenant", "t", "--out", "o"],
            vec!["scmuggler", "diff", "a", "b"],
            vec!["scmuggler", "import", "--tenant", "t", "--from", "f"],
        ] {
            let mut args = cmd.clone();
            args.extend(["--tenant-api", "dlp", "--tenant-api", "sdwan"]);
            let cli = Cli::try_parse_from(&args).unwrap();
            let names = match cli.command {
                Command::Export { tenant_apis, .. }
                | Command::Diff { tenant_apis, .. }
                | Command::Import { tenant_apis, .. } => tenant_apis,
                _ => panic!("a command without --tenant-api"),
            };
            assert_eq!(names, ["dlp", "sdwan"]);
            let mut bad = cmd;
            bad.extend(["--tenant-api", "nope"]);
            let e = match Cli::try_parse_from(&bad) {
                Ok(_) => panic!("an unknown name was taken"),
                Err(e) => e.to_string(),
            };
            assert!(e.contains("no tenant-level API is called nope"), "{e}");
            assert!(e.contains("airs") && e.contains("sdwan"), "{e}");
        }
    }

    /// Every value of a repeated `--snippet` reaches the command, in the
    /// order given. The CLI tests end before a connection and cannot see
    /// the names.
    #[test]
    fn a_repeated_snippet_flag_keeps_every_name_for_each_command() {
        use clap::Parser;
        let parse = |args: &[&str]| {
            let all = ["scmuggler"].iter().chain(args).chain(&[
                "--snippet",
                "branch",
                "--snippet",
                "hub",
            ]);
            Cli::try_parse_from(all).unwrap().command
        };
        let names = |command: Command| match command {
            Command::Export { snippets, .. }
            | Command::Diff { snippets, .. }
            | Command::Import { snippets, .. } => snippets,
            _ => panic!("a command without --snippet"),
        };
        for args in [
            &["export", "--tenant", "lab"][..],
            &["diff", "a", "b"][..],
            &["import", "--tenant", "lab", "--from", "a"][..],
        ] {
            assert_eq!(names(parse(args)), ["branch", "hub"], "{args:?}");
        }
    }

    #[test]
    fn apply_without_yes_asks_at_a_terminal_and_is_refused_elsewhere() {
        assert_eq!(mode_name(true, false, true), "ask");
        assert_eq!(mode_name(true, false, false), "refuse");
        assert_eq!(mode_name(true, true, true), "apply, asking for key files");
        assert_eq!(mode_name(true, true, false), "apply");
        for yes in [false, true] {
            for interactive in [false, true] {
                assert_eq!(mode_name(false, yes, interactive), "dry run");
            }
        }
    }

    #[test]
    fn the_question_is_asked_only_when_all_three_streams_are_a_terminal() {
        for stdin in [false, true] {
            for stdout in [false, true] {
                for stderr in [false, true] {
                    assert_eq!(
                        asks_at_a_terminal(stdin, stdout, stderr),
                        stdin && stdout && stderr,
                        "{stdin} {stdout} {stderr}"
                    );
                }
            }
        }
        assert!(asks_at_a_terminal(true, true, true));
        assert!(!asks_at_a_terminal(true, true, false));
    }
}
