mod auth;
mod client;
mod config;
mod diff;
mod error;
mod export;
mod folders;
mod http;
mod import;
mod json;
mod linediff;
mod probe;
mod reqwest_transport;
mod retry;
#[cfg(test)]
mod scratch;
mod snapshot;
mod text;
mod toml;
mod yaml;

use clap::{Parser, Subcommand};
use config::Config;
use error::Result;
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
        /// Export only this folder (repeatable). The name must match exactly;
        /// child folders are not included. Without it, every folder the
        /// tenant lists is exported. `scmuggler folders` shows the names
        #[arg(long = "folder", value_name = "NAME")]
        folders: Vec<String>,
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
        /// Compare only this folder (repeatable), named as in the snapshot
        /// manifests or the tenant. Without it, every folder either side
        /// lists is compared
        #[arg(long = "folder", value_name = "NAME")]
        folders: Vec<String>,
    },
    /// Import a snapshot into a tenant (dry-run by default)
    Import {
        /// Target tenant name from the config file
        #[arg(long)]
        tenant: String,
        /// Snapshot directory to import from
        #[arg(long)]
        from: String,
        /// Import a folder of the snapshot into a tenant folder with another
        /// name (repeatable): <folder in the snapshot>=<folder in the tenant>
        #[arg(long = "map-folder", value_name = "FROM=TO")]
        map_folders: Vec<String>,
        /// Actually apply changes (not implemented yet). Without this flag,
        /// prints the plan only and sends nothing but list requests.
        #[arg(long)]
        apply: bool,
    },
}

/// Exit status of `diff` when the two sides differ or could not be compared
/// in full.
const EXIT_DIFFERENT: u8 = 1;

/// Exit status of `diff` when it fails. Other commands exit with 1 on an
/// error, and clap exits with 2 for a usage error.
const EXIT_DIFF_ERROR: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let config = cli.config.clone();
    let load = move || config::load(config.as_deref());
    if let Command::Diff { a, b, folders } = &cli.command {
        return diff_status(a, b, folders, &load);
    }
    match run(cli.command, &load) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}

/// 0 when the sides are the same, 1 when they differ or something was not
/// compared, 2 on an error. The config file is read only for a `tenant:`
/// side.
fn diff_status(
    a: &str,
    b: &str,
    folders: &[String],
    load: &dyn Fn() -> Result<Config>,
) -> ExitCode {
    let mut connect = |name: &str| {
        let cfg = load()?;
        let tenant = cfg.tenant(name)?;
        Ok((client::ScmClient::connect(tenant)?, tenant.tsg_id.clone()))
    };
    match diff::run(a, b, folders, &mut connect, &mut std::io::stdout().lock()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(EXIT_DIFFERENT),
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::from(EXIT_DIFF_ERROR)
        }
    }
}

fn run(command: Command, load: &dyn Fn() -> Result<Config>) -> Result<()> {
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
        } => export::run(&load()?, &tenant, &out, &folders),
        Command::Diff { .. } => unreachable!("diff is handled in main"),
        Command::Import {
            tenant,
            from,
            map_folders,
            apply,
        } => {
            let mut connect = |name: &str| {
                let cfg = load()?;
                let tenant = cfg.tenant(name)?;
                Ok((client::ScmClient::connect(tenant)?, tenant.tsg_id.clone()))
            };
            import::run(
                &tenant,
                &from,
                &map_folders,
                apply,
                &mut connect,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr(),
            )
        }
    }
}
