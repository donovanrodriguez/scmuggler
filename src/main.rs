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
mod probe;
mod reqwest_transport;
mod retry;
mod snapshot;
mod text;
mod toml;
mod yaml;

use clap::{Parser, Subcommand};
use error::Result;
use std::path::PathBuf;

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
    /// Diff two snapshots (or a snapshot against a live tenant)
    Diff {
        /// Left side: snapshot directory or tenant:<name>
        a: String,
        /// Right side: snapshot directory or tenant:<name>
        b: String,
        /// Compare only this folder (repeatable), named as in the snapshot
        /// manifests. Without it, every folder either snapshot lists is
        /// compared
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
        /// Actually apply changes. Without this flag, prints the plan only.
        #[arg(long)]
        apply: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = config::load(cli.config.as_deref())?;

    match cli.command {
        Command::Tenants => {
            for t in cfg.tenant_names() {
                println!("{t}");
            }
            Ok(())
        }
        Command::Check { tenant } => {
            let t = cfg.tenant(&tenant)?;
            let info = client::ScmClient::for_tenant(t)?.authenticate()?;
            println!(
                "tenant {tenant} (tsg {}): token ok, valid for {}s",
                t.tsg_id,
                info.lifetime.as_secs()
            );
            Ok(())
        }
        Command::Probe { tenant, folder } => probe::run(&cfg, &tenant, &folder),
        Command::Folders { tenant } => folders::run(&cfg, &tenant),
        Command::Export {
            tenant,
            out,
            folders,
        } => export::run(&cfg, &tenant, &out, &folders),
        Command::Diff { a, b, folders } => diff::run(&cfg, &a, &b, &folders),
        Command::Import {
            tenant,
            from,
            apply,
        } => import::run(&cfg, &tenant, &from, apply),
    }
}
