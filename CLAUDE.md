# CLAUDE.md

CLI tool (Rust) that exports Palo Alto Strata Cloud Manager (SCM) tenant
config to a serialized snapshot, diffs snapshots, and imports a snapshot into
another tenant.

## Commands

```bash
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Architecture

- `src/main.rs` - clap CLI: `tenants`, `export`, `diff`, `import`
- `src/config.rs` - `~/.config/scmuggler/config.toml`: tenants, TSG IDs, client IDs; secrets come from env vars only
- `src/auth.rs` - OAuth2 client-credentials against `auth.apps.paloaltonetworks.com`, scope `tsg_id:<TSG>`
- `src/client.rs` - SCM REST client (`api.strata.paloaltonetworks.com`); `EXPORT_PATHS` lists the collections a snapshot contains, in dependency order
- `src/snapshot.rs` - snapshot read/write + canonicalization (sort by name, strip server-assigned keys) so diffs are stable
- `src/export.rs` - pull all collections for each folder, write snapshot
- `src/diff.rs` - object-level diff (A/M/D) with unified JSON diff for modified objects
- `src/import.rs` - stub; plan = diff(live export of target, snapshot), then POST/PUT/DELETE in dependency order, deletes reversed

## SCM API facts

- Token: POST `https://auth.apps.paloaltonetworks.com/am/oauth2/access_token`, basic auth client_id/secret, form `grant_type=client_credentials&scope=tsg_id:<TSG>`; tokens live ~15 min
- Config GETs take `folder` (e.g. `Shared`) and `limit`/`offset` pagination; responses wrap items in `data`
- Endpoint paths in `EXPORT_PATHS` were written from memory. Verify each against https://pan.dev/scm/ before relying on it, and prefer adding new collections there over ad-hoc calls
- Position matters for security rules (`position=pre|post`); not yet handled

## Rules

- Never store secrets in this repo or in config.toml; secrets are env vars named by `client_secret_env`
- Snapshot canonicalization must stay deterministic: same tenant state in, byte-identical snapshot out. Anything volatile goes in `STRIP_KEYS` in snapshot.rs
- `import --apply` must never touch a tenant without first printing the same plan the dry-run shows
- Commit/push of candidate config in SCM stays manual (out of scope) until export/diff/import are proven
- Keep collections in dependency order in `EXPORT_PATHS` (objects before policies that reference them)

## Status / next steps

1. First `cargo build` has not been run; expect minor fixes
2. Folder discovery via API (export hardcodes `Shared`)
3. Security rule `position` handling
4. `import` plan + apply
5. Live-tenant side for `diff` (`tenant:<name>`)
