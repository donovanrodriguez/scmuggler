# scmuggler

Smuggles Palo Alto Strata Cloud Manager (SCM) configs across tenant borders.

```
scmuggler export --tenant prod --out ./snapshots/prod
scmuggler diff ./snapshots/prod ./snapshots/lab
scmuggler import --tenant lab --from ./snapshots/prod          # dry-run plan
scmuggler import --tenant lab --from ./snapshots/prod --apply  # actually do it
```

## Status

Scaffold. Export and diff have working skeletons; import is a stub.
Written offline; `cargo build` has not been run against this code yet.

## Setup

1. Create a service account per tenant in SCM (Identity & Access > Service Accounts).
2. Config file at `~/.config/scmuggler/config.toml`:

```toml
[tenants.prod]
tsg_id = "1234567890"
client_id = "svc-scmuggler@1234567890.iam.panserviceaccount.com"
client_secret_env = "SCMUGGLER_PROD_SECRET"

[tenants.lab]
tsg_id = "0987654321"
client_id = "..."
client_secret_env = "SCMUGGLER_LAB_SECRET"
```

3. Export the secrets named above into your environment. Secrets never live in
   the config file or this repo.

## Snapshot format

A git-friendly directory: `manifest.json` plus one canonicalized, name-sorted
JSON array per collection per folder (`Shared/addresses.json`, ...). Commit a
snapshot to git and `git diff` gives you config history for free.
