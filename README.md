# scmuggler

```text
          ,_
        ,/##
      ,/###/
    _#####/ \
  _######/  #\
_#######`   ###.
"\#####`    ####.
  "###`     #####.
    "\######
      '\####
        '\##
          '"
```

Smuggles Palo Alto Strata Cloud Manager (SCM) configs across tenant borders.

```
scmuggler export --tenant prod --out ./snapshots/prod
scmuggler diff ./snapshots/prod ./snapshots/lab
scmuggler import --tenant lab --from ./snapshots/prod          # dry-run plan
scmuggler import --tenant lab --from ./snapshots/prod --apply  # actually do it
```

## Status

Early development. Authentication and snapshot diffing are tested offline;
export has not yet been run against a live tenant, and import is a stub. See
the roadmap in `CLAUDE.md`.

## Setup

1. Create a service account per tenant in SCM (Identity & Access > Service Accounts).
2. Copy `config.example.toml` to `~/.config/scmuggler/config.toml` and fill in
   each tenant's TSG ID and client ID.
3. Export the secrets named by `client_secret_env` into your environment.
   Secrets never live in the config file or this repo.
4. Check the credentials: `scmuggler check --tenant prod`

## Snapshot format

A git-friendly directory: `manifest.json` plus one canonicalized, name-sorted
JSON array per collection per folder (`Shared/addresses.json`, ...). Commit a
snapshot to git and `git diff` gives you config history for free.
