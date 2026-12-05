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

Early development. `check`, `export`, and `diff` have been run read-only
against a lab tenant, and import is a stub. Most security rules export without
their content for a reason that is still unknown. See the roadmap in
`CLAUDE.md`.

## Setup

1. Create a service account per tenant in SCM (Identity & Access > Service Accounts).
2. Copy `config.example.toml` to `~/.config/scmuggler/config.toml`
   (`$XDG_CONFIG_HOME/scmuggler/config.toml` if that variable is set) and fill
   in each tenant's TSG ID and client ID. The file is read with a small TOML
   parser: `[tenants.<name>]` tables with quoted string values and comments.
   Arrays, inline tables, floats, and dates are errors anywhere in the file,
   even under a key scmuggler does not use.
3. Export the secrets named by `client_secret_env` into your environment.
   Secrets never live in the config file or this repo.
4. Check the credentials: `scmuggler check --tenant prod`

## Snapshot format

A git-friendly directory: `manifest.yaml` plus one canonicalized, name-sorted
YAML file per collection per folder (`Shared/addresses.yaml`, ...). Commit a
snapshot to git and `git diff` gives you config history for free.

Exporting to a directory that already holds a snapshot replaces the manifest
and the folder directories listed in it, including any file you added inside
those folders. Other entries at the top of the directory, such as `.git`,
`.gitignore`, or your own notes, are kept. If `--out` is a symbolic link to a
snapshot directory, the directory it points at is updated and the link stays.

The files use a small YAML subset: block mappings and sequences with a
two-space indent, and one-line scalars. Any string that YAML could read as
another type (`yes`, `null`, `007`, `2026-12-04`, ...) is written in double
quotes. scmuggler reads back only this subset, so comments, blank lines, and
other YAML styles in a hand-edited file are reported as errors with a line and
column.

Other YAML tools can read the files, with two exceptions. A number written
with an exponent, such as `1e5` or `1.5e5`, is a float for YAML 1.2 readers.
YAML 1.1 readers such as PyYAML read it as a string unless it has both a
decimal point and a signed exponent (`1.5e+5`). A mapping key longer
than 1024 characters is rejected by libyaml-based readers.
