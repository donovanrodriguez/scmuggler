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
scmuggler folders --tenant prod                                # list the folders
scmuggler export --tenant prod --out ./snapshots/prod          # every folder
scmuggler export --tenant prod --out ./snapshots/prod --folder Shared --folder "Mobile Users"
scmuggler diff ./snapshots/prod ./snapshots/lab
scmuggler diff ./snapshots/prod tenant:prod                    # snapshot against the live tenant
scmuggler diff tenant:prod tenant:lab                          # two live tenants
scmuggler import --tenant lab --from ./snapshots/prod          # print the plan, change nothing
scmuggler import --tenant lab --from ./snapshots/prod --map-folder "Prod FW=Lab FW"
scmuggler import --tenant lab --from ./snapshots/prod --apply  # print the plan, ask, then write
```

## Status

Early development. `check`, `export`, and `diff` have been run read-only
against a lab tenant. `import` prints the plan of creates, updates, moves, and
deletes that would make the tenant match a snapshot; it sends only list
requests. `import --apply` prints the same plan, asks for a `y` (or takes
`--yes`; the question is asked only when stdin, stdout, and stderr are all a
terminal), sends the operations one at a time, stops at the first one that
fails, and reports what was applied and what was not sent. It prints a
`sending` line before each request, so the output of a run that is interrupted
ends with the operation whose outcome is unknown. The tenant is read once,
before the plan is printed: a change someone else makes while the question
waits is not seen, and an update overwrites it. A `y` typed before the
question appears is taken as the answer. It has been tested against a fake API only and has never written to
a real tenant, so try it first on a throwaway object in a test folder. It never
pushes config; review and push the changes in SCM. For a snapshot exported with
`--folder`, it also reads the folders below the imported ones, so that a delete
of an object a child folder still uses is refused. Most security rules export without
their content for a reason that is still unknown. Such a rule can use an object
without the plan seeing it, so a plan that deletes an object prints a `?` line
for each folder whose rules came back without content. See the roadmap in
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

## Network access

scmuggler talks to `auth.apps.paloaltonetworks.com` and
`api.strata.paloaltonetworks.com` over HTTPS with the `reqwest` crate and
rustls.

- The server certificate is always checked against the operating system's
  trust store and against the host name. There is no option to skip the
  check. A corporate CA installed in the system store is trusted. On Linux,
  `SSL_CERT_FILE` replaces the system roots with the certificates in that
  file and `SSL_CERT_DIR` is read too, so whoever controls the environment
  of the process decides which CAs are trusted.
- Set `HTTPS_PROXY` (or `https_proxy`, or `ALL_PROXY`) to `http://host:port`
  or `http://user:password@host:port` to go through a forward proxy with
  CONNECT. `NO_PROXY` takes a comma-separated list of host names (subdomains
  match), IP addresses, IP ranges such as `10.0.0.0/8`, or `*`. An entry
  must not carry a port: `host:8443` does not match `host`. SOCKS proxies
  are not supported. An empty `HTTPS_PROXY` turns the proxy off even when
  `https_proxy` is set. A proxy value that is not a URL at all is ignored
  and the request goes direct. A value without a scheme is read as
  `http://`, and a mistyped port is not detected, so check the value.
- With an `http://` proxy, the proxy user and password are sent to the proxy
  without encryption. The tenant credentials and the token travel inside TLS
  and the proxy cannot read them.
- A connect attempt may take 10 seconds, and a request 60 seconds from
  sending it to the last byte of the response. A read that stalls near the
  end can stretch one attempt to about two minutes.
- Read requests and the token request are tried up to four times after HTTP
  429, 500, 502, 503, or 504 and after a network error, with a growing pause
  that follows `Retry-After` when the server sends one. Each retry prints a
  line to stderr.
- Redirects are reported as errors and are never followed.

Building needs a C compiler, because the TLS library's cryptography
(aws-lc-rs) is compiled from C.

## Folders

`export` asks the tenant for its folders and exports every container and
cloud folder, parents before children. Devices in the listing are left out.
`scmuggler folders --tenant <name>` prints the tree. To export only some
folders, repeat `--folder <NAME>`. The name must match exactly, including
letter case, and child folders are not included. `diff` takes the same flag,
with the names as the snapshot manifests record them.

An export with `--folder` records the selection in the manifest as `filter`.
It does not narrow an existing snapshot: if `--out` holds a snapshot with
folders you did not name, the export stops before it requests any collection
and names them. Export to another directory, or name every folder the
snapshot should keep. A folder the tenant no longer lists cannot be named, so
in that case export without `--folder` or to another directory. An export of
every folder removes the directory of a
folder the tenant no longer lists and prints a warning that names it.

The folder the tenant's folder listing calls `Prisma Access` is `Shared` in
the config API, and scmuggler exports it as `Shared`. `--folder` accepts either
name for it.

Each folder gets one directory. A folder name made of letters, digits, `-`,
`_`, inner spaces, and inner dots is used as it is. Any other character is
written as `%XX` for each of its bytes, so `a/b` becomes `a%2Fb` and `.git`
becomes `%2Egit`. The manifest lists every folder with its `name` and its
`dir`, and `diff` goes by the name. Two folders whose names differ only in
letter case cannot be exported together, because they would share a directory
on a file system that ignores case; export them separately with `--folder`.

The API refuses config requests for some folders the tenant lists. On the
lab tenant, `Colo Connect` refuses every collection and `Service Connections`
refuses security rules. `export` prints a warning with the server's answer,
leaves those files out, and records them in the manifest: `unavailable` under
the folder for single collections, and `skipped_folders` for a folder with
nothing to export. A folder you name with `--folder` that has nothing to
export is an error. Any other failure stops the export and leaves the previous
snapshot as it was.

Each side of `diff` is a snapshot directory or `tenant:<name>`, a tenant from
the config file. A tenant side is read from the API with the same requests and
the same canonical form as an export, and it is held in memory, so no file is
written. Without `--folder` it reads every folder of the tenant. The one
exception is a snapshot on the other side that was exported with `--folder`:
then only the folders that snapshot holds are read, and a note on stderr says
so. A tenant that lists no folder at all fails the diff. The config
file is read only when a side names a tenant, so two snapshot directories can
be compared on a machine that has no config. A directory whose name starts
with `tenant:` can be given as `./tenant:x`.

The exit status of `diff` is 0 when there are no differences, 1 when there are
differences or when something could not be compared (a line that starts with
`?`), and 2 when `diff` fails. Nothing is printed on stdout when it fails.
When the reader of a pipe stops early (`scmuggler diff a b | head -1`), the
exit status is still 0 or 1.

An object without a `name` is matched by its whole content. A changed one is
therefore shown as a delete and an add, each followed by the object's content,
and `diff` prints a warning on stderr that says how many such objects a
collection holds.

A snapshot's manifest lists the collections it holds (`collections`). When a
listed collection has no file, `diff` fails and says the snapshot is
incomplete. A snapshot from an older version has no such list, so a missing
file there gives a `?` line and is not compared.

`diff` does not compare data that one of the snapshots does not have. A
collection marked `unavailable`, a folder under `skipped_folders`, and a
folder that an export with `--folder` left out each give one line that starts
with `?` and names the snapshot without the data. Their objects are not shown
as added or deleted. A snapshot written before folder discovery holds only
`Shared`, so every other folder of a newer snapshot gets such a `?` line when
you diff the two. A folder that only one of two full exports lists is
reported with `folder <name> is only in <snapshot>`, followed by its objects.

A folder's listing includes the objects it inherits from its parent folders,
so a full export repeats those objects in every folder below them.

## Snapshot format

A git-friendly directory: `manifest.yaml` plus one canonicalized YAML file per
collection per folder (`Shared/addresses.yaml`, ...). Commit a snapshot to git
and `git diff` gives you config history for free.

Server ids are not written: `id` is removed from every object, `override_id`
from tags, and `position` from security rules, where the file already says
which rulebase a rule is in. `folder` and `snippet` stay, because they say
where an object is defined. In a security rule, the lists that the API
defines as sets (`source`, `destination`, `from`, `to`, `application`,
`service`, `category`, `source_user`, `destination_hip`, `tag`) are sorted.
Every other list keeps the order the API returned. A snapshot exported before
these rules shows the affected objects as modified in `diff`; export it again.

Objects are sorted by name. Security rules are the exception, because a
rulebase is evaluated from top to bottom: `security-rules.yaml` (the pre
rulebase) and `security-rules-post.yaml` keep the order in which the API lists
the rules, and the manifest names both files under `ordered_collections`. A
folder's listing puts the rules inherited from parent folders first. Some
folders (`Mobile Users` and `Remote Networks`, for example) answer both the
pre and the post request with the same list of all their rules. Export
recognizes that by comparing the two answers and splits the list by each
rule's own `position` field. A rule in such a list that has no `position` field is
taken as a pre rule when it comes before the first post rule and as a post
rule after it, and export prints a warning with the count, because that
placement is inferred. A `position` value other than `pre` or `post` fails
the export.

`diff` reports a rule that moved as `O <folder>/<collection>: order changed`,
followed by a unified diff of the rule names from top to bottom. A rule that
was only added or deleted is not an order change, but its line shows where it
sits: `A Shared/security-rules/new [position 1 of 3, at the top]`, or
`[position 3 of 3, after deny]`, and `[was position ...]` on a `D` line. A
snapshot exported before rule order was kept has its rules sorted by name, so
`diff` does not compare order against it and prints a `?` line instead; export
it again.

Exporting to a directory that already holds a snapshot replaces the manifest
and the folder directories listed in it, including any file you added inside
those folders. Other entries at the top of the directory, such as `.git`,
`.gitignore`, or your own notes, are kept. If `--out` is a symbolic link to a
snapshot directory, the directory it points at is updated and the link stays.
A directory that holds a snapshot of another tenant (a different `tsg_id` in
its manifest) is not replaced; export to another directory.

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
