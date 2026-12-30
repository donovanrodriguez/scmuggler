# Commands

This page describes every command of scmuggler with its flags, examples,
and sample output: `tenants`, `check`, `probe`, `folders`, `export`, `diff`,
`import`, and `convert`. The config file comes first and the exit codes are
at the end.

`scmuggler --help` lists the commands, a command's own help (`scmuggler export
--help`, for example) shows its flags, and `scmuggler --version` prints the
version. `-v` makes `diff`, `import`, and `convert` list more, and `-vv` and up trace
the HTTP requests of any command (see [Request tracing](tracing.md)). Every command
except `tenants`, `convert`, and a `diff` of two directories contacts the
tenant, and only `import --apply` changes anything there.

## Config file

The config file is `~/.config/scmuggler/config.toml`, or
`$XDG_CONFIG_HOME/scmuggler/config.toml` when that variable holds an
absolute path, on every operating system. `-c <FILE>` or `--config <FILE>`
on any command reads another file. It holds one table per tenant with its
`tsg_id`, `client_id`, and `client_secret`, and optionally `region`, the
region the tenant was set up in (`americas`, `europe`, `de`, `uk`, and so
on), which the ZTNA Connector API and the compliance framework API want.
Without it those two products are not asked and are recorded as not
available, with a warning.

On Linux and macOS scmuggler refuses a config file that holds a secret when
group or others can read it, or when its directory can be written by group
or others; other systems are not checked. A file holds a secret when any
key name in it contains `secret`. Secrets are read from this file only,
never from the environment, and a `client_secret_env` key is an error.

The file is read with a small TOML parser: `[tenants.<name>]` tables, quoted
string values, and comments. Arrays, inline tables, multi-line strings,
floats, and dates are errors anywhere in the file. An error names the file,
the line, and the column, and never quotes the file.

## tenants

Lists the tenant names in the config file. It makes no network request.

```
$ scmuggler tenants
lab
prod
$ scmuggler --config ./other.toml tenants
```

## check

Requests an OAuth2 token for a tenant and prints how long it is valid.

```
$ scmuggler check --tenant prod
tenant prod (tsg 1234567890): token ok, valid for 899s
```

## probe

Sends one small read request to the folders endpoint and to each collection
endpoint. For each one it prints the request, the top-level shape of the
response with its `limit`, `offset`, and `total` numbers, and the field names
with their types. A failed endpoint prints an error line with the HTTP status
instead. It does not print config values. The exceptions are those paging
numbers, the names of config folders, and the server's text on an error line,
so read the output before you share it. It exits with 1 when any endpoint failed.

The collections of another shape are asked too, each as an export asks it:
a bare list and a single settings object without paging parameters, and a
collection that exists only in some folders only when `--folder` names one
of them. For a bare list the report gives its length and the fields of its
first item, for a settings object its fields, and `(no object: HTTP 204)`
when the tenant has none. A closing line lists the collections that exist
only in other folders and were not asked.

A collection whose path the tenant does not have at all (see
[Collections](collections.md)) is reported as `not served` and named in a
closing line. It is no failed endpoint and does not change the exit status.

```
scmuggler probe --tenant prod                    # collections of the folder Shared
scmuggler probe --tenant prod --folder "Mobile Users"
```

## folders

Prints the tenant's config folders as a tree, in the order `export` uses.
These are the names that `--folder` takes.

```
$ scmuggler folders --tenant prod
All
  Shared (listed as Prisma Access)
    Mobile Users Container
      Mobile Users
    Remote Networks
  ngfw-shared
```

The folder that the tenant's folder listing calls `Prisma Access` is `Shared`
in the config API, and scmuggler exports it as `Shared`. `--folder` accepts
either name for it. Devices in the listing are left out.

## export

Writes a snapshot of the tenant into a directory. Without `--out` the
directory is `./snapshot`.

```
scmuggler export --tenant prod --out ./snapshots/prod
scmuggler export --tenant prod --out ./snapshots/prod-cloud --folder "Public Cloud"
scmuggler export --tenant prod --out ./snapshots/prod-shared --folder Shared --folder "Mobile Users" --no-children
scmuggler export --tenant prod --out ./snapshots/prod-objects --collection addresses --collection tags
scmuggler export --tenant prod --out ./snapshots/prod --collection default --collection vulnerability-protection-signatures
scmuggler export --tenant prod --out ./snapshots/branch-defaults --snippet branch-defaults
scmuggler export --tenant prod --out ./snapshots/prod-full --with-predefined
scmuggler export --tenant prod --out ./snapshots/prod --jobs 2
```

Without `--folder`, every container and cloud folder is exported, parents
before children. With `--folder` (repeatable), the named folders and every
folder below them are exported: the second example above exports
`Public Cloud` and each folder under it in the tenant's tree. The name must
match exactly, including letter case. With `--no-children`, which is accepted
only together with `--folder`, the named folders alone are exported, as in
the third example.

Without `--collection`, 161 collections are exported;
[Collections](collections.md) lists them. 139 of them are read for every folder, and 22 exist
in one folder only and are read there. With `--collection` (repeatable), only
the named ones are read. The name is the file name without `.yaml`, and the
word `default` stands for all 161. One collection,
`vulnerability-protection-signatures`, is read only when it is named,
because every folder lists a whole predefined catalog of about 25,000
entries and answers slowly (about two minutes for one folder on the lab
tenant); the fifth example above adds it. Custom applications are part of
the default set: a folder lists the predefined application catalog first
and its own applications after it, so the export reads each folder from
where the catalog ends, with one request. An export with `--collection` that lacks one of the
111 collections of the standard kind (every row of the first table under
[Collections](collections.md))
leaves out the tenant-level config (AI Security, and the folder, snippet,
and label definitions), and with them the snippets that are attached to no
folder. It reads each snippet only for the named collections (`nat-rules` or
`nat-rules-post` for the NAT rules of the snippets, and so on).

A collection that exists in one folder only is asked for that folder alone.
An export of such a collection by itself (`--collection remote-networks`)
therefore asks the other folders nothing. They are listed in the manifest
like every exported folder, they get no directory and no warning, and they
are not counted as skipped. When none of the exported folders has any of the
named collections, the export fails and says in which folder each collection
exists.

`--jobs N` sets how many list requests are sent at the same time while a
folder is read, from 1 to 8. The default is 4. The requests of one folder are
sent ahead on N connections that stay open for that folder, and the progress lines are then
printed in the usual order. The listings of each snippet are sent ahead in
the same way. On the lab tenant a full export sends 3,325 list requests
and takes about 170 seconds with the default: 15 folders with up to
133 collections each, and eleven snippets with 123 collections each. Before
snippets were read for more than their rules it sent 2,086 requests in about
130 seconds.
With two or more jobs, one more connection reads the long listings of a
tenant-level product whose pages must be asked for one after the other (the
application catalog of Prisma Access Browser) while the folders and snippets
are read, so one request more than N can be under way. The result is the
same. A run that gets to the tenant-level products sends no request that
it would not send anyway. For that, the list of licensed products is read
before the folders, whatever `--jobs` says. A run that fails while it
reads the folders or snippets has by then sent that request and, with two
or more jobs, the first requests of such a listing, none of which it
would have sent had it read everything in order. All of them are reads.
A request of that connection that is answered with HTTP 429 or a server
error is repeated there and then asked for again in its turn, so its
`retrying` lines can be printed twice. It keeps at most 256 pages that the
run has not come to yet.
The API's rate limit is not documented; no request was refused for its rate
in these runs. Lower the number if you see `retrying` lines.

A snapshot holds the secrets the API lists in its stored, encrypted form,
the password hashes of local users, and what the API lists at the secret
fields of tenant-level products (see [Secrets](#secrets)). Any other text
the API lists in a secret field of a folder or snippet object is kept too,
as plain text in a form of its own; a mask of asterisks and a value that is
no text are written as `<secret not exported>`. [Collections](collections.md) says which fields
are secret fields.

An export of every folder also reads the config that belongs to no folder.
That is the AI Security (Prisma AIRS) config, written to
`tenant/airs/topics.yaml` and `tenant/airs/profiles.yaml` (see [AI Security](tenant-level.md#ai-security)), and the labels, the snippet definitions, and the folder tree, written
to `tenant/setup/` (see [Folder and snippet definitions](collections.md#folder-and-snippet-definitions)), and the config of
the products under [Other tenant-level products](tenant-level.md#other-tenant-level-products), written to
`tenant/<product>/`. An export limited with `--folder` leaves all of them
out.

A folder's listing includes the objects it inherits from its parent folders,
so a full export repeats those objects in the files of every folder below
them.

A rule listing of any rulebase also holds one item for each snippet that is
attached to the folder or to a folder above it and that has a place in the
rulebase. Such an item has `folder` and `name` and at most a few fixed keys
(`policy_type` in security rules, `snippet_ref` in SD-WAN rules), and its
`name` is the snippet's name. It is a marker that shows where the snippet's
rules sit among the folder's rules, and it is no rule itself. Export keeps
the markers in the rulebase files, where they carry the order.

A snippet is exported like a folder. Export reads every collection that a
snippet can hold, with or without a marker, and writes what the snippet
itself defines to `snippets/<snippet>/<collection>.yaml` (`tags.yaml`,
`addresses.yaml`, `security-rules.yaml`, and so on). A snippet holds the
collections that are not tied to one folder, which are 128 of the 161 that
an export reads. Its rules are one list per rulebase, in the order the API
lists them, in the file of the pre rulebase. A collection the snippet has
nothing of gets an empty file. The objects that every snippet sees, such as
the predefined services, are not written there. `applications` and
`vulnerability-protection-signatures` are read for folders only.

These snippets are exported:

- every snippet that is attached to an exported folder or to a folder above it
- every snippet with a marker in an exported rule listing
- in an export of every folder with the standard collections, every snippet
  that is not predefined or read-only, also when it is attached to no folder

A predefined snippet that is attached to no folder is not read. On the lab
tenant the exported snippets are predefined ones such as `office365` and
`optional-default`. A snippet the API does not list is skipped with a warning
and recorded in the manifest. Two snippets whose names differ only in letter
case cannot be in one export, because they would share a directory on a file
system that ignores case.

`export` prints a warning with a count when a rulebase holds a rule that
lacks the field every rule of that kind has and is not a snippet marker,
because the snapshot then lacks that rule's content. The field is `action`
for security, decryption, QoS, and SD-WAN rules, `source` for authentication
rules, `service` for NAT rules, and `protection` for DoS protection rules.
Application override, policy-based forwarding, and network packet broker
rules have no such field, and the post security rules are left out because
web security rules were seen there without an `action`. Earlier versions printed this warning
for the markers.

An object of a folder or snippet listing that names a device (a `device`
key that is not `null`, empty, or `false`) belongs to one firewall and is
left out of every snapshot. `export` prints one warning per folder or
snippet and collection with the count (`N object(s) scoped to a device are
left out`) and never the object's name or the device. `import` still
checks a delete against such objects of the folder listings: a delete one of
them names fails the plan, and the problem line says `an object scoped to a
device` with the folder, the collection, and a count, never the object or
its device. No snapshot holds such an object, so the line says to change
it in the tenant first or keep the object.

The API refuses config requests for some folders the tenant lists. On the lab
tenant, `Colo Connect` refuses every collection but one, `Service Connections`
refuses security rules, profile groups, and HTTP header profiles, about half
of the collections know
the folder `Shared` only as `Prisma Access` (export asks them with that
name), and `qos-profiles` exists in two folders only. `export` prints a
warning with the server's answer, leaves those files out, and records them in
the manifest. When the snapshot in `--out` has a file for a collection that
the API refuses now, the export stops and keeps the snapshot, because a
passing failure looks the same. A folder you name
with `--folder` that has nothing to export is an error. A folder below a
named one that has nothing to export is skipped with a warning and recorded
in the manifest, as in an export of every folder. Any other failure
stops the export and leaves the previous snapshot as it was.

Exporting into a directory that already holds a snapshot follows these rules:

- The manifest, the folder directories listed in it, and the snippet
  directories listed in it (`snippets/<dir>`) are replaced, including any
  file you added inside those directories.
- Other entries inside `snippets/` are kept, like the other entries at the
  top. The export stops when such an entry has the name of a snippet
  directory it would write.
- Other entries at the top of the directory, such as `.git`, `.gitignore`, or
  your own notes, are kept.
- An empty `--out` directory is treated the same way: a file that appears in
  it while the export runs is kept, and the export stops if that file has a
  name the snapshot writes.
- An export of every folder removes the directory of a folder the tenant no
  longer lists and prints a warning that names it.
- An export with `--collection` does not narrow a snapshot either. If the
  snapshot holds a collection you did not name, the export stops before it
  requests any collection and names it.
- An export with `--folder` does not narrow a snapshot. If the directory holds
  folders that are neither named nor below a named folder, the export stops
  before it requests any collection and names them. Export to another
  directory, or name every folder the snapshot should keep. The same
  `--folder` again widens the snapshot when the tenant has a new folder below
  the named one, and so does `--folder` into a snapshot that an earlier
  version or `--no-children` wrote with the named folder alone.
- A folder of the snapshot that the tenant no longer lists is removed with a
  warning by an export with `--folder`, as by an export of every folder,
  provided every other folder of the snapshot is exported again. With
  `--no-children` the export stops in that case and names the folder,
  because a list of exact names cannot say that the folder was meant to go.
- An export without `--snippet` does not drop a snippet directory either.
  It stops when the snapshot holds a snippet the new export would not read
  (a custom snippet that was detached from the folders of a `--folder`
  export, for example), unless the tenant's snippets listing was read and no
  longer has it; then the directory is dropped with a warning that names the
  snippet.
- An export with `--snippet` does not narrow a snapshot either. It stops
  before it requests any collection when the directory holds a folder, a
  snippet an earlier `--snippet` named, or tenant-level config that the new
  export would not write, and names what it would remove. An export of the same or of more snippets
  replaces an earlier one.
- A directory that holds a snapshot of another tenant (a different `tsg_id`
  in its manifest) is not replaced, and neither is a directory that is not a
  snapshot.
- If `--out` is a symbolic link to a snapshot directory, the directory it
  points at is updated and the link stays.
- The directory keeps its permissions, so a snapshot directory that only you
  can read stays that way. While a re-export runs, the staging directory is
  readable by its owner only.
- The new snapshot is staged in a directory next to `--out`
  (`<out>.partial-<pid>`), so the directory that holds `--out` must be
  writable. If it is not, or if an entry with the staging name is in the way
  and cannot be removed, the export stops before it asks for a token.
- Missing parent directories of a new `--out` are created before the tenant
  is read and removed again when the export fails.
- An existing snapshot directory that its owner cannot write to (mode 555,
  for example) is refused before the tenant is read, because the new
  snapshot could not be moved into it.
- An existing `--out` stays the directory it is, also `--out .`: the staged
  entries are moved into it one by one, and it keeps its permissions. The
  entries of the previous snapshot are parked in `<out>.old-<pid>` during
  that step and removed after it. The old manifest leaves first and the new
  one arrives last, so the directory holds a `manifest.yaml` only while it
  holds a whole snapshot. A move that fails is undone and the previous
  snapshot stays as it was.
- An export that is killed leaves `<out>.partial-<pid>` behind with tenant
  config in it, and a later run does not remove it, so delete it by hand.
  The `.gitignore` of this repository covers `*.partial-*/` and
  `*.old-*/`.
- When a run was killed while the entries were moved, or a failed move
  could not be undone, `--out` holds no `manifest.yaml` and the entries of
  the previous snapshot that were moved away are in `<out>.old-<pid>`,
  where `<pid>` is the process id of that run. To restore it, first
  remove the entries of the new snapshot from `--out`, then move the old
  ones back, the entries below `snippets` and `tenant` one by one. A later export into the same `--out` looks for every directory
  `<out>.old-<digits>` next to `--out`, whichever run left it, and stops
  before it asks for a token while one of them holds entries. Its message
  names the directory and the entries that are in both places, says how
  to restore the snapshot, and names a
  leftover `<out>.partial-<digits>` directory when there is one. Nothing
  in such a directory is removed by a later run. An empty
  `<out>.old-<pid>` of the run's own process id is removed.
- When the new snapshot is in place and only the removal of
  `<out>.old-<pid>` fails, the export ends well with a warning that names
  the directory. Remove it by hand; the next export stops while it holds
  entries.

### Predefined content

An export leaves out what SCM ships with, because none of it can be written
through the API and it is the larger part of a tenant (on the lab tenant
1,563 of the 2,482 object copies in the folder files, and almost all of the
1,263 DLP objects). `--with-predefined` exports it as well, which is what
every version before this default did.

```
scmuggler export --tenant prod --out ./snapshots/prod
scmuggler export --tenant prod --out ./snapshots/prod-full --with-predefined
```

Left out by default:

- Every snippet that the tenant's snippet definitions mark as predefined or
  read-only (any `type` other than `custom`, and `predefined-snippet`). It is
  not read at all, which saves 128 list requests for each such snippet, and
  it has no directory.
- In the file of a folder, every object whose `snippet` field names such a
  snippet, or is `predefined` or `predefined-snippet` (the entries of the
  predefined catalogs).
- At the tenant level, every object that scmuggler never writes because the
  API marks it as predefined, default, read-only, or managed elsewhere:
  predefined DLP patterns and profiles, predefined posture checks, the
  compliance frameworks of Palo Alto Networks, Prisma SD-WAN objects with a
  default flag, the rules and the rule order of a default-rule policy set,
  the definitions of the locked snippets, and so on.

Kept in every export:

- The objects of a custom snippet, also the copies a folder lists of them.
- The snippet markers in the rulebases, also those of a predefined snippet,
  because a marker says where the rules of that snippet sit among the
  folder's own rules.
- Which snippets are attached to which folder (`attached_snippets` in the
  manifest and `snippets` in each folder definition), predefined ones
  included.
- Every folder definition, also those of the root and the other folders
  SCM comes with, because every other folder hangs from them.

The manifest records the mode (`predefined: left_out`) and the names of the
snippets that were left out (`predefined_snippets`). A scmuggler from before
this key refuses to read such a snapshot, because it would report every
predefined object of the other side of a `diff` as added or deleted.

An export without the flag never takes predefined content out of a snapshot
that holds it. When `--out` holds a snapshot that was written with
`--with-predefined` or by an earlier version, the export stops before the
tenant is read and says to pass `--with-predefined` or to export to another
directory. The other direction is allowed: an export with the flag replaces
a snapshot that was written without the content.

`--snippet` with the name of a predefined or read-only snippet is an error
that says to add `--with-predefined`.

An export limited with `--folder` or `--collection` reads the tenant's
snippets listing as well (one more request), because that listing says which
snippets are predefined.

### Secrets

An export keeps the secrets of folder and snippet objects in the form SCM
stores them, a string that starts with `-AQ==`. They sit in the collection
files like every other field.

On a lab tenant the API listed that form for the secrets of RADIUS, TACACS+,
and LDAP server profiles, BGP auth profiles, and the pre-shared key of an
IKE gateway, and it stored the form unchanged when a create or an update
sent it back. So a snapshot can restore them:

- `diff` of a snapshot against its tenant reports a changed secret as a
  modified object. The output shows `<secret>` and `<secret, changed>` in
  place of the values.
- `import` creates and updates objects that hold a secret and sends the
  stored form. The plan says how many operations do so. For a URL that is
  printed as `<secret>` because it can hold a credential (the URL of an
  external dynamic list), a `?` line names the host a create sends to, and
  an update names it when the URL changes. The line never shows the user
  name or password of the URL. When no host can be told apart from the user
  info (a backslash in front of the host, for example, which programs read
  in two ways) the line says so in place of a host.

Some fields are treated as secret although the API lists their value as
plain text: the header and parameter values and the URL format of an HTTP
server profile, the app settings of an agent profile, and a URL with a
credential in it. An export keeps such a text in a form of its own (`scmx1-`
and hex digits), `diff` compares it and shows `<secret>`, and `import` sends
the text back. On a lab tenant an HTTP server profile that was exported,
deleted, and imported again had the same header value.

Two more kinds of secret are in a snapshot and are not sent back by
`import`:

- The password hash of a local user. The listing shows asterisks, so the
  export reads each local user by id, which gives the hash. The API hashes
  whatever a write sends as the password, so a hash cannot be written
  back. `import` creates a local user the tenant lacks with a new random
  password, writes those passwords to a file in the current directory with
  mode 600 before it sends anything, and names the file. A user the tenant
  already has is left as it is.
- What the API lists at the secret fields of tenant-level products, such as
  the SNMP community string of a Prisma SD-WAN device ID profile. `diff`
  compares these values and prints `<secret>` in their place. `import`
  writes a tenant-level object that has a value at a secret field only
  with the values of the file of missing secrets (see
  [Missing secrets](#missing-secrets)).

Certificates are exported with their private keys. For each certificate the
export asks the API for the PEM form under a passphrase it makes up for that
run (the API gives a key only encrypted under a passphrase). A certificate
that has a key gets two more fields in `certificates.yaml`: `private_key`,
the encrypted key, and `passphrase`. `import` creates a missing certificate
with the API's certificate import, with the key when the snapshot holds it
and from the certificate alone when it does not. On a lab tenant a
certificate exported and imported this way was identical to the original
and gave its key out again.

- The two fields are no part of a comparison, because no listing holds them
  and the API encrypts a key anew for every export. An export into a
  directory that already holds the key of an unchanged certificate keeps
  it, so the file does not change from run to run.
- A certificate that differs is replaced in place by the same request, and
  what names it uses the new one. The plan lists each replaced certificate.
  When the tenant holds the old one with its private key and the snapshot
  has no key for the new one, the certificate is left as it is with a `?`
  line, because the key would not fit.
- A CA certificate is never replaced by another one without its private
  key. A tenant makes its own CA certificates (forward trust, forward
  untrust, the cookie CAs), each with a key that never leaves it, and the
  key of the other tenant's CA cannot be exported. The target keeps its own
  CA, with a `?` line, so decryption keeps working there, and whatever
  trusted the other tenant's CA has to trust this one. A certificate that
  comes with its key is replaced as before. To bring a CA of your own, give
  its key file when `import --apply` asks, or import it in SCM.
- When the API refuses the import of a key, it can leave the certificate
  behind without its key (seen with a passphrase that was too long). The
  report says that the outcome is not known. An import asks the tenant for
  the key of each certificate it has (one request each), so the next
  import adds the key to a certificate that lacks one the snapshot holds.
- The API gives out the key of a leaf certificate and never the key of a CA
  certificate (seen on a lab tenant with a CA that SCM generated itself),
  and a converted Panorama config holds a key only when it is under the
  default master key. So a snapshot can
  lack a key the certificate has, and the plan lists the certificates it
  creates without a key in a `note:` line.
- For those, give the key as a PEM file. An `import --apply` at a terminal
  asks, in plan order, for the path of the key file of
  each certificate that the snapshot uses with its key (decryption, TLS
  service profiles, GlobalProtect cookies, IKE gateways), and for the passphrase when
  the key is encrypted (1 to 31 characters, as the API takes it). An empty
  answer creates the certificate without a key. A path or passphrase that
  does not work is said and asked again. `--yes` skips the confirmation of
  the plan and not these questions. A run without a terminal, and an
  `--apply-plan`, ask nothing and create those certificates without a key;
  the plan says so in a `note:` line.

  The key file may hold other text around the key (a certificate, for
  example). On a lab tenant a CA created this way could sign afterwards,
  and one created without its key could not.
- An export goes on without the key of a certificate when the API refuses
  that one export, and prints one warning with the count.

What is not exported:

- A secret the API does not return. The pre-shared key of a Prisma SD-WAN
  IPsec profile is one: the lab tenant answered `null` for it in the
  listing, in the answer by id, and in the answer to the create that set
  it. `import` gives a profile it creates a new random key, which it
  writes to the passwords file (the file holds the key as text; the API
  takes it in base64), and leaves the key of a profile the tenant has. A
  listing that only flags a secret (`has_password`) is another.
- A value at a secret field of a folder or snippet object that the API
  shows as asterisks, or that is no text, which becomes
  `<secret not exported>`.
- The private key of a certificate whose key the API refuses to export.
  The export warns with the count, and the certificate itself is in
  `certificates.yaml`. When the snapshot in `--out` holds the key of the
  same certificate (the same name, place, and public certificate), a
  re-export keeps that key and its passphrase and says how many it kept.
- A URL with credentials in a tenant-level object (a resolver list, an
  SD-WAN liveness probe), which stays hidden, and the serial numbers a
  browser device group lists. The URI of an HTTPS log forwarding profile is
  a secret field and is kept.

The stored form is accepted by the API in place of the secret and holds an
unsalted SHA-1 of it, so a snapshot is as sensitive as the tenant's config.
Only the tenant that stored a secret takes its stored form back. Another
tenant keeps that text as the secret itself, or refuses it (seen between
two lab tenants), so an import into another tenant never sends it.

#### Missing secrets

A secret that an import cannot send as the snapshot holds it comes from the
file `missing-secrets.yaml` in the snapshot directory. That covers the
secrets another tenant stored and the secrets of a Panorama config under a
master key `convert` could not read. A dry run writes the file (mode 600)
with one line per secret and an empty value:

```
context-collectors/radius-server-profiles/corp-radius/server[s1].secret: ""
context-collectors/ike-gateways/branch-gw/authentication.pre_shared_key.key: ""
```

Each key is the folder (or `snippet <name>`), the collection, the object,
and the field. Write the secret between the quotes and run the import
again: the object is then created with it, and the plan shows `<secret>` in
its place and names the objects that get a secret from the file. An object
whose line is still empty is left out with a `?` line, and so is what names
it. The file also takes the path of each training
file of a DLP document type and of each file a Prisma Access Browser rule
uses (see
[Other tenant-level products](tenant-level.md#other-tenant-level-products)).
The file must be readable by you alone (`chmod 600`); an import refuses
one that others can read. With `--map-folder` a key holds the folder's new
name, as the plan shows it. The file is read on every import of that snapshot,
a later dry run adds the lines that are new and keeps the values, and a
re-export into the same directory leaves the file where it is. Treat it
like the snapshot. The password of a local user, the key of an SD-WAN IPsec
profile, and the private key of a certificate have their own ways (a new
password or key, or a prompt for the key file) and are not in this file.

A tenant-level object with a secret (an SD-WAN or log forwarding profile,
for example) uses the file too, for a secret the API lists masked or
encrypted. A secret it lists as text is sent back from the snapshot. A key
for such an object starts with `tenant <api>/`:

```
tenant sdwan/apnprofiles/branch-apn/password: ""
```

A new object is created once every one of its lines has a value.

A tenant never gives such a secret back, so an import cannot see whether an
object the tenant already has holds the value of the file. scmuggler
therefore keeps a record: `sent-secrets.yaml` (mode 600) next to
`missing-secrets.yaml`, with one line per tenant and place and a digest of
the value that was sent or noted last, and one line per tenant that ties its
digests to the credentials they were made with. The digest is keyed with the
tenant's client secret, so the file holds no secret and does not let anyone
test a guess of one without that client secret.

```
"1234567890 context-collectors/ike-gateways/branch-gw/authentication.pre_shared_key.key": 5f0c...
```

An object the tenant already has, and that differs in nothing else a write
sends, is updated for its secret only when all of this holds: the file gives
a value for every secret field the tenant's object holds (an update is a
write of the whole object, so it removes no secret this way), the record
holds a digest for one of those places, and the value in the file is no
longer the recorded one. So to correct a secret, change its line in
`missing-secrets.yaml` and run the import again: the plan has one update for
the object, a `?` line that says the update replaces a secret of the tenant
because the value differs from the recorded one, a `note:` line that counts
such updates, and never the value. After the apply the record holds the new
digest and the next run plans nothing. When the outcome of the write is not
known (a server error, or a run that was killed), the record says so, and the
next run sends the value the file has then. An object that differs in another
field is updated as always, with the values of the file, and those are
recorded once the update applied.

A place without a digest is never a reason to send. That is the case on the
first import with this version, after the record was deleted, and for an
object that was made by hand or by an earlier version. The secret of such an
object may have been set or changed in the product, and an older value from
the file must not replace it. The import then notes the value the file has
now in the record, sends nothing for it, and says so once in a `?` line. A
later change of that line in the file is sent. If the tenant's secret is
wrong at that point, set it in the product.

A dry run writes these noted values too, as it writes the template of
`missing-secrets.yaml`, and never records a value as sent. `--apply-plan`
records what the plan it sends carried. Only an operation that was applied
is recorded. When the record cannot be written (a snapshot directory that is
read-only), the import still succeeds with a warning.

When the tenant's client secret changed, the digests of the record can no
longer be checked. They then count as not recorded: nothing is sent because
of them, a `note:` line says that the record was started again, and the
values of the file are noted anew.

The record holds no secret, so a record that others can read is used as it
is, and the next write makes it private (mode 600). A record that group or
others can write, a link, and anything that is no regular file is not used:
the import prints a warning, sends no secret to an existing object for its
sake, and writes no record until the file is removed or fixed. A record
whose content is no list of digests stops the import; remove the file then.

Two tenants that are fed from one snapshot directory have their own lines.
An import of a converted snapshot only creates, so it sends no secret to an
object that exists. The password of a local user and the key of an SD-WAN
IPsec profile of the tenant are never replaced from the file. A secret that
no write of its collection carries is never a reason for an update or a
line in the plan.

A snapshot from an earlier version holds `<secret not exported>` in those
places and is read as before. A scmuggler from before this change refuses a
snapshot that holds secrets.

### Licensed products and --tenant-api

Before it reads the tenant-level products, an export (and a tenant side of
`diff` or `import`) reads the tenant's subscription
(`GET /subscription/v1/instances`) and keeps only the `app_id` of each
product instance. A product whose `app_id` it does not list is not asked:
its collections are recorded as not available, and the export prints one
warning that names it. The products matched to an `app_id` are AI Security
(`airs_api`, `airs_gw`), the ADNS resolver (`adnsr`), Prisma SD-WAN
(`cgx`), Device Security (`zingbox`), Enterprise DLP (`dlp`), log
forwarding (`logging_service`), and Prisma Access Browser (`seb`); every
other product is asked as before. When the subscription cannot be read,
every product is asked.

A product whose first listing answers HTTP 401 with a fresh token, which
the config API takes, is recorded as not available with a warning too: the
service account has no role for it, or the tenant does not have it.

`--tenant-api NAME` (repeatable, a directory name under `tenant/`) reads only
the named products, each whatever the subscription says, and the folder and
snippet definitions. The others are not in the snapshot, and an export into
a snapshot that holds one of them stops:

```
scmuggler export --tenant prod --out ./snapshots/prod --tenant-api dlp --tenant-api sdwan
scmuggler diff ./snapshots/prod tenant:prod --tenant-api dlp
scmuggler import --tenant lab --from ./snapshots/prod --tenant-api dlp
```

### Export single snippets

`--snippet NAME` (repeatable) exports the named snippets: every collection a
snippet holds (or the ones `--collection` names among them) and the
definition of each named snippet, which lets an import create the snippet in
a tenant that lacks it. Without `--folder` nothing else is exported: no
folder, no label, no folder definition, and no other tenant-level config.
The tenant is asked for its folders listing, its snippets listing, and the
collections of the named snippets, which is 128 list requests for each
snippet with the default collections.

```
scmuggler export --tenant prod --out ./snapshots/two-snippets --snippet branch-defaults --snippet guest-wifi
scmuggler export --tenant prod --out ./snapshots/branch --folder Branch --snippet branch-defaults
```

With `--folder`, the named folders are exported as before, with the
snippets that are attached to them or to a folder above them, and the named
snippets are added. The snippet definitions in such a snapshot are still
those of the named snippets alone.

A name that is no snippet of the tenant is an error that lists the tenant's
snippets, before any collection is requested. A predefined or read-only
snippet can be named and exported only together with `--with-predefined`
(see [Predefined content](#predefined-content)); `import` never writes into
one.
`--snippet` next to a `--collection` selection of which a snippet holds
nothing (`--collection remote-networks`) is an error before a connection is
made.

The manifest records the names under `snippet_filter`. A scmuggler from
before this flag refuses to read such a snapshot, because it would take the
few definitions in it for all the snippets of the tenant.

## diff

Compares two sides. Each side is a snapshot directory or `tenant:<name>`, a
tenant from the config file.

```
scmuggler diff ./snapshots/prod ./snapshots/lab
scmuggler diff ./snapshots/prod tenant:prod
scmuggler diff tenant:prod tenant:lab --folder "Public Cloud"
scmuggler diff ./snapshots/prod tenant:prod --folder Shared --folder All --no-children
scmuggler diff ./snapshots/prod tenant:prod --collection security-rules --collection profile-groups
scmuggler diff ./snapshots/prod tenant:lab --snippet branch-defaults
scmuggler diff tenant:prod tenant:lab --with-predefined
scmuggler diff tenant:prod tenant:lab --jobs 2
```

```
$ scmuggler diff ./snapshots/a ./snapshots/b
--- ./snapshots/a (tsg 1111111111)
+++ ./snapshots/b (tsg 2222222222)
A Shared/addresses/app-01
M Shared/addresses/web-01
  @@ -1,2 +1,2 @@
  -ip_netmask: 10.0.0.1/32
  +ip_netmask: 10.0.0.10/32
   name: web-01
D Shared/addresses/db-01
3 difference(s)
```

With `--collection` (repeatable) only the named collections are compared, and
a tenant side reads no other. The tenant-level AI Security config is then
left out, unless the names cover the whole default set (`--collection
default`). A named collection that neither side holds gets a `?` line, and so
does a named collection that exists in one folder only when that folder is
not among the compared ones (`--collection bgp-routing --folder Branch`), so
a comparison of nothing does not read as `no differences`. Without
`--collection`, a tenant side reads the collections that the snapshot on the
other side holds and the tenant-level config, so a snapshot from an older
version is compared for what it has. `--jobs` works as for `export`.

`diff` reports a changed secret as a modified object and prints `<secret>`
and `<secret, changed>` in place of the values. Against a snapshot from an
earlier version, which holds `<secret not exported>` where a password or key
is, secrets are not compared, so two objects that differ only in a secret
compare as equal. The same holds for the stored secrets of two different
tenants: each tenant stores a secret in a form of its own, so the two forms
differ also when the secrets are equal, and `diff` says on stderr that it
did not compare them.

What the server adds on its own to an object that was written without it is
no difference either, as `import` plans nothing for it: `ipv6: false` of an
IPsec tunnel or an IKE gateway, the IKE version `ikev2-preferred` of a
gateway, the two forward trust objects of decryption settings when they are
empty, and `override: true` of an object that a folder above also defines.
A pair that differs elsewhere is an `M` line, and its body shows these lines
as the two sides hold them. What an object overrides (`override_loc`,
`override_type`) is compared, and so is what the API lists and a request
cannot carry, such as an empty list.

`A` is an object only the second side has, `D` one only the first side has,
and `M` one that differs, followed by a unified diff of its YAML. By default
`diff` prints only those lines, the `~` lines, and `O` lines, and a last line
that counts them, such as `3 difference(s)`, and the `?` and `=` lines it left
out, with `(-v lists them)`. `-v` prints every line, and its last line is
the one of before. A `?` line that is left out still counts for the exit
status. When the sides are the same, the last line is `no differences`.

```bash
scmuggler diff ./snapshot tenant:lab
scmuggler diff -v ./snapshot tenant:lab
```

A tenant side is read from the API with the same requests and the same
canonical form as an export. It is held in memory and no file is written.
Without `--folder` it reads every folder of the tenant. The one exception is a
snapshot on the other side that was exported with `--folder`: then only the
folders that snapshot holds are read, and a note on stderr says so. When that
snapshot was exported with `--folder` and without `--no-children`, its
manifest says so (`filter_children`), and the tenant side also reads the
folders below the named ones: a folder the tenant added below an exported
folder is then reported as `folder X is only in tenant:...` with its objects
as `A` lines, where it was not compared before. The config
file is read only when a side names a tenant, so two snapshot directories can
be compared on a machine that has no config. A directory whose name starts
with `tenant:` can be given as `./tenant:x`.

`--folder` (repeatable) limits the comparison to the named folders and the
folders below them, with the names as the snapshot manifests or the tenant
record them. Which folders are below a named one comes from the folder tree
of a tenant side and from the folder definitions of a snapshot side
(`tenant/setup/folders.yaml`, which a snapshot holds when it was exported
without `--folder`, `--snippet`, or a narrow `--collection` list). A tenant
side reads the named folders, the folders below them in its own tree, and
the folders a snapshot on the other side has below them. When neither side
has a tree, as with two snapshots that were exported with `--folder`, a note
on stderr says so and only the named folders are compared; name the others
with `--folder` too. A folder below that one side lacks gets the line it
gets in a diff of every folder. With two tenant sides, a folder that is
below the named one in one tenant and somewhere else in the other is not
compared, and a note on stderr names it. Folder definitions whose parents
form a loop make `diff --folder` fail. `--no-children`, accepted only
together with `--folder`, compares the named folders alone.

`--snippet NAME` (repeatable) limits the comparison to the named snippets:
their objects, their rules, and their definitions. A tenant side then reads
those snippets and no folder. Folders are compared only when `--folder`
names them too, and then the snippets that follow those folders are compared
as well. Nothing else of the tenant level is compared, and what the
selection leaves out gets no line. With `--collection`, only the named
collections are compared inside the snippets, and the definitions are left
out unless the names cover the default set. A named snippet that neither
side holds gets a `?` line, so a comparison of nothing does not read as
`no differences`.

A snapshot that was exported with `--snippet` and without `--folder` sets
the same scope by itself: a `diff` of it against a tenant or another
snapshot compares the snippets it names and nothing else, and a tenant side
reads only those. A snippet that the tenant side looked for and does not
have is a real difference, so its objects and its definition are printed as
added or deleted. A note on stderr names the scope, also in a diff of
two directories, where the exit status stays 0 when the named snippets
match whatever else the other side holds.

What SCM ships with ([Predefined content](#predefined-content)) is compared
only when both sides hold it. A tenant side is read as the snapshot on the
other side was written: without that content when the snapshot left it out,
and in full when the snapshot holds it. Two tenant sides are compared
without it. `--with-predefined` reads every tenant side in full, so
`diff tenant:prod tenant:lab --with-predefined` also compares the predefined
snippets and the locked tenant-level objects of the two tenants. When one
side left the content out and the other holds it, it is taken out of the
comparison on both sides and the report gets one line, such as

```
? predefined content: ./snapshots/prod leaves out what SCM ships with, so the 2 object(s) of predefined snippets in folders, 1 predefined snippet(s), and 2 locked tenant-level object(s) that ./snapshots/prod-full holds are not compared (export with --with-predefined to compare them)
```

No predefined object is ever printed as added or deleted because one side
left it out, and a difference in the tenant's own config is printed as
always. An object that one side holds as its own and the other side left
out as locked (a lock flag that differs between the tenants, or a snippet
that is custom on one side and read-only on the other) is not compared
either, and gets a `?` line of its own, such as

```
? snippet branch: ./snapshots/prod holds it as a custom snippet, and ./snapshots/lab leaves it out as a predefined or read-only snippet, so its objects and their copies in folders are not compared
```

`diff` never compares data that one side does not have. Each such case gives
one line that starts with `?` and names the side without the data, and its
objects are not shown as added or deleted:

- a collection the API refused for a folder (`unavailable` in the manifest)
- a folder the API refused entirely (`skipped_folders`)
- a folder that an export with `--folder` left out
- a snippet that an export with `--snippet` did not name
- what SCM ships with, when one side left it out (one line for all of it,
  and one line for each object or snippet that is locked on one side only)
- a folder missing from a snapshot written before folder discovery, which
  holds only `Shared`
- a collection file missing from a snapshot whose manifest has no
  `collections` list (an older version wrote it)
- rule order, when a snapshot was written before rule order was kept
- the rules of every snippet, when a snapshot was written before snippet
  rules were exported
- everything of every snippet, when an older snapshot was made with a
  `--collection` list without a rulebase and so holds no snippet data
  (`? snippets`)
- one snippet, when one side holds it and the other side's export skipped it
  or did not read it, although its tenant has it
- the collections of the snippets that a snapshot from an older version does
  not hold. Such a snapshot holds only the rules of its snippets, and the
  more than a hundred other collections get one `? snippets` line together
- the folder, snippet, and label definitions, when one side does not hold
  them (`? tenant setup`)
- a collection that exists in one folder only, when `import --map-folder`
  gave that folder another name and either side holds an object of it

When only `?` lines were printed, the last line says that there are no
differences in what was compared and gives the count of `?` lines. A folder
that only one of two full exports lists is a real difference: `diff` prints
`folder <name> is only in <side>` and then its objects.

For the two security rule collections `diff` also compares order. A rule that
moved is reported as `O <folder>/<collection>: order changed`, followed by a
unified diff of the rule names from top to bottom. A rule that was only added
or deleted is not an order change, but its line shows where it sits:

```
A Shared/security-rules/new [position 1 of 3, at the top]
D Shared/security-rules/old [was position 3 of 3, after deny]
```

The objects of a snippet are compared like the objects of a folder, and its
rules like a rulebase, order included. Their lines start with
`snippet <name>/<collection>`, for example `snippet office365/decryption-rules`
or `snippet branch-defaults/tags/guest`. A collection that only one side's
snippet files hold gets one line (`? snippets/<collection>`, or
`? snippet rules/<rulebase>` for a rulebase) and is not compared. A snippet
that one tenant has and the other does not is a real difference when both
sides hold the snippet definitions: its objects are printed as added or
deleted, next to the line for its definition. With `--folder`, only the
snippets that are attached to one of the named folders or have a marker in
one of their rule listings are compared. A snippet that is attached to a
folder above and has no marker is left out then, because a manifest does not
record which folder is above which.

The definitions are compared when no `--folder` is given. Their lines read
`tenant setup/folders/<name>`, `tenant setup/snippets/<name>`, and
`tenant setup/labels/<name>`. A folder that only one tenant has therefore
gives a line for its definition and the lines for its objects.

A rule can have the name of a snippet marker in the same rulebase. `diff`
tells the two apart when both sides record their snippets. Against a snapshot
from before snippet rules were exported it fails for that file and says that
the object is a duplicate.

An object without a `name` is matched by its whole content. A changed one is
therefore shown as a delete and an add, each followed by the object's content,
and `diff` prints a warning on stderr with the count of such objects.

`diff` fails, and prints nothing on stdout, when a file cannot be read or
parsed, when a folder in a manifest has no directory, or when a collection the
manifest lists has no file. A damaged snapshot is never shown as a list of
deletes.

## import

Makes a tenant match a snapshot. Without `--apply` it is a dry run: it reads
the tenant with list requests, prints the plan, and changes nothing.

```
scmuggler import --tenant lab --from ./snapshots/prod
scmuggler import --tenant lab --from ./snapshots/prod --map-folder "Prod FW=Lab FW"
scmuggler import --tenant lab --from ./snapshots/prod --apply
scmuggler import --tenant lab --from ./snapshots/prod --apply --yes
scmuggler import --tenant lab --from ./snapshots/prod --collection tags --collection addresses
scmuggler import --tenant lab --from ./snapshots/prod --snippet branch-defaults
scmuggler import --tenant lab --from ./snapshots/prod --with-predefined
scmuggler import --tenant lab --from ./pano-east --override-inherited
scmuggler import --tenant lab --from ./pano-east --use-inherited
scmuggler import --tenant lab --from ./snapshots/prod --jobs 2
scmuggler import --tenant lab --from ./snapshots/prod --plan-out ./prod.plan.json
scmuggler import --tenant lab --apply-plan ./prod.plan.json
scmuggler import --tenant lab --apply-plan ./prod.plan.json --yes
```

Without `-v` the plan is short: the operations under their folder, one line
each, then the `?` notes that may need a look, and a count of the notes that
need none.

```
$ scmuggler import --tenant lab --from ./snapshots/prod
import ./snapshots/prod (tsg 1111111111) into tenant:lab (tsg 2222222222)

Planned: 1 to create, 1 to update, 1 to move, 1 to delete

  Shared
    update  addresses/db
      @@ -1,3 +1,3 @@
       folder: Shared
      -ip_netmask: 10.0.0.2/32
      +ip_netmask: 10.0.0.9/32
       name: db
    create  addresses/web
    move    security-rules/a: after b
    delete  addresses/old

plan: 1 to create, 1 to update, 1 to move, 1 to delete
```

The short plan holds every operation. It leaves out the body of each create,
and it shows the operations of a folder together, in the order they are sent
within that folder. An update keeps its diff, because it changes an object
the tenant has. Notes with the same reason are one entry with a count and
every place, and so are notes that differ only in the name of their own
object (the entry then shows `<name>` in its place). A note with a diff shows
its first line. Two kinds of note are only counted: objects the tenant already
has with the same content, and data of the tenant that the snapshot does not
hold. A note about something of the snapshot that was not written is always
shown.

When a plan has such notes, the notes are under headings. The writes that are
held back until a secret is given, or because they name something the plan
leaves out, come first, each with its place. Notes of no special kind follow
under "Other notes". Collections that the tenant does not have or did not
list come last; more than three of one product or folder are a count there,
and `-v` lists each one. A collection in which the snapshot holds objects is
always named, with the number of objects that are therefore not written:

```text
Notes worth a look (9):
  Held back: a secret is missing, or the write names something this plan leaves out (2):
    ? Shared/ike-gateways/gw: it holds a secret that the snapshot does not have in a form that can be sent, so a write would be incomplete; not planned (create or change it by hand)
    ? Shared/ipsec-tunnels/t: its `auto_key.ike_gateway.name` names `gw`, which this plan does not create (it holds a secret the snapshot does not have in a form that can be sent); the API refuses a write that names an object the tenant does not have, so this create is not planned either

  Other notes (1):
    ? Shared/certificates/GP_Log_Certificate: a write request cannot carry this object (the object holds no certificate in PEM form); not planned

  Not in the tenant or not listed by it, so not compared (6):
    ? 6 times: not available in tenant:lab (the API did not list it), not compared
        at tenant iot (5 collections), tenant compliance/definitions
        (-v lists every collection)
```

The last line of the plan counts every note, also the ones the short form
folds or only counts.

### What an import reads

An import reads the tenant with list requests before it plans. It reads the
folders the snapshot holds and, for the reference check of a delete, the
folders below them and the snippets attached to them. Of the tenant-level
APIs it reads the ones the snapshot holds and the setup API (folders,
snippets, labels); a product the snapshot holds nothing of has nothing to
compare, and its listing is not read.

An import of a [converted snapshot](#convert) only creates, so it reads
less: the snapshot's own folders without the folders below them, and of each
snippet only the rules, which say whether a converted rule is already there.
On one tenant this took a dry run from about eight minutes to under one.

### Saved plans

A dry run with `--plan-out <FILE>` also writes its plan to a file, and
`import --tenant <name> --apply-plan <FILE>` sends that plan: the same
operations with the same bodies, in the same order, so what was reviewed is
what is sent. The tenant is not read again, which saves the time of the
read (minutes on a large tenant). `--apply-plan` prints the plan and asks
for a `y` like `--apply`, or takes `--yes`, and it takes none of the flags
that shape a plan (`--from`, `--collection`, `--snippet`, `--map-folder`,
and the like).

Because the tenant is not read again, a change made there after the plan was
made is not seen. A write that no longer fits (a name that is now taken, an
object that is gone or is now referenced) is refused by the API and stops
the run, and an update overwrites a change made to that object in between.
For that reason a plan is refused when it is more than 24 hours old, and
when it was made for another tenant (by `tsg_id`). Make the plan and apply
it close together.

The file holds the planned config and the ids the tenant gave its objects.
It holds every secret the planned writes carry (stored secrets, private
keys with their passphrases, plain texts of secret fields, and new
passwords), so treat it like the snapshot. It is written with mode 600. The rules of the planner are not run again for a
saved plan, so the file is signed: scmuggler writes a signature
(HMAC-SHA256) made with a key it derives from the tenant's client secret,
and `--apply-plan` accepts a file only when that signature fits. A file that
was edited, cut off, written for a tenant with other credentials, or made by
hand is refused, and so is one from another scmuggler version. If the client
secret is rotated between the dry run and the apply, make the plan again.
A file that is a symbolic link, or that group or others can write, is
refused too, and so is a file in a directory that group or others can write
(unless the directory has the sticky bit, as `/tmp` has): whoever can write
the directory could bring back a plan that was sent. Keep plan files in a
directory only you can write. A dry run with `--plan-out` removes a plan file an earlier run
left at that path before it reads the tenant, so a run that fails leaves no
older plan behind; a file at that path that is no plan file is not touched,
and the command stops. A name that ends in `.sent` is refused for `--plan-out`,
because `--apply-plan` never reads such a file.

A plan is sent once. After the confirmation and before the first request,
`--apply-plan` moves the file to `<FILE>.sent`, so running the same command
again finds no plan, and a file whose name ends in `.sent` is refused. This
also holds for a run that stops part way: make a new plan for what is left.
A copy of the plan file that was made before the send is not known to be
sent, because nothing outside the file records it; it is accepted until the
plan is 24 hours old, so do not copy plan files. Keep a plan file as private as the tenant's
config: it holds that config, and its signature lets someone who has the
file test guesses of the client secret offline.

`scmuggler -v import --tenant lab --from ./snapshots/prod` prints the full
plan: every operation in the order it is sent, each create with its body, and
every `?` note with its details. Read it before an apply whose creates you
have not seen.

```
$ scmuggler -v import --tenant lab --from ./snapshots/prod
import ./snapshots/prod (tsg 1111111111) into tenant:lab (tsg 2222222222)
update Shared/addresses/db
  @@ -1,3 +1,3 @@
   folder: Shared
  -ip_netmask: 10.0.0.2/32
  +ip_netmask: 10.0.0.9/32
   name: db
create Shared/addresses/web
  +folder: Shared
  +ip_netmask: 10.0.0.1/32
  +name: web
move   Shared/security-rules/a: after b
delete Shared/addresses/old
plan: 1 to create, 1 to update, 1 to move, 1 to delete
```

The plan lists creates and updates first, ordered so that an object comes
after the objects it refers to. The moves that put each rulebase in the
snapshot's order follow, and the deletes come last, each after the deletes of
the objects that refer to it.

Rules are moved in the security, decryption, authentication, application
override, and QoS rulebases. The API has no working move request for NAT,
policy-based forwarding, DoS protection, SD-WAN, and network packet broker
rules (see [Limitations](limitations.md)), so `import` plans no move there. A new rule in one
of these rulebases lands below the other rules of its folder, and `import`
sends the creates of a folder in the snapshot's order. An empty rulebase is
therefore filled in the right order. When existing rules are in another order, or a new rule belongs above an
existing one, the rules that are in the way are deleted and created again
in the snapshot's order: the rules from the top of the folder down to the
first one that is out of place stay, and each later rule is deleted right
before it is created. The plan shows these as deletes and creates and
counts them in a `note:` line. An import of a converted Panorama config
never deletes a rule for this, and where the order cannot be reached this
way the plan prints a `?` line for that folder and rulebase and leaves the
order as it is. When the tenant already matches, the plan is the
line `nothing to do: the tenant matches the snapshot`.

A folder or a snippet that the snapshot holds and the tenant lacks is
created first, and the objects in it follow. Their rules are created in the
snapshot's order and need no move. An object of a snippet has the label
`snippet <name>/<collection>/<object>`, and its body carries `snippet` where
a folder object has `folder`. [Folder and snippet definitions](collections.md#folder-and-snippet-definitions) says what
`import` does with the definitions and what it never does.

A rule that moves from the pre to the post rulebase of its folder, or back, is
deleted and then created and moved, because the API refuses a rule under a
name that the other rulebase still holds. The delete is sent right before the
create, and the plan prints a `?` line for the rule, because the tenant is
without it between the two requests. If the create fails, the closing report
says that the rule is missing, and the next run creates it. When the create
names an object the tenant will not have, so that the tenant may refuse it,
neither request is planned. With `--collection` naming only one of the two
rulebases, the rule is left where it is with a `?` line.

An object that is an address on one side and an address group of the same
name on the other is left alone with a `?` line, in a folder and in a snippet:
the API refuses the create while the old object exists, and the old object
cannot be deleted while something names it, so that swap has to be made by
hand. When the object that stays still names something the plan would delete,
the plan fails, and the error says which object to delete by hand.

When a plan attaches a snippet to a folder that has rules, the place of the
snippet's marker among them is not known in advance. The plan then prints a
`?` line for that rulebase, and a second import arranges the rules.

For a [converted snapshot](#convert), an object that the tenant already
lists in the target folder under the same name, defined in a folder above or
in a snippet, is not created again. With the same content as the converted
one (compared as a write sends it, without `folder`, `snippet`, and the
override keys), one `?` line per folder and collection counts such objects
and names the first three. With other content the create would override the
tenant's object, so it is not planned either and gets its own `?` line;
`--override-inherited` plans those creates as before. An object whose name
the tenant lists in the other collection of a pair that shares names (an
address against an address group) is never created, flag or not. Rules,
entries the server names, and objects with a value at a
secret field on either side are not looked at this way. A settings object
(a collection with one object per folder, such as `service-settings`) is
looked at like a named object: when the tenant already lists one in the
folder from a folder above or a snippet, the converted one is not created,
so the folder keeps inheriting its settings, and `--override-inherited`
creates it when its content differs. The whole object is compared, so a
converted settings object that sets fewer fields than the inherited one
counts as other content. When the tenant lists more than one settings
object from above, the converted one has the same content only when all of
them have it, and the line names one of a predefined or read-only snippet
first. The plan has one `?` line per such settings object that names where
the tenant's object comes from and, for other content, shows the converted
settings against the tenant's. For a folder the
plan creates, the listing of the nearest folder above it that the tenant
has is used, and only when the tenant has that folder below the parent the
conversion gives it. A converted object that names an object of the same
content resolves to the tenant's object, which is the same. A converted
object that names, through a reference field, a tag, or a `$` variable, an
object a folder above holds with other content, or as the other collection
of the pair, would use the tenant's object in place of the converted one,
so it is not created either and gets a `?` line of its own; so is what
names that object in turn. With `--override-inherited` the object of other
content and its referrers are created; a name the pair's other collection
holds stays held back. With `--use-inherited` (not together with
`--override-inherited`) the object of other content is not created, and
what names it is created and names the tenant's object as the tenant has it;
use it when the tenant's copy is the one to keep, such as a snippet that is
newer than the Panorama config. A name the pair's other collection holds
stays held back here too. When the tenant object comes from a predefined or
read-only snippet, the line says that its content can change with content
updates.

A line that starts with `?` names something the plan leaves out and says why.
A difference that only shows in the copy of an object that a lower folder
inherits, a rule order that the planned moves do not change, and a rule that
a snapshot from an older scmuggler version holds in both rulebase files each
get such a line,
and the last line then counts them.

`--map-folder FROM=TO` (repeatable) imports a folder of the snapshot into a
tenant folder with another name. Without it, folders are matched by name. A
collection that exists in one folder only (`agent-profiles` in `Mobile
Users`, for example) is not carried to a folder with another name. When the
snapshot or the tenant holds an object of it in a renamed folder, the plan
prints a `?` line for that collection and plans nothing for it. Mapping
`Shared` to `Prisma Access`, the name the folder listing shows for it, is no
rename, and the collections of `Shared` are planned as usual.

The target of a `--map-folder` is the tenant's own folder. `import` never
creates it and never changes its description, its labels, or the snippets
attached to it. When its definition differs from the one of the snapshot's
folder, the plan prints one `?` line and leaves it as it is. A child folder
of the mapped folder that the tenant lacks is still created, below the
target, and the plan prints that create.

`--folder NAME` (repeatable) imports only that folder of the snapshot and
every folder below it, and `--no-children` only the named folders:

```
scmuggler import --tenant lab --from ./snapshots/prod --folder "Branch Offices"
scmuggler import --tenant lab --from ./snapshots/prod --folder "Branch Offices" --no-children
```

The result is what an import of `export --folder` gives. The plan covers
the objects and rules of those folders. It holds nothing of the tenant
level (labels, snippet and folder definitions, the product APIs), it
creates no folder (a folder the tenant lacks gets a `?` line), and it writes
into no snippet. The tenant is read for those folders and the folders below
them. When the plan deletes something, a `?` line names each folder above
that was not read and whose own collections can name objects below it (an
auto VPN cluster under `All`, for example), because those references were
not checked. Which folder is below which comes from the snapshot's folder
definitions; a snapshot without them (one that was itself exported with
`--folder`) gives the named folders alone, with a note on stderr. A name the
snapshot does not hold is an error before the tenant is read. The names are
the snapshot's own, so a `--map-folder` that renames one of them applies
afterwards. `--folder` does not go together with `--snippet`, and a snapshot
that `convert` wrote is refused: convert the device groups you want with
`convert --device-group`.

The body under a `create` or `update` line is the body of the request. Most
collections carry the folder in that body. For the ones that send it as a
query parameter or not at all, the body has no `folder` line and the
operation line ends with `(folder sent in the query)` or `(the request names
no folder)`.

Two service connections can name each other as backup. No order of their
creates or deletes satisfies both references, so the plan keeps them in the
usual order and prints a `?` line that names the pair. The tenant may refuse
the first request, and then the backup has to be set by hand.

Two virtual routers can name each other through the next hop of a static
route, and the API refuses the create of a router that names one the tenant
does not have yet. The plan breaks such a loop in two steps. It creates one
router without those routes and says so on the line, creates the other, and
then completes the first with an update:

```text
create Branch/virtual-routers/a (without routing_table.ip.static_route.nexthop.next_vr entries that name b; completed below)
create Branch/virtual-routers/b
update Branch/virtual-routers/a (adds the routing_table.ip.static_route.nexthop.next_vr entries that name b)
```

A `?` line names the loop. The same is done for logical routers. When both
routers are deleted, the plan first updates one of them to a form without
those routes, because the API refuses the delete of a router that another
one names. A loop of any other kind, such as two address groups that contain
each other, fails the plan.

An interface with a variable name stands for a port or unit in its
`default_value`, and the API takes each value once along a folder's line.
When the tenant's listing of the target folder already holds an interface
with that value under another name, the create is not planned, and a `?`
line names the tenant's interface, its folder, and the value. The API
refuses an object that names an interface the tenant does not have, so a
zone, a router, a tunnel, or a subinterface that names the new interface is
not planned either, and neither is a rule that names such a zone. Each gets
a `?` line that names what it depends on. An object whose name for the
interface still resolves in the tenant stays in the plan. Use the tenant's
name in the snapshot, or rename the tenant's interface, and run the import
again. For a folder the plan creates, the listing of the folder above it is
checked.
When the same plan deletes the interface that holds the value, that delete
is sent right before the create, and a `?` line says that the tenant is
without either if the create fails.

A `note:` line below the `?` lines says what a request holds besides the
body the plan prints: a create in Prisma SD-WAN also carries the family's
other attributes as `null`, and an update of an agentless application sends
one key under the name the request has for it. Such a line leaves nothing
out of the plan.

`--collection NAME` (repeatable) plans operations only for the named
collections. The tenant is still read for every collection the snapshot
holds, and for every collection whose objects can name something the plan
may delete, because the delete check needs them. A snapshot that holds
`tags` therefore makes the import read every collection of the tenant, also
when the snapshot itself is small or old, because any object can carry a
tag. `--jobs N` works as for `export`.

Two kinds of object are never written. An object whose snapshot copy holds
a secret that cannot be sent (`<secret not exported>` in a snapshot from an
earlier version or for a secret the API lists in a form it does not take
back) gets a `?` line for a create or an update, because scmuggler does not
send that text as a value. A local user is the exception for a create: it
gets a new password (see [Secrets](#secrets)). What names an object that is
not written is left out of the plan too, each with its own `?` line that
names the object, because the API refuses a write that names an object the
tenant does not have and an apply would stop there. A rule that names a
zone the tenant lacks is the exception: the API was seen to take it, so it
stays in the plan with a note. When rules are left out, a `note:` line names
them, because the rules below them are still created: check the rulebase
before you push. An object whose secret the snapshot holds in a form
that can be sent (the stored form, a plain text an export or a conversion
kept, a private key with its passphrase) is written with it. Create or
change the others by hand. A delete of one is planned like any other. A
value typed into a secret field of a snapshot file is never sent unless it
is in one of those forms and the snapshot is one that holds secrets. A certificate is created with its private key when the
snapshot holds the key (see [Secrets](#secrets)), and one that differs is
replaced under its name while other objects keep naming it.

About half of the collections know the folder `Shared` only under the name
`Prisma Access`, and return that name in their objects. A snapshot holds
`Shared` for them like for every other collection, and `import` sends
`Prisma Access` in the body of a create or update there, which the plan
shows as `folder: Prisma Access`. This was checked on the lab tenant with a
log forwarding profile; the other collections of that kind are taken to
behave the same.

The scope of an import comes from the snapshot. A snapshot of every folder
makes the import read every folder of the tenant. For a snapshot exported
with `--folder`, the import reads those folders and the folders below them,
so that a delete of an object a child folder still uses is refused. Such an
import does not read the snippet definitions, so it writes into no snippet
and creates no folder.

`--snippet NAME` (repeatable) plans operations only for the named snippets
of the snapshot: their objects, their rules, and their definitions. It
takes one snippet out of a snapshot of everything, and a snapshot that was
exported with `--snippet` alone is imported in that scope without the flag.
A custom snippet the tenant lacks is created from the snapshot's definition
and then filled. No folder, no label, and no other snippet is created or
changed, and no snippet is attached to or detached from a folder; attach a
new snippet in SCM, or with an import of the folder definitions. A
predefined or read-only snippet gets a `?` line for its differences and no
operation.

Such an import reads the tenant's snippets listing, the named snippets, and
the folders the named snippets are attached to in the tenant with every
folder below those, because an object there can name an object of the
snippet and the delete check needs it. It reads no other snippet. When the
plan deletes something and another snippet is attached to one of those
folders, a `?` line names the snippets whose references were not checked;
the API refuses a delete of an object that is still named. A name the
snapshot does not hold is an error before a connection is made. With
`--collection`, operations are planned for the named collections inside the
named snippets, and a snippet definition is written only when the names
cover the default set. `--map-folder` has no effect on what is planned for
a snippet.

The tenant is read as the snapshot was written. For a snapshot without
[predefined content](#predefined-content) the predefined and read-only
snippets of the tenant are not read, and nothing SCM ships with is compared,
planned, or noted. The folder listings of the tenant are still read in
full, so an own object that names an object of a predefined snippet (an
address, a tag, a zone) resolves as before, and an interface of a predefined
snippet still counts for the check of taken ports. The rules of the
predefined snippets are not read either, so when the plan deletes
something, the import reads the rule collections of the predefined snippets
attached to the tenant's folders (ten list requests for each) and makes the
plan again with those rules as referrers: a delete that one of them names is
refused, as with `--with-predefined`. An object that is locked in one tenant
and not in the other (a flag someone set or cleared, or a snippet that is
custom in the snapshot's tenant and read-only in the target) is neither
created, changed, nor deleted, and gets a `?` line. `--with-predefined`
reads the tenant in full; the plan then has one `?` line that says the
snapshot holds no predefined content, and still no operation for any of it.
A snapshot that holds predefined content is always imported against a
tenant read in full, as before.

`--apply` prints the same plan, asks `Apply these N operation(s) to
tenant:<name> (tsg <id>)? [y/N]`, and sends the operations after a `y` or
`yes`. The question is asked only when stdin, stdout, and stderr are all a
terminal. Anywhere else `--apply` needs `--yes`, which sends the plan without
asking. `--yes` without `--apply` is a usage error.

[Import safety](import-safety.md) describes what the plan leaves out and how an
apply ends.

## convert

Converts a Panorama config into a snapshot directory, so that `diff` and
`import` can compare it with a tenant and plan its import. It reads the XML
file Panorama exports (a running or candidate config) and contacts no
tenant.

```bash
scmuggler convert --from panorama-running.xml --out ./pano-snapshot
scmuggler diff ./pano-snapshot tenant:prod
scmuggler import --tenant prod --from ./pano-snapshot
```

`shared` becomes the folder `All`, the root of the tenant's folders, which
the SCM UI calls Global. Every firewall folder sees what `All` holds, as
every device group sees `shared`. Each device group becomes a folder of its
own name below the folder of its parent device group. A device group without
a parent goes below `ngfw-shared`, the folder the UI calls All Firewalls.
`convert` defines neither `All` nor `ngfw-shared`; every tenant has them.
`--map-device-group` gives one device group another folder name, and
`--device-group-prefix` puts a text in front of the names of all the others:

```bash
scmuggler convert --from panorama-running.xml --out ./pano-snapshot --map-device-group DG-EAST=East --device-group-prefix pano-
```

`--device-group NAME` (repeatable) converts part of the config, so device
groups can be migrated one at a time. It takes the Panorama name of a device
group, before any mapping or prefix. The named device group is converted
with every device group below it, and with what it inherits from: the device
groups above it and `shared`. The other device groups are left out, and so
are the template stacks and templates that only they reference:

```bash
scmuggler convert --from panorama-running.xml --out ./pano-east --device-group DG-EAST
```

A device group above a selected one is converted for what the selected
folders see of it. The template objects that only the firewalls assigned
directly to such a device group get are left out, because those firewalls
are not selected: the group gets no `-firewalls` folder ("Templates"
below), and a `note:` line counts the objects and says to name the device
group with `--device-group` to convert them.

The folder list says what each folder is, and a `note:` line names the
folders that are converted only because a selected device group is below
them. An import of the result creates their objects and rules too:

```text
folders:
  All (from shared, above a selected device group)
  DG-BRANCH (from device group DG-BRANCH, above a selected device group)
  DG-STORE (from device group DG-STORE, selected)
```

`--device-group-only`, which needs `--device-group`, leaves the content of
`shared` and of the device groups above the selected ones out. Their folders
are kept, without objects, so the selected folders have a place, and the
selected folders list no copies of what was left out:

```bash
scmuggler convert --from panorama-running.xml --out ./pano-east --device-group DG-EAST --device-group-only
```

`--shared-needed`, which needs `--device-group` and cannot be given with
`--device-group-only`, keeps the folders of `shared` and of the device groups
above the selected ones with their rules, because those rules apply to the
selected firewalls in Panorama, and of the objects they define themselves
only the ones that something kept names: the objects, rules, and template
config of the selected folders, the kept rules, and, in turn, what those
objects name through their reference fields, tags, and `$` variable names.
Names that no reference field holds are followed too: the antivirus profile
of a profile group, the data objects of a data filtering profile, the lists
of a DNS security profile and the exception list of an anti-spyware profile,
and the categories of a URL category of type Category Match. A kept dynamic
address group keeps the tags its filter names and every address and address
group of the folders above that carries one of them; a filter that cannot be
read gets a `warning:` line, and nothing more is kept for it. The filters of
dynamic user groups and the match expressions of HIP profiles are followed
to the HIP objects and tags of the folders above, and a `note:` line says
that what they name otherwise may be missing. Template config of the device
groups above, their settings objects, and the log match lists of `shared`,
which act by themselves as rules do, are kept whole. The custom threat
signatures of the folders above are kept whole when a kept object uses a
security profile of their kind, because profiles use them by severity and
not by name, and a `note:` line says so. Two selected device groups that use one object
of `shared` get it once, in the shared folder.

```bash
scmuggler convert --from panorama-running.xml --out ./pano-east --device-group DG-EAST --shared-needed
```

The folder list shows such a folder as `above a selected device group,
needed objects only`, a `note:` line per folder counts the objects kept and
left out, and `--verbose` lists the names left out per collection.

A rule or other object of a selected device group can name an object that
only `shared` or a device group above defines. Each such name is listed on a
`needed:` line with the collection it is in, and the tenant must have it in
that folder or above it before the import. A name that is no device group is
an error that lists the device groups, and nothing is written.

Rules in `All` also apply to Prisma Access, which a Panorama for firewalls
never covered. When `shared` holds rules, `convert` says so in its output.
Three flags move things:

```bash
scmuggler convert --from panorama-running.xml --out ./pano-snapshot --shared-folder ngfw-shared
scmuggler convert --from panorama-running.xml --out ./pano-snapshot --device-group-parent "Branch Firewalls"
scmuggler convert --from panorama-running.xml --out ./pano-snapshot --shared-folder "Branch Shared" --shared-parent ngfw-shared
```

- `--shared-folder` names another folder for `shared`. `ngfw-shared` keeps
  the shared objects and rules on firewalls only. With any folder but `All`,
  the device groups go below that folder.
- `--device-group-parent` names the tenant folder the top device groups go
  below. It must exist in the tenant, and it must be the shared folder or a
  folder below it, or the device-group folders do not see the shared objects.
- `--shared-parent` makes the snapshot define the shared folder below that
  parent, so an import creates it. It cannot be used with `All`, which has
  no parent.

The folder of `--map-device-group` can be a path, `A/B/C`: the device
group's folder is `C`, defined below `B`. Without `--create-parents` the
snapshot defines only `C`, and `A` and `B` must exist in the tenant. With
`--create-parents` it also defines `B` below `A` and `A` below the folder
the top device groups go below, unless `A` is `All`, the shared folder, or
that folder, which it never defines:

```bash
scmuggler convert --from panorama-running.xml --out ./pano-east --device-group DG-EAST --map-device-group DG-EAST=Cloud/east --create-parents --shared-needed
```

A path has at most four elements, each a valid folder name, none empty and
none twice. Only its first element may be `All`, the shared folder, or the
device-group parent, and no element above the last may be another folder
every tenant has or a folder the conversion makes (in any letter case),
with or without `--create-parents`, because the device group's folder would
then see that folder's config. A device group below another one takes a path only when
its next-to-last element is the folder of that device group. The folder
still sees what `shared` and the device groups above it define, as without
a path, so with `--shared-folder` set to another folder than `All` the path
must lie below that folder in the tenant, and a `note:` line says so. In
the example the shared rules go to `All`; `--shared-folder Cloud` keeps
them in `Cloud`, which then holds what `shared` defines. `--create-parents`
without a path in any `--map-device-group` value is an error. An import
creates the parents before the device group's folder and fails its plan
when the tenant has one of them below another parent.

The snapshot defines every device-group folder in `tenant/setup/folders.yaml`,
so an import creates the ones the tenant lacks. A lab tenant accepted folders
down to the fourth level below `ngfw-shared` and refused a fifth, so
`convert` prints a warning when a folder would sit deeper.
A folder name must match `^[a-zA-Z\d\-_\. ]+$` and have at most 64
characters, the limits of the SCM API; a device group whose name does not
fit needs `--map-device-group`. A device group whose folder would have the
name of a folder every tenant has (`All`, `Shared`, `Prisma Access`,
`Mobile Users Container`, `Mobile Users`, `Mobile Users Explicit Proxy`,
`Remote Networks`, `Service Connections`, `Colo Connect`, `ngfw-shared`, in
any letter case) is refused, because an import would write its rules into
that folder; map it to another name, or to that name on purpose with
`--map-device-group`, which prints a warning. An import fails its plan when
the tenant has a folder of a converted name below another parent than the
conversion gives it. A non-empty `--out` is replaced only when its
manifest says it is a converted snapshot (`converted_from` and the marker
described below), so an export is never overwritten.

Everything in the config that has an SCM collection is converted. From
`shared` and each device group: tags (with their colors), addresses, address
groups, services, service groups, application groups, application filters,
custom applications, schedules, regions, dynamic user groups, HIP objects and
profiles, external dynamic lists, custom URL categories, custom spyware and
vulnerability signatures, data objects, the anti-spyware, vulnerability, file
blocking, WildFire analysis, antivirus, URL filtering, decryption, DoS
protection, data filtering, and SD-WAN profiles, profile groups, log
forwarding profiles, syslog and HTTP server profiles and the log match lists,
the application tags of a device group, and the security, NAT, decryption,
policy-based forwarding, application override, QoS, SD-WAN, DoS protection,
authentication, and network packet broker rules of the pre and post
rulebases in their order.

From the template stacks (and templates) a device group references with
`reference-templates`, its folder gets the interfaces (ethernet, aggregate,
layer 2 and layer 3 subinterfaces, VLAN, loopback, and tunnel), zones, DHCP
servers and relays, interface management, zone protection, LLDP, and QoS
profiles, DNS proxies, IKE and IPsec crypto profiles, IKE gateways, IPsec
and GRE tunnels, virtual and logical routers, the routing profiles and
filters of the advanced routing engine, the server profiles, certificates,
certificate profiles, TLS service profiles, OCSP responders, SCEP profiles,
authentication profiles and sequences, local users and groups, the decryption
settings, the variables, and the device settings (services, general,
management interface, login banner, update schedule, service routes,
session, timeouts, TCP, and content inspection), each of which becomes one
settings object of the folder. A stack's own config wins over its templates,
and a template listed earlier wins over a later one, field by field. When a
device group references several stacks, the first one wins an object, and an
object the others give with other content is listed. A stack that chooses
another branch of a choice than its template (DHCP instead of a static
address, layer 3 instead of layer 2, another next hop) replaces the
template's branch. Objects of one name in two virtual systems, or in a
virtual system and the template's shared area, are not mixed: the virtual
system's wins and the conflict is listed. What a folder above already holds
with the same content is not defined again.

In Panorama a firewall gets only its own stack, while an SCM folder sees
everything the folders above it define. So an object that a parent device
group's stack gives stays in the parent's folder only when every device
group below it that has template config gets the same object. Any other
object goes to the folders below the parent that have no template config
of their own (and the parent's own firewalls do not get it). When there is
no such folder, the conversion adds a folder `<parent folder>-firewalls`
below the parent's folder for the firewalls assigned directly to that
device group and puts those objects there, so nothing is dropped; the
folder list on stderr shows it with that explanation, and the snapshot
defines it so an import creates it. Move those firewalls into it in SCM.
`--verbose` prints one `placed:` line per device group with the count.

A subinterface exists in SCM only in a folder that lists its parent
interface, and its name is the parent's name and the tag
(`$ethernet1_1.102` below `$ethernet1_1`). When the rule above leaves a
subinterface in a parent's folder and moves its ethernet interface down, the
conversion moves the subinterface to the folders that define the ethernet
interface, and with it the zones, routers, and other template objects that
name it. A second `placed:` line names those objects and the folders they
went to. A subinterface whose parent interface is nowhere in the config is
not converted. An object also follows the variables it names: when a
variable sits only in folders below, the interface or router that names it
goes there too, and so does an object whose line does not define what it
names at a reference field of the registry (an interface and its management
profile, a zone and its protection profile, an IKE gateway and its crypto
profile). A subinterface is named by its tag, also when the number
behind the dot of its PAN-OS name is another one.

A rule is never moved. A rule that names a zone which moved down stays where
it is, and a `needed:` line names the rule's folder and says that the
conversion defines the zone only in folders below it. A rule that names any
other object that moved out of its folder's line gets a `needed:` line too. A lab tenant created
such rules without a refusal.

An ethernet, aggregate, loopback, tunnel, or VLAN interface gets the name
`$` and its PAN-OS name (`$tunnel.1`), which it keeps as `default_value`,
because an SCM folder names these interfaces through a variable. A character
a variable name cannot hold becomes `_`, so `ethernet1/1` is `$ethernet1_1`.
A subinterface is named after its parent (`$ethernet1_2.10`). Every zone,
router, tunnel, and rule that names the interface uses the new name. A lab
tenant refused an ethernet interface under its PAN-OS name and stores its own
this way, and it accepted an aggregate interface and subinterfaces under
names of the same rule. An antivirus profile becomes a
WildFire and antivirus profile of its name (its decoder actions have no SCM
field; when a WildFire analysis profile of the same name exists, the two
become one profile and the WildFire profile wins a field both set), and a profile group that names only an antivirus profile names that
one. The DNS policies (`botnet-domains`) of an anti-spyware profile become a
DNS security profile of its name, which the profile groups that name the
anti-spyware profile get as their DNS security profile. Each folder's file
also holds copies of what the folders above it define, as a tenant's
listing does (except in a post rulebase). A secret, such as a pre-shared key
or a RADIUS secret, and a private key are carried when they are under
Panorama's default master key (see [Secrets and private keys of a Panorama
config](#secrets-and-private-keys-of-a-panorama-config)); a password hash
and a value under another master key become `<secret not exported>`.

Stderr gets the folders, the count of what each folder got, the zones and
interfaces that converted rules name and the conversion does not define in
the rule's folder or above it (`needed:` lines; the tenant must have them),
and one line that counts what was not converted. `--verbose` lists each of
those parts and fields with the reason:

```bash
scmuggler convert --from panorama-running.xml --out ./pano-snapshot --verbose
```

### Leave objects out, and see what nothing uses

`--exclude` (repeatable) leaves one object out of the conversion:
`<collection>/<name>` in every folder that holds it, or
`<folder>/<collection>/<name>` in one converted folder. The name is the one
in the Panorama config, and a settings object goes by `settings`. A value
that matches no object is an error, so a typing mistake is not missed.

```bash
scmuggler convert --from panorama-running.xml --out ./pano-east --exclude security-rules/old-test-rule
scmuggler convert --from panorama-running.xml --out ./pano-east --exclude DG-EAST/service-settings/settings --exclude addresses/legacy-host
```

A value is read as `<collection>/<name>` first; when that matches nothing
and its first part is a converted folder, it is read as
`<folder>/<collection>/<name>`. The folder is the converted folder's name,
after `--map-device-group` and `--device-group-prefix`. An antivirus and a
WildFire analysis profile of one name are one object, under
`wildfire-anti-virus-profiles`.

The output lists what was left out (`excluded:`), and warns where leaving
something out changes what the rest does:

- A rule that is left out gets a `warning:` with its action: it is not in
  the converted policy, and what it matched falls to the rules below it.
- When a converted object still names an excluded one, a `warning:` names
  both. An import creates the object that names it only when the tenant has
  an object of that name in that folder or above it, and it then uses the
  tenant's object, whatever that holds.
- When the name now resolves to another object of the conversion (a device
  group's object was left out and `shared` has one of that name with other
  content), the `warning:` names that object.
- A dynamic address group whose filter names a tag gets a `warning:` when
  the tag, or an address that carries it, is left out.

Two more lines help decide what to leave out:

- `unused:` counts the objects that nothing in use names, and `--verbose`
  lists them by folder and collection. In use is a converted rule, other
  config (an interface, a zone, a settings object), and whatever they name;
  an object that only unused objects name is unused too. It covers the
  kinds that do something only when they are named (addresses, groups,
  services, tags, profiles, profile groups, server profiles, and the like).
  A name is followed through reference fields, tags, the tags of a dynamic
  address group's filter, the HIP objects and tags in the expressions of
  dynamic user groups and HIP profiles, and variables. A few fields are not
  followed, and a rule that was not converted names nothing, so check an
  object before you leave it out.
- `certificates:` lists the certificates of each folder and whether a
  converted object names them through a field the conversion follows. A
  certificate carries its private key when the key is under Panorama's
  default master key. For any other, an import at a terminal asks for the
  key file when something uses the key.

Most of them have no SCM equivalent: Panorama's own settings, administrators
and their password hashes, log collectors, plugins, license authorization
codes, device assignments, reports, the default intrazone and interzone
rules, the virtual system imports of a template, a template no device group
references, and fields such as `group-tag` of a security rule. A rule whose
`target` holds anything but an empty `devices`, an empty `tags`, and
`negate no`, or that has two targets, is not converted at all (see the
refusals below). An anti-spyware or vulnerability rule with the action `default`
becomes a rule without an `action`, which is how the API stores the default
action. A value that is not in the SCM spec's list of
values for its field (a banner color SCM lacks, for example) is left out and
listed.

Some entries are not converted at all, because the SCM version would match
more traffic or enforce less than the Panorama one, and each is named on
stderr: a security rule whose rule type is `intrazone` or `interzone` (an
SCM rule has no rule type, so it would match as a universal rule), a
security rule that names single security profiles instead of a profile group
(an SCM rule names only a profile group), and an external dynamic list whose
URL holds a user name or password or a query or fragment parameter named
like a credential (by the rule of [Tenant-level config](tenant-level.md);
the line names the parameter and never its value, and says `a query
parameter without a name` for a part without `=`). A rule of any rulebase
is not converted when a field the conversion maps holds something it cannot
read (`disabled Yes`, text in a member list, an empty member list such as
`<destination/>` or `<from><zone/></from>`, an `any` choice with content),
with a line that names the field; an empty `tag` or `profile-setting/group`
is fine. A security rule without one of `from`, `to`, `source`,
`destination`, `service`, and `application` is not converted either, and
neither is a rule that holds a child that the conversion does not map and that can
change what the rule matches or does: a device target with any content but
an empty `devices`, an empty `tags`, and `negate no`, a second target,
`negate-source` or
`negate-destination` set to `yes` in a policy-based forwarding or DoS
protection rule, a match field other than `any` in a QoS rule (SCM keeps no
QoS match fields), and `hip-profiles`, `source-imsi`, or a SaaS list other
than `any` in a security rule. A child whose every value is `no` or empty
(a negation set to `no`, `icmp-unreachable no`, `option` with
`disable-server-response-inspection no`; a list member is a name and never
counts as such a value, also when it is `no`), a child whose members are
all `any`, `group-tag`, `description`, an empty `profile-setting/group`,
`dscp-tos` set to `any` (the rule gets no `dscp_tos`), and a target that
names no firewall do not stop a rule. A second rule of a name a
rulebase already holds is not converted, so two rules are never merged into
one. The values a template stack gives a variable for single firewalls are
not converted (one line per stack with the count and up to five variable
names; the firewalls, whose names are serial numbers, are never printed),
so the folder holds the stack's own value. A rule action `drop`, `reset-client`,
`reset-server`, or `reset-both` converts as it is, because the SCM spec has
these actions for security rules. A variable that a folder above already
defines with the same type and value is not defined again; one with another
value is kept and reported.

`convert` refuses a file larger than 128 MiB, a device-group tree deeper than
the four levels Panorama allows, a `--shared-parent` that is no valid
folder name, the shared folder itself, or one of the converted folders, and
a `--device-group-parent` that is no valid folder name or the folder of a
device group. A device-group folder name that starts or ends with a space is
refused, also when `--map-device-group` gives it.

The snapshot records `converted_from: panorama` in its manifest, next to a
`tenant` entry named `Converted_From_Panorama`. A converted snapshot holds
only what it converted, so `diff` does not compare what only the tenant holds
and prints one `?` line per folder and collection with a count instead.
An object only the converted side holds, while the tenant lists an object of
that name in the folder (or, for a folder the tenant lacks, in the nearest
folder above it that the tenant has) from a folder above or a snippet, gets
a line of its own in place of its `A` or `D` line:

```text
= East/addresses/web: already provided by folder `All` with the same content
~ East/addresses/db: folder `All` has this object with other content, and creating it here would override it
```

A rule of a pre rulebase counts too, when the tenant already evaluates a
rule of its name above the folder's own rules: a rule of a snippet attached
to its folder or to a folder above (at the snippet's marker), or a rule of a
folder above. Because skipping a rule moves it there, a rule counts only
when every rule above it in its folder is provided the same way too, with
the same content and in the same order (all by one snippet, or all by
folders above, in the order the tenant lists them); otherwise it is planned
as before. When a snippet and a folder above both hold a rule of the name,
the one the tenant lists first counts. A rule whose text is the same but
that names an object the tenant provides with other content is not
provided: it is handled like any write that names such an object. A rule
of the name with other content always gets its own note with the tenant's
rule, whatever is above it. A post rule is never provided: a snippet's rules sit in the pre
rulebase, and a post rule of a folder above is evaluated below the folder's
own post rules. Keys the server gives a rule on its own (`policy_type`,
`log_end`, and `log_setting` of a security rule, for example) do not count
as other content, neither for `=` nor in the diff under a `~` line. A rule
of a snippet the tenant side did not read is not looked for. A rule with
other content is not created unless `--override-inherited` is given, and the
plan note says that its policy is then not in the tenant; whether the API
takes a rule under a name that a snippet or a folder above holds was not
tried.

A `=` line is no difference, and the last line counts it (`no differences
in what was compared; 1 provided by a folder above`). A `~` line is a
difference and is followed by the converted objects that name it (`named
by ...`), which an import holds back too, and by the unified diff of the two
objects; it also names a tenant object of the other collection of a pair
that shares names, which the import never creates over. The folder a tenant
side reads above a folder it lacks serves only this lookup and gets no line.
`import` of a converted snapshot only creates: it plans creates of the
converted objects and folders and moves of the rules it creates. An object
the tenant already has under a converted name, with other content, gets one
`?` line and is left as it is, and a rule the tenant already has is never
moved (its place gets one `?` line when it is out of the converted order).
It never deletes, never updates a folder definition or any other
tenant-level object, and never touches AI Security config, labels, or
snippets. When the tenant already has a device group's folder below another
parent than the conversion gives it, the plan fails and nothing is sent,
because the objects there could not see the objects of the folders above.

The manifest needs both `converted_from` and the marker entry; one without
the other makes the snapshot fail to load. The marker is no valid API name,
so scmuggler from roadmap item 16 on (the version that added tenant-level
config) refuses to read a converted snapshot unless it knows the marker, and
an older scmuggler cannot plan deletes from it. Versions from before item 16
ignore the `tenant` key and would read it; do not use them with a converted
snapshot.

### Secrets and private keys of a Panorama config

A Panorama config holds each secret (pre-shared keys, RADIUS and TACACS+
secrets, passwords of server profiles) and each private key encrypted under
its master key. `convert` reads the values that are under the default master
key, checks each against the checksum the config carries, and writes them
into the snapshot: a secret as plain text in a form of its own, and a
private key as a PEM key with its certificate. An import then creates those
objects with their secrets and those certificates with their keys. `diff`
and the import plan show `<secret>` in their place.

Such a snapshot is as sensitive as the Panorama config. The report counts
what was read and what was not. A value under another master key stays the
placeholder, the object that holds it is not created by an import, and a
certificate goes without its key (an import at a terminal asks for the key
file). A password hash of a local user or administrator is never read.

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `diff` | No differences | Differences, or a `?` line (something was not compared) | `diff` failed, or a usage error |
| `import` (dry run) | A plan was printed, empty or not | The plan could not be computed, or another error | Usage error |
| `import --apply` | Every operation was applied, or there was nothing to do | Not confirmed, an operation failed, or another error | Usage error |
| `probe` | Every endpoint answered | An endpoint failed, or another error | Usage error |
| `tenants`, `check`, `folders`, `export`, `convert` | Success | Error | Usage error |

When the reader of a pipe stops early (`scmuggler diff a b | head -1`), the
exit status of `diff` is still 0 or 1. `tenants`, `check`, and `folders` do
not handle a closed pipe: the process ends with a Rust panic message on
stderr and exit status 101 (seen with `scmuggler tenants | true`). Errors go to stderr as `Error: ...`
with a `Caused by:` list.
