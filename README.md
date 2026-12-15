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

scmuggler smuggles Palo Alto Strata Cloud Manager (SCM) configs across tenant
borders. It exports a tenant's config to a directory of YAML files, compares two
snapshots or live tenants, and imports a snapshot into another tenant. Next to
the folder config it handles the tenant-level AI Security (Prisma AIRS)
profiles and custom topics, and the config of five more products: Enterprise
DLP, Device Security (IoT), Strata Logging Service log forwarding, custom
posture checks, and custom roles (see "Other tenant-level products"). Nine
more products are built from their API specs alone, because no tenant was
available that answers them (see "Products built from the specs alone").

```
scmuggler folders --tenant prod                                # list the folders
scmuggler export --tenant prod --out ./snapshots/prod          # every folder
scmuggler diff ./snapshots/prod ./snapshots/lab                # two snapshots
scmuggler diff ./snapshots/prod tenant:prod                    # snapshot against the live tenant
scmuggler import --tenant lab --from ./snapshots/prod          # print the plan, change nothing
scmuggler import --tenant lab --from ./snapshots/prod --apply  # print the plan, ask, then write
```

## Status

scmuggler is at version 0.1.0 and in early development. It handles 157 kinds
of config (see "Collections" below), among them every rulebase of the config
API, the device settings, the Prisma Access deployment, the mobile agent
config, and variables. It reads them for folders and for snippets, and it
also handles the folder tree, the snippet definitions, and the labels (see
"Folder and snippet definitions"). Devices are not handled. The table says how
far each command has been tested.

### Coverage

What scmuggler reads and writes, and how far each part was checked against
a real tenant (one lab tenant). "Spec only" means built from the published
API specs and tested without a tenant.

| Area | Export and diff | Import | Checked live |
|---|---|---|---|
| Folder config of the SCM config API (objects, security profiles, network, identity, device settings, Prisma Access deployment, mobile agent; 157 collections) | Yes | Yes, except nine collections that are never written | Read and write |
| Rulebases (security, decryption, authentication, application override, QoS, NAT, PBF, DoS protection, SD-WAN, packet broker) | Yes, with order | Yes; moves where the API has a move request | Read and write, except SD-WAN and packet broker rules |
| Snippets, variables, labels, folder tree | Yes | Yes; folders, snippets, and labels are never deleted | Read and write |
| AI Security (Prisma AIRS) topics and profiles | Yes | Yes | Read and write |
| Enterprise DLP | Yes | In part (uploads are never sent) | Read; a data pattern and a peripheral written |
| Device Security (IoT) | Yes | Yes, except custom attributes | Read; a group and a site written |
| Log forwarding profiles | Yes | Yes, except profiles that hold a secret | Read only |
| Posture checks | Yes | Custom checks | Read and write |
| IAM custom roles | Yes | Create and update, never delete | Read and write |
| Prisma SD-WAN: 55 tenant-scoped families and the rules of policy sets with their order | Yes | Yes | Read; zones, contexts, labels, policy sets, and rules written |
| Advanced DNS Security resolver | Yes | Yes | Read only |
| Compliance frameworks | Yes | Custom frameworks | Read only |
| Secure Agentless Access, ZTNA Connector, Prisma Access Browser, TLS Protect Cloud, AIRS model security, AIRS red teaming | Yes | In part | No: spec only |
| Panorama conversion (`convert`) | Converts a Panorama XML to a snapshot | Creates only | Converted and planned; see the table below |

Not covered: devices and config of a single device, device onboarding,
pushes, IAM service accounts and access policies, and Prisma SD-WAN config
below a site or a device.

| Command | Tested against a real tenant | Notes |
|---|---|---|
| `tenants`, `check`, `probe`, `folders` | Yes, read-only, one lab tenant | |
| `export` | Yes, read-only | Two exports in a row give byte-identical files |
| `diff` | Yes, read-only | Snapshot against tenant and tenant against itself |
| `import` (dry run) | Yes, read-only | Sends list requests only |
| `import --apply` | Yes, on test objects in one lab tenant, in every area of the config API | Creates, updates, moves, and deletes were applied and removed again. See the list below for what was not tried |
| `convert` | Needs no tenant | Two Panorama configs were converted, and `diff` and an import dry run of each ran against the lab tenant before the template conversion was added. Nothing converted has been applied to a tenant |
| Other tenant-level products | Yes, in part | Enterprise DLP, Device Security, log forwarding, posture checks, and custom roles are built from the API specs. On 2026-12-15 a data pattern, a peripheral, a Device Security group and site, a posture check, and a custom role were created and removed again in the lab tenant through `import --apply`. Updates, log forwarding, data profiles, endpoint policies, subnets, and segments were never written to a tenant |
| Products built from the specs alone | In part, read-only | Secure Agentless Access, the ZTNA Connector, AIRS model security and red teaming, Prisma Access Browser, and TLS Protect Cloud were never seen to answer. The lab tenant refused one list request to each. Every shape and every write of them is from the specs and was tested without a tenant. The ADNS resolver and the compliance frameworks answered the lab tenant on 2026-12-15 in a read-only export: the resolver listed one read-only profile and one predefined connection source and refused its security policy rules, and the compliance listing held 27 frameworks of Palo Alto Networks and no custom one. No write was sent to either. Prisma SD-WAN answered the lab tenant on 2026-12-15: an export read 53 of its 55 families, and a network context, a security zone, a network policy set, and a service label were created, updated, and removed again through `import --apply`. Its other writes, the policy rules among them, were never sent to a tenant |

`import --apply` ran against the lab tenant on 2026-12-06 with objects named
`scmuggler-test-*`: tags, addresses, an address group, a service, a service
group, and pre security rules in one leaf folder, with moves to the top and
after another rule, and an AI Security topic and profile. Every plan applied
as printed, the diffs afterwards were clean apart from defaults the server
adds, and the tenant was restored.

A second round on the same day covered 26 of the collections added since: a
region, a schedule, an application filter and group, an external dynamic
list, a custom URL category, HIP object and profile, a dynamic user group, a
log forwarding profile, ten kinds of security profile, a data object, a
decryption exclusion, a profile group that names the profiles, and a security
rule that names the group and the other objects. They were created, each
updated with one PUT, and deleted again, and a diff against the snapshot taken
before showed no difference at the end. Three create requests were refused
along the way for a reason in the request (see "Limitations"), and each time
the import stopped there and the next run planned what was left.

A third round on 2026-12-07 covered the other rulebases. Three pre rules and
one post rule were created in each of the decryption, authentication,
application override, QoS, NAT, policy-based forwarding, and DoS protection
rulebases of the test folder, with a tag and an address they refer to (30
creates and 16 moves in one plan). The rules were then reordered (four moves,
one in each rulebase that has a move request, and three `?` lines for the
ones that have none), one rule of each rulebase was updated, and everything
was deleted again (30 deletes). Every plan applied as printed, and a diff
against the snapshot taken before showed no difference at the end. SD-WAN and
network packet broker rules could not be created on the lab tenant, because
the profiles they need could not be created there, so they were only read.

A fourth round on 2026-12-07 covered the settings, deployment, and mobile
agent collections, and there the lab tenant was only read, with one
exception: a custom spyware signature was created, updated, and deleted in
the test folder, and a custom vulnerability signature was created and
deleted. Every other write to these collections followed the API spec
and was tested against a fake API only until the seventh round below (see
"Settings and other shapes" under "Collections").

These parts of `import --apply` were not tried against a real tenant:

- a service connection that names a backup connection (the lab tenant refused
  every value that was tried for it), an update of an agent profile, and
  writes to auto VPN clusters and to ten of the thirteen device settings
- an update of `bgp-routing` that empties a route list that holds entries
  (the request leaves the list out, and the plan says so with a `?` line)
- the HTTP 409 answer to a delete of a referenced object inside a plan. A
  direct delete of a tag that an address carried was refused with HTTP 409,
  as the API spec says, and `import` refuses to plan such a delete
- writes to local users and their groups, to the server profiles that hold a
  secret, to interfaces other than a tunnel interface, and to routers
- writes of SD-WAN and network packet broker rules
- an unknown outcome in the middle of a plan (an HTTP 5xx or a lost
  connection after a write was sent), which was tested against a fake API
  only. A plan that stopped at a request the API refused was seen, with its
  report of what was applied and what was not sent
- a profile that names DLP data profiles, and a tenant without AI Security
- a label on a snippet, a folder below one of the Prisma Access folders, and
  a rule of a snippet in a rulebase other than the security rules

A fifth round on 2026-12-13 covered snippets, folders, labels, and
variables. A test snippet with a tag, an address, a variable, and two rules, a test label, and a test folder with the label and the snippet attached and with a variable, an address that uses the variable, and security, NAT, and decryption rules were created in one plan of 14 operations. A second plan updated the tag and the folder, moved a rule of the folder above the snippet's marker, and reordered the snippet's rules (4 operations). A third moved a rule to right below the marker, and a fourth detached the snippet and deleted the objects again (12 operations). Every plan applied as printed, and the diffs against the tenant were clean. The folder, the snippet, and the label were then deleted by hand, because `import` never deletes these, and a diff against the snapshot taken before showed no difference.

A sixth round on 2026-12-14 was a search for bugs. Tests now generate the
variants of every rulebase and of the objects rules refer to (each action and
option, each reference to a local, an inherited, and a snippet object, hostile
text, every order of three rules) and run them through export, diff, and
import against a model of the API. A subset ran on the lab tenant: 64 objects
and 50 rules of the security, decryption, authentication, application
override, QoS, NAT, policy-based forwarding, and DoS protection rulebases
were created, changed, reordered, and deleted, among them rules in the post
rulebase of the security rules, a rule that changes its rulebase, and
descriptions with text that YAML could misread. Five bugs were found and
fixed (see "Limitations" for what remains), and a diff against the snapshot
taken before showed no difference at the end.

A seventh round on 2026-12-14 sent every kind of write that had only run
against a fake API. Test objects were created, updated, and deleted in the
folder that holds the Prisma Access config (objects, profiles, and rules of
four rulebases), among the network and identity collections (crypto
profiles, an IPsec tunnel, a zone, a tunnel interface, certificate and TLS
service profiles, authentication profiles, a sequence, and a rule), under
`Service Connections` (two service connections, a group, traffic steering
rules, an internal DNS server), under `Remote Networks` (a remote network
and a site), under `Mobile Users` (forwarding profiles and their parts, a
tunnel profile, an agent profile, an authentication setting), and in a test
folder (two device settings, route lists, an authentication portal). An AI
Security topic and profile went through the same steps again. Four settings
objects that the tenant already had (`bgp-routing`, `auto-vpn-settings`,
`mobile-agent-global-settings`, and the service settings of one folder) were
each changed in one field and restored, and the answer of the API afterwards
was byte for byte the one saved before. Four bugs were found and fixed (see
"Limitations" for what remains). At the end a diff against the snapshot
taken before showed no difference, and a new export held no test object.
Nothing was pushed, so what such a change does once it is pushed was not
seen.

A Cloud NGFW for AWS or Azure that Strata Cloud Manager manages sits in an
SCM folder and is configured through the same API endpoints as an NGFW
folder, so scmuggler covers it with the collections it already has. This
was checked against the API spec only: no tenant with a Cloud NGFW was
available, so it never ran against one.

Try a new kind of change on a test object first.

Everything was verified on one lab tenant on Linux. macOS and Windows were not
tried.

## Install

scmuggler is built from source with Cargo. You need a Rust toolchain and a C
compiler, because the TLS library's cryptography (aws-lc-rs) is compiled from
C. It was built and tested with Rust 1.100 on Linux; the oldest Rust version
that works was not determined.

```
cargo build --release          # the binary is target/release/scmuggler
cargo install --path .         # or install it, by default into ~/.cargo/bin
```

## Setup

1. Create a service account for each tenant and assign it a role, as
   described at <https://pan.dev/scm/docs/service-accounts/>. Record the
   client secret when it is shown, because it cannot be read again. Which
   role is the smallest one that works was not determined.
2. Copy `config.example.toml` to `~/.config/scmuggler/config.toml`, or to
   `$XDG_CONFIG_HOME/scmuggler/config.toml` when that variable holds an
   absolute path. Fill in each tenant's TSG ID and client ID:

   ```toml
   [tenants.prod]
   tsg_id = "1234567890"
   client_id = "svc-scmuggler@1234567890.iam.panserviceaccount.com"
   client_secret_env = "SCMUGGLER_PROD_SECRET"
   ```

   The same location is used on every operating system. To use another file,
   pass `-c <FILE>` or `--config <FILE>` to any command.

   A tenant may also have `region = "americas"` (or `europe`, `de`, `uk`, and
   so on): the region the tenant was set up in. The ZTNA Connector API and
   the compliance framework API want it in the `x-panw-region` header, and
   scmuggler cannot learn it anywhere else. Without it those two products
   are not asked and are recorded as not available, with a warning.
3. Put each client secret into the environment variable that
   `client_secret_env` names. Secrets never go into the config file or this
   repository.
4. Check the credentials with `scmuggler check --tenant prod`.

The config file is read with a small TOML parser. It accepts
`[tenants.<name>]` tables, quoted string values, and comments. Arrays, inline
tables, multi-line strings, floats, and dates are errors anywhere in the file,
also under a key scmuggler does not use. An error names the file, the line,
and the column, and never quotes the file.

## Commands

`scmuggler --help` lists the commands, a command's own help (`scmuggler export
--help`, for example) shows its flags, and `scmuggler --version` prints the
version. `-v` traces the HTTP requests of any command (see "Tracing
requests"). Every command
except `tenants`, `convert`, and a `diff` of two directories contacts the
tenant, and only `import --apply` changes anything there.

### tenants

Lists the tenant names in the config file. It makes no network request.

```
$ scmuggler tenants
lab
prod
$ scmuggler --config ./other.toml tenants
```

### check

Requests an OAuth2 token for a tenant and prints how long it is valid.

```
$ scmuggler check --tenant prod
tenant prod (tsg 1234567890): token ok, valid for 899s
```

### probe

Sends one small read request to the folders endpoint and to each collection
endpoint. For each one it prints the request, the top-level shape of the
response with its `limit`, `offset`, and `total` numbers, and the field names
with their types. A failed endpoint prints an error line with the HTTP status
instead. It does not print config values. The exceptions are those paging
numbers, the names of config folders, and the server's text on an error line,
so read the output before you share it. It exits with 1 when any endpoint failed.

```
scmuggler probe --tenant prod                    # collections of the folder Shared
scmuggler probe --tenant prod --folder "Mobile Users"
```

### folders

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

### export

Writes a snapshot of the tenant into a directory. Without `--out` the
directory is `./snapshot`.

```
scmuggler export --tenant prod --out ./snapshots/prod
scmuggler export --tenant prod --out ./snapshots/prod-shared --folder Shared --folder "Mobile Users"
scmuggler export --tenant prod --out ./snapshots/prod-objects --collection addresses --collection tags
scmuggler export --tenant prod --out ./snapshots/prod --collection default --collection applications
scmuggler export --tenant prod --out ./snapshots/prod --jobs 2
```

Without `--folder`, every container and cloud folder is exported, parents
before children. With `--folder` (repeatable), only the named folders are
exported. The name must match exactly, including letter case, and child
folders are not included.

Without `--collection`, 155 collections are exported; the section
"Collections" lists them. 130 of them are read for every folder, and 24 exist
in one folder only and are read there. With `--collection` (repeatable), only
the named ones are read. The name is the file name without `.yaml`, and the
word `default` stands for all 155. Two collections, `applications` and
`vulnerability-protection-signatures`, are read only when they are named,
because every folder lists a whole predefined catalog and answers slowly (two
to four minutes for one folder on the lab tenant); the second example above
adds the applications. An export with `--collection` that lacks one of the
111 collections of the standard kind (every row of the first table under
"Collections")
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
131 collections each, and eleven snippets with 121 collections each. Before
snippets were read for more than their rules it sent 2,086 requests in about
130 seconds.
The API's rate limit is not documented; no request was refused for its rate
in these runs. Lower the number if you see `retrying` lines.

A snapshot never holds a secret. The API returns passwords and keys in a
hashed or encrypted form, and export writes `<secret not exported>` in their
place. "Collections" says which fields this covers.

An export of every folder also reads the config that belongs to no folder.
That is the AI Security (Prisma AIRS) config, written to
`tenant/airs/topics.yaml` and `tenant/airs/profiles.yaml` (see "AI Security"
below), and the labels, the snippet definitions, and the folder tree, written
to `tenant/setup/` (see "Folder and snippet definitions"), and the config of
the products under "Other tenant-level products", written to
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
collections that are not tied to one folder, which are 121 of the 155 that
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
with `--folder` that has nothing to export is an error. Any other failure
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
  folders you did not name, the export stops before it requests any
  collection and names them. Export to another directory, or name every
  folder the snapshot should keep.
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
  for example) is refused before the tenant is read, because the entries it
  keeps could not be moved into the new snapshot.
- No signal is handled. An export that is interrupted or killed leaves
  `<out>.partial-<pid>` behind with tenant config in it, and a later run
  does not remove it, so delete it by hand. The `.gitignore` of this
  repository covers `*.partial-*/` and `*.old-*/`.

### diff

Compares two sides. Each side is a snapshot directory or `tenant:<name>`, a
tenant from the config file.

```
scmuggler diff ./snapshots/prod ./snapshots/lab
scmuggler diff ./snapshots/prod tenant:prod
scmuggler diff tenant:prod tenant:lab --folder Shared --folder All
scmuggler diff ./snapshots/prod tenant:prod --collection security-rules --collection profile-groups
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

`diff` cannot see a changed secret. Both sides hold `<secret not exported>`
where a password or key is, so two objects that differ only in a secret
compare as equal.

`A` is an object only the second side has, `D` one only the first side has,
and `M` one that differs, followed by a unified diff of its YAML. When the
sides are the same, the last line is `no differences`.

A tenant side is read from the API with the same requests and the same
canonical form as an export. It is held in memory and no file is written.
Without `--folder` it reads every folder of the tenant. The one exception is a
snapshot on the other side that was exported with `--folder`: then only the
folders that snapshot holds are read, and a note on stderr says so. The config
file is read only when a side names a tenant, so two snapshot directories can
be compared on a machine that has no config. A directory whose name starts
with `tenant:` can be given as `./tenant:x`.

`--folder` (repeatable) limits the comparison to the named folders, with the
names as the snapshot manifests or the tenant record them.

`diff` never compares data that one side does not have. Each such case gives
one line that starts with `?` and names the side without the data, and its
objects are not shown as added or deleted:

- a collection the API refused for a folder (`unavailable` in the manifest)
- a folder the API refused entirely (`skipped_folders`)
- a folder that an export with `--folder` left out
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

### import

Makes a tenant match a snapshot. Without `--apply` it is a dry run: it reads
the tenant with list requests, prints the plan, and changes nothing.

```
scmuggler import --tenant lab --from ./snapshots/prod
scmuggler import --tenant lab --from ./snapshots/prod --map-folder "Prod FW=Lab FW"
scmuggler import --tenant lab --from ./snapshots/prod --apply
scmuggler import --tenant lab --from ./snapshots/prod --apply --yes
scmuggler import --tenant lab --from ./snapshots/prod --collection tags --collection addresses
scmuggler import --tenant lab --from ./snapshots/prod --jobs 2
```

```
$ scmuggler import --tenant lab --from ./snapshots/prod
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
rules (see "Limitations"), so `import` plans no move there. A new rule in one
of these rulebases lands below the other rules of its folder, and `import`
sends the creates of a folder in the snapshot's order. An empty rulebase is
therefore filled in the right order. When the order still differs afterwards,
because existing rules are in another order or a new rule belongs above an
existing one, the plan prints a `?` line for that folder and rulebase and
leaves the order as it is. When the tenant already matches, the plan is the
line `nothing to do: the tenant matches the snapshot`.

A folder or a snippet that the snapshot holds and the tenant lacks is
created first, and the objects in it follow. Their rules are created in the
snapshot's order and need no move. An object of a snippet has the label
`snippet <name>/<collection>/<object>`, and its body carries `snippet` where
a folder object has `folder`. "Folder and snippet definitions" says what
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

The body under a `create` or `update` line is the body of the request. Most
collections carry the folder in that body. For the ones that send it as a
query parameter or not at all, the body has no `folder` line and the
operation line ends with `(folder sent in the query)` or `(the request names
no folder)`.

Two service connections can name each other as backup. No order of their
creates or deletes satisfies both references, so the plan keeps them in the
usual order and prints a `?` line that names the pair. The tenant may refuse
the first request, and then the backup has to be set by hand. A loop of any
other kind, such as two address groups that contain each other, fails the
plan.

`--collection NAME` (repeatable) plans operations only for the named
collections. The tenant is still read for every collection the snapshot
holds, and for every collection whose objects can name something the plan
may delete, because the delete check needs them. A snapshot that holds
`tags` therefore makes the import read every collection of the tenant, also
when the snapshot itself is small or old, because any object can carry a
tag. `--jobs N` works as for `export`.

Two kinds of object are never written. An object that holds a secret (a local
user, a server profile with a bind password or shared secret, an IKE gateway
with a pre-shared key, and so on) gets a `?` line for a create or an update,
because the snapshot holds `<secret not exported>` where the secret was and
scmuggler does not send that text as a value. Create or change such an object
by hand. A delete of one is planned like any other. The same holds when you
type a secret into a snapshot file: a value in a secret field is never sent,
whatever it is, and an update is not planned either when the tenant's object
has a secret and the snapshot's object lacks the field, because the update
would remove it. `import` cannot see that a secret differs between the
snapshot and the tenant. Certificates are never written at all, because a
certificate comes with a private key that no listing returns.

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

`--apply` prints the same plan, asks `Apply these N operation(s) to
tenant:<name> (tsg <id>)? [y/N]`, and sends the operations after a `y` or
`yes`. The question is asked only when stdin, stdout, and stderr are all a
terminal. Anywhere else `--apply` needs `--yes`, which sends the plan without
asking. `--yes` without `--apply` is a usage error.

The section "Import safety" describes what the plan leaves out and how an
apply ends.

### convert

Converts a Panorama config into a snapshot directory, so that `diff` and
`import` can compare it with a tenant and plan its import. It reads the XML
file Panorama exports (a running or candidate config) and contacts no
tenant.

```bash
scmuggler convert --from panorama-running.xml --out ./pano-snapshot
scmuggler diff ./pano-snapshot tenant:prod
scmuggler import --tenant prod --from ./pano-snapshot
```

`shared` becomes one folder, `ngfw-shared` unless `--shared-folder` names
another. Each device group becomes a folder of its own name below the folder
of its parent device group, or below the shared folder when it has no
parent. `--map-device-group` gives one device group another folder name, and
`--device-group-prefix` puts a text in front of the names of all the others:

```bash
scmuggler convert --from panorama-running.xml --out ./pano-snapshot --shared-folder "Branch Shared" --shared-parent All
scmuggler convert --from panorama-running.xml --out ./pano-snapshot --map-device-group DG-EAST=East --device-group-prefix pano-
```

The snapshot defines every device-group folder in `tenant/setup/folders.yaml`,
so an import creates the ones the tenant lacks. The shared folder must exist
in the tenant, unless `--shared-parent` names the folder to create it in.
A folder name must match `^[a-zA-Z\d\-_\. ]+$` and have at most 64
characters, the limits of the SCM API; a device group whose name does not
fit needs `--map-device-group`. A non-empty `--out` is replaced only when its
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

A loopback, tunnel, or VLAN interface gets the name `$` and its PAN-OS name
(`$tunnel.1`), which it keeps as `default_value`, because an SCM folder names
these interfaces through a variable; every zone, router, tunnel, and rule
that names the interface uses the new name. An antivirus profile becomes a
WildFire and antivirus profile of its name (its decoder actions have no SCM
field; when a WildFire analysis profile of the same name exists, the two
become one profile and the WildFire profile wins a field both set), and a profile group that names only an antivirus profile names that
one. The DNS policies (`botnet-domains`) of an anti-spyware profile become a
DNS security profile of its name, which the profile groups that name the
anti-spyware profile get as their DNS security profile. Each folder's file
also holds copies of what the folders above it define, as a tenant's
listing does (except in a post rulebase). A secret, such as a pre-shared key,
a RADIUS secret, or a password hash, becomes `<secret not exported>`, so an
import never creates that object, and a private key is left out.

Stderr gets the folders, the count of what each folder got, the zones and
interfaces that converted rules name and the conversion does not define in
the rule's folder or above it (`needed:` lines; the tenant must have them),
and one line that counts what was not converted. `--verbose` lists each of
those parts and fields with the reason:

```bash
scmuggler convert --from panorama-running.xml --out ./pano-snapshot --verbose
```

Most of them have no SCM equivalent: Panorama's own settings, administrators
and their password hashes, log collectors, plugins, license authorization
codes, device assignments, reports, the default intrazone and interzone
rules, the virtual system imports of a template, a template no device group
references, and fields such as `target` and `group-tag` of a security rule.
An anti-spyware or vulnerability rule with the action `default` keeps an
empty action, which is how a tenant lists such a rule; the API refuses to
create a profile with it. A value that is not in the SCM spec's list of
values for its field (a banner color SCM lacks, for example) is left out and
listed.

Some entries are not converted at all, because the SCM version would match
more traffic or enforce less than the Panorama one, and each is named on
stderr: a security rule whose rule type is `intrazone` or `interzone` (an
SCM rule has no rule type, so it would match as a universal rule), a
security rule that names single security profiles instead of a profile group
(an SCM rule names only a profile group), and an external dynamic list whose
URL holds a user name or password. A rule action `drop`, `reset-client`,
`reset-server`, or `reset-both` converts as it is, because the SCM spec has
these actions for security rules. A variable that a folder above already
defines with the same type and value is not defined again; one with another
value is kept and reported.

`convert` refuses a file larger than 128 MiB, a device-group tree deeper than
the four levels Panorama allows, and a `--shared-parent` that is no valid
folder name, the shared folder itself, or one of the converted folders.

The snapshot records `converted_from: panorama` in its manifest, next to a
`tenant` entry named `Converted_From_Panorama`. A converted snapshot holds
only what it converted, so `diff` does not compare what only the tenant holds
and prints one `?` line per folder and collection with a count instead.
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

## Tracing requests

When a command fails against an API, a trace of its HTTP requests shows what
was asked and what came back. Every command takes `-v`, which may be given up
to three times. The trace goes to stderr, one JSON object per line, each
behind `trace: ` so that it can be told from the progress lines:

```bash
scmuggler export --tenant lab --out ./snapshot -v
scmuggler export --tenant lab --out ./snapshot -vv 2> trace.txt
grep -o 'trace: {.*' trace.txt
```

A progress line such as `exporting Shared/tags ... 12` is written in two
steps, and a trace line can land between them, so on stderr a trace line
does not always start its line. `grep -o` as above finds it anyway, and a
trace file avoids the mix.

| Flag | What a line holds |
|---|---|
| `-v` | A sequence number, the milliseconds since the start and the milliseconds the request took, the method, the URL with its query, the status or the network error, and `retry`, which is true for a request that repeats the one before it after a failure. For a status of 400 or above also `error_text`, the answer's text |
| `-vv` | The same, and the names of the request headers, the response headers `content-type`, `content-length`, and `retry-after`, whether the answer had an `etag`, and the shape of the request and response bodies: key names, JSON types, and array lengths with the shape of the first member, such as `{data: [15: {id: string, name: string}], total: number}` |
| `-vvv` | The same, with the bodies in full where `-vv` has their shape |

A line of `-v` and the same request with `-vv`:

```
trace: {"seq":7,"ms":2140,"took_ms":183,"method":"GET","url":"https://api.strata.paloaltonetworks.com/config/objects/v1/tags?folder=Shared&limit=200&offset=0","status":200,"retry":false}
trace: {"seq":7,"ms":2140,"took_ms":183,"method":"GET","url":"https://api.strata.paloaltonetworks.com/config/objects/v1/tags?folder=Shared&limit=200&offset=0","status":200,"retry":false,"request_headers":["Authorization"],"response_headers":{"content-type":"application/json"},"etag":false,"response_shape":"{data: [2: {color: string, folder: string, id: string, name: string}], limit: number, offset: number, total: number}"}
```

A full export sends thousands of requests, so the trace can go to a file with
`--trace-file`, which needs `-v`. The file is created or emptied before the
first request, with mode 600, and a symbolic link at that path is refused:

```bash
scmuggler export --tenant lab --out ./snapshot -vv --trace-file ./trace.jsonl
scmuggler import --tenant lab --from ./snapshot -vvv --trace-file ./trace.jsonl
```

A line in the file has no `trace: ` in front. A trace that cannot be written
ends with one warning, and the command goes on.

What no level writes:

- a token, or the value of an `Authorization` header. Only the names of the
  request headers are written, with the values of `Content-Type` and of the
  region header.
- anything of the token request but its method, host and path, and status.

`convert` and a `diff` of two directories send no request, so `-v` does
nothing there. The `--verbose` of `convert` is another flag: it lists what
was not converted.

### Sharing a trace

A trace of `-v` or `-vv` is made to be handed to someone else. It holds no
config value, but it does hold names:

- URLs carry folder and snippet names in their query, and the server's ids
  in their path.
- The body shapes of `-vv` hold key names. In a few places of the API a key
  is a name the tenant chose.
- `error_text` is the text of an error answer, cut to 2,000 characters. Every
  run of eight or more digits, every UUID, and every email address in it is
  replaced by `<digits>`, `<uuid>`, or `<email>`, because servers put tenant
  ids into error texts. A name in such a text stays.

Read the file once before you send it. To share a failure, run the failing
command again with `-vv --trace-file <FILE>` and send that file.

A trace of `-vvv` holds tenant config, and scmuggler prints one warning that
says so. The value under every key whose name contains `secret`, `password`,
`passphrase`, `token`, `key`, `psk`, `community`, `credential`, `serial`,
`pin`, or `authorization`, in any letter case, is replaced by `<hidden>`, at
any depth. That list is a guess by name: a secret under another key name is
written out. Use `-vvv` for your own debugging, and review the output line by
line before it leaves your machine.

## Snapshot format

A snapshot is a directory with `manifest.yaml` and one directory per folder,
which holds one YAML file per collection (`Shared/addresses.yaml`, and so on).
The directory `snippets` holds one directory per snippet with one file per
collection (`tags.yaml`, `security-rules.yaml`, and so on).
The directory `tenant` holds the config that belongs to no folder, with one
file per collection: `tenant/airs/topics.yaml` and `tenant/airs/profiles.yaml`
for AI Security, and `tenant/setup/labels.yaml`, `tenant/setup/snippets.yaml`,
and `tenant/setup/folders.yaml` for the labels, the snippet definitions, and
the folder tree, and one directory per product under "Other tenant-level
products" (`tenant/dlp`, `tenant/iot`, `tenant/log-forwarding`,
`tenant/posture`, `tenant/iam`).
The same tenant state always gives the same bytes, so you can commit a
snapshot to git and read config history with `git diff`. Only `exported_at`
in the manifest changes between two exports of an unchanged tenant.

### Manifest

```yaml
attached_snippets:
  - folder: Shared
    snippets:
      - office365
      - rbi
collections:
  - addresses
  - address-groups
  - services
  - service-groups
  - tags
  - security-rules
  - security-rules-post
exported_at: "2026-12-06T04:01:09Z"
folders:
  - dir: All
    name: All
  - dir: Shared
    listed_as: Prisma Access
    name: Shared
  - dir: Service Connections
    name: Service Connections
    unavailable:
      - security-rules
      - security-rules-post
ordered_collections:
  - security-rules
  - security-rules-post
skipped_folders:
  - Colo Connect
snippets:
  - dir: office365
    name: office365
  - dir: rbi
    name: rbi
tool_version: "0.1.0"
tsg_id: "1234567890"
```

| Key | Meaning |
|---|---|
| `tsg_id`, `exported_at`, `tool_version` | The tenant, the time of the export in UTC, and the scmuggler version |
| `collections` | Every collection the export asked for. A listed collection must have a file in each folder that has it, unless it is `unavailable` there |
| `folders` | One entry per exported folder, parents first. A folder that has none of the exported collections is listed too and has no directory |
| `folders[].name` | The folder's name in the tenant's config API |
| `folders[].dir` | Its directory in the snapshot |
| `folders[].listed_as` | The name in the tenant's folder listing, when it differs from `name` |
| `folders[].unavailable` | Collections the API refused for this folder. They have no file |
| `ordered_collections` | The collections whose files keep the order of the API, which are the rulebases |
| `snippet_collections` | The collections each snippet directory holds a file of. A manifest without this key holds `security-rules.yaml` only, and one from before snippets were read in full lists the ten rulebases |
| `skipped_folders` | Folders the API refused every collection for. They have no directory |
| `filter` | The folder names of an export that used `--folder`. It is absent after an export of every folder |
| `attached_snippets` | The snippets attached to each folder of the tenant, sorted by name, for every folder that has one, exported or not. `diff` and `import` use it to tell a snippet marker from a rule. A snapshot written before snippet rules were exported has no such key |
| `snippets` | One entry per snippet the snapshot holds, with its `name` and its directory under `snippets/` |
| `skipped_snippets` | Snippets the export wanted and the API refused to list. They have no directory |
| `tenant` | One entry per tenant-level API the export asked, with its `api` name (`airs` or `setup`), the `collections` it asked for, and `unavailable` for the ones the API refused. The key is absent after an export with `--folder` and in a snapshot from an older version |
| `converted_from` | `panorama` in a snapshot that `convert` wrote, absent after an export. Such a snapshot holds only what it converted (see "convert"), and its `tenant` list also holds the entry `Converted_From_Panorama` with no collections; a manifest with one of the two and not the other does not load |

A folder name made of letters, digits, `-`, `_`, inner spaces, and inner dots
is used as the directory name. Any other character is written as `%XX` for
each of its bytes, so `a/b` becomes `a%2Fb` and `.git` becomes `%2Egit`. Two
folders whose names differ only in letter case cannot be exported together,
because they would share a directory on a file system that ignores case.
Export them separately with `--folder`. A snippet's directory name follows
the same rules, and a folder that is named `snippets` or `tenant` gets the
directory `%73nippets` or `%74enant`.

Snapshots written by older versions still load when they are YAML. A manifest
that lacks `collections`, `ordered_collections`, `attached_snippets`, `tenant`,
or the mapping form of `folders` makes `diff` print `?` lines for what that
snapshot cannot answer.
JSON snapshots from the first versions are not read. Export again in both
cases.

### Collection files

Each file is a YAML list of objects with sorted keys:

```yaml
- folder: Shared
  ip_netmask: 10.0.0.2/32
  name: db-01
- folder: Shared
  ip_netmask: 10.0.0.1/32
  name: web-01
```

Export changes the API's answer in these ways and no others:

- `id` is removed from every object, and so is `override_id`, a server id
  seen on tags. No file holds an id.
- `position` is removed from rules, because the file already says which
  rulebase a rule is in.
- `folder` and `snippet` stay. They say where an object is defined, and
  `diff` identifies an object by its name, folder, and snippet.
- In a security rule, the lists that the API spec defines as sets (`source`,
  `destination`, `from`, `to`, `application`, `service`, `category`,
  `source_user`, `destination_hip`, `tag`) are sorted. Every other list keeps
  the order the API returned.
- Objects are sorted by name. The rule files are the exception (two per
  rulebase, `<rulebase>.yaml` for the pre rules and `<rulebase>-post.yaml` for
  the post rules): they keep the order in which the API lists the rules,
  because a rulebase is evaluated from top to bottom. A folder's listing puts the rules inherited
  from parent folders first.

Some folders (`Mobile Users` and `Remote Networks` on the lab tenant) answer
both the pre and the post request with one list of all their rules, for
security rules and for decryption rules. Export
recognizes that by comparing the two answers and splits the list by each
rule's own `position` field. An item in such a list that has no `position` is
put in the pre file when it comes before the first post rule and in the post
file after it. On the lab tenant the only such item is a snippet marker. When
a rule is placed this way, export prints a warning with the count, because
that placement is inferred. A `position` value other than `pre` or `post`
fails the export.

### YAML subset

The files use a small YAML subset: block mappings and sequences with a
two-space indent, and one-line scalars. Any string that YAML could read as
another type (`yes`, `null`, `007`, `2026-12-04`, `10.0.0.1`, and so on) is
written in double quotes. scmuggler reads back only this subset, so comments,
blank lines, and other YAML styles in a hand-edited file are reported as
errors with a line and column.

Other YAML tools can read the files, with two exceptions. A number written
with an exponent, such as `1e5` or `1.5e5`, is a float for YAML 1.2 readers.
YAML 1.1 readers such as PyYAML read it as a string unless it has both a
decimal point and a signed exponent (`1.5e+5`). A mapping key longer than
1024 characters is rejected by libyaml-based readers.

## Collections

Each collection is one file per folder, named after the collection. They are
exported and imported in this order, so that an object comes after the
objects it can refer to. The first table holds the collections of the
standard kind, which are named objects that every folder can hold. A snippet
holds the same collections as a folder, except the ones that exist in one
folder only (the second table says which) and the two that are read on
request.

| Area | Collections |
|---|---|
| Objects | `addresses`, `address-groups`, `services`, `service-groups`, `tags`, `regions`, `schedules`, `application-filters`, `application-groups`, `external-dynamic-lists`, `url-categories`, `hip-objects`, `hip-profiles`, `dynamic-user-groups`, `syslog-server-profiles`, `http-server-profiles`, `log-forwarding-profiles`, `advanced-device-objects`, `application-tags`, `variables`, and on request `applications` |
| Certificates and identity | `certificates` (never written), `certificate-profiles`, `ocsp-responders`, `scep-profiles`, `tls-service-profiles`, `kerberos-server-profiles`, `ldap-server-profiles`, `radius-server-profiles`, `saml-server-profiles`, `tacacs-server-profiles`, `mfa-servers`, `local-users`, `local-user-groups`, `authentication-profiles`, `authentication-sequences` |
| Log settings | `config-match-list`, `globalprotect-match-list`, `hipmatch-match-list`, `iptag-match-list`, `system-match-list`, `userid-match-list` |
| Network | `interface-management-profiles`, `zone-protection-profiles`, `lldp-profiles`, `link-tags`, `ethernet-interfaces`, `aggregate-interfaces`, `layer2-subinterfaces`, `layer3-subinterfaces`, `vlan-interfaces`, `loopback-interfaces`, `tunnel-interfaces`, `dhcp-interfaces`, `zones`, `ike-crypto-profiles`, `ipsec-crypto-profiles`, `ike-gateways`, `ipsec-tunnels`, `gre-tunnels`, `dns-proxies`, `qos-profiles`, `network_packet_broker_profiles`, `bgp-auth-profiles`, `bgp-address-family-profiles`, `route-community-lists`, `route-path-access-lists`, `bgp-route-maps`, `bgp-route-map-redistributions`, `bgp-filtering-profiles`, `bgp-redistribution-profiles`, `ospf-auth-profiles`, `logical-routers`, `virtual-routers`, `sdwan-path-quality-profiles`, `sdwan-saas-quality-profiles`, `sdwan-error-correction-profiles`, `sdwan-traffic-distribution-profiles` |
| Security | `anti-spyware-profiles`, `vulnerability-protection-profiles`, `wildfire-anti-virus-profiles`, `dns-security-profiles`, `file-blocking-profiles`, `url-access-profiles`, `data-objects`, `data-filtering-profiles`, `decryption-profiles`, `dos-protection-profiles`, `http-header-profiles`, `decryption-exclusions`, `profile-groups`, `saas-tenant-restrictions` (never written) |
| Rulebases | `security-rules` (the pre rulebase) and `security-rules-post`, `decryption-rules` and `decryption-rules-post`, `authentication-rules` and `authentication-rules-post`, `app-override-rules` and `app-override-rules-post`, `qos-policy-rules` and `qos-policy-rules-post`, `nat-rules` and `nat-rules-post`, `pbf-rules` and `pbf-rules-post`, `dos-protection-rules` and `dos-protection-rules-post`, `sdwan-rules` and `sdwan-rules-post`, `network_packet_broker_rules` and `network_packet_broker_rules-post` |

### Settings and other shapes

The collections of the second table differ from the standard kind in one of
these ways, and scmuggler handles each as the table says.

- A settings object has no name. A folder defines at most one, and `diff`
  and `import` show it as `<folder>/<collection>/settings`. A change is one
  `M` line and one update.
- Some settings exist once and the API can only replace them (`bgp-routing`,
  `auto-vpn-settings`, `mobile-agent-global-settings`). `import` sends one
  `PUT` of the whole object and never creates or deletes one. When only the
  snapshot or only the tenant holds it, the plan prints a `?` line.
- A collection that belongs to one folder is read, stored, and compared in
  that folder only. The folders are `Remote Networks`, `Service Connections`,
  `Mobile Users`, `Shared`, and `All`, which holds the config the API does
  not list by folder. A tenant without a folder of that name does not have
  the file.
- The objects that are addressed by name (agent profiles, tunnel profiles,
  and mobile authentication settings) need a name. One whose name is empty
  or only spaces gets a `?` line in a plan and is never written.
- A custom threat signature is identified by its `threat_id`, which is what
  `diff` and `import` show in place of a name.
- Four collections are ordered lists that are matched from the top. Their
  files keep the order of the listing and `diff` reports a change of order.
  `import` sends no move request for them and prints a `?` line when the
  order differs.

| Area | Collections | Kind |
|---|---|---|
| Device settings | `authentication-settings`, `content-id-settings`, `device-redistribution-collector`, `general-settings`, `management-interface`, `motd-banner-settings`, `service-route`, `service-settings`, `session-settings`, `session-timeouts`, `tcp-settings`, `update-schedule`, `vpn-settings`, `autoscale` (never written) | settings object per folder |
| Identity and decryption | `authentication-portals`, `ssl-decryption-settings` (never written), `url-admin-override` (never written) | settings object per folder |
| Routing | `route-access-lists`, `route-prefix-lists` | named objects per folder |
| Threat signatures | `anti-spyware-signatures`, and on request `vulnerability-protection-signatures` | identified by `threat_id`; the predefined vulnerability signatures are left out |
| Prisma Access, folder `Remote Networks` | `remote-networks`, `sites`, `bandwidth-allocations` (never written) | named objects |
| Prisma Access, folder `Service Connections` | `service-connections`, `service-connection-groups`, `traffic-steering-rules` (ordered), `bgp-routing` (one object, replaced whole) | named objects and one settings object |
| Prisma Access, folder `Shared` | `internal-dns-servers`, `shared-infrastructure-settings` (one object, never written) | named objects and one settings object |
| Mobile agent, folder `Mobile Users` | `agent-profiles` (ordered), `tunnel-profiles` (ordered), `mobile-agent-authentication-settings` (ordered), `forwarding-profile-destinations`, `forwarding-profile-source-applications`, `forwarding-profile-user-locations`, `forwarding-profile-regional-and-custom-proxies`, `forwarding-profiles`, `mobile-agent-global-settings` (one object, replaced whole), `mobile-agent-infrastructure-settings` (never written), `mobile-agent-locations` (one object, never written) | named objects and settings objects |
| Whole tenant, stored under `All` | `auto-vpn-clusters`, `auto-vpn-settings` (one object, replaced whole), `device-context-segments`, `device-context-segment-association` | named objects and one settings object |

Nine collections are exported and compared and never written by `import`. A
difference in one of them is a `?` line in the plan that gives the reason.

| Collection | Reason |
|---|---|
| `certificates` | a certificate comes with a private key, which no listing returns |
| `saas-tenant-restrictions`, `ssl-decryption-settings`, `autoscale` | the API changes them with a request that names neither an id nor the object |
| `url-admin-override` | it holds a password, and the API has no update request for it |
| `bandwidth-allocations`, `shared-infrastructure-settings`, `mobile-agent-infrastructure-settings`, `mobile-agent-locations` | a change provisions or removes Prisma Access infrastructure or capacity, so it is made by hand |

The collections in this section were written to a real tenant on test
objects: custom threat signatures, remote networks, sites, service
connections and their groups, traffic steering rules, internal DNS servers,
the mobile agent forwarding objects, tunnel and agent profiles, two device
settings, the route lists, an authentication portal, and the device context
collections, and the settings that exist once were changed and restored
(see "Status"). Not written: auto VPN clusters, ten of the device settings,
and the nine collections above. Treat an `import --apply` that touches a
remote network, a service connection, a site, or the mobile agent config
with care, because such a change can provision infrastructure once it is
pushed. The plan shows every operation before anything is sent.

What the lab tenant showed for these collections:

- A new mobile authentication setting gets its name from the API
  (`UserAuth_` and digits), whatever name the request holds. `import`
  therefore creates none and prints a `?` line; it updates and deletes the
  ones the tenant has. Two authentication settings that differ only in their
  name count as the same entry in `diff` and `import`, so an entry you
  create by hand after that `?` line matches the snapshot on the next run.
  An entry that only the tenant has is not deleted while the snapshot has an
  entry the tenant lacks in that folder; the plan prints a `?` line for it
  instead.
- The API fills a new agent profile with app settings. A snapshot hides
  their values, so `import` does not update such a profile.
- A new entry of an ordered list (agent profiles, tunnel profiles,
  authentication settings, traffic steering rules) lands at the end.
- `bgp-routing` is sent without `outbound_routes_for_services` when that
  list is empty, because the API refuses the empty list. A request without
  the key stored an empty list on the lab tenant. Whether it also clears a
  list that holds entries was not seen, so when the tenant's list has
  entries and the snapshot's is empty, the plan prints a `?` line next to
  the update; check the tenant afterwards.
- A write that names its object by name (agent profiles, tunnel profiles,
  authentication settings) stops the run when the API answers with an
  object of another name. The report counts it as applied (`UNREAD`).
- The device context segments are stored under `All` only, although the API
  lists them for every folder, so a segment that is defined in a lower
  folder is not exported.

These fields hold a secret and are written as `<secret not exported>`:

| Collection | Fields |
|---|---|
| `local-users` | `password` |
| `ldap-server-profiles` | `bind_password` |
| `radius-server-profiles`, `tacacs-server-profiles` | `secret` of each server |
| `mfa-servers` | the vendor keys and tokens (`duo_integration_key`, `duo_secret_key`, `okta_token`, `ping_token`, `ping_use_base64_key`, `rsa_accesskey`) |
| `scep-profiles` | the fixed challenge and the password of a dynamic challenge |
| `external-dynamic-lists` | `auth.password` of each list type |
| `http-server-profiles` | the value of every header and parameter of a payload format and its `url_format`, because a header or a webhook URL can carry a token. The `payload` templates are exported as they are, so do not put a token there |
| `authentication-profiles` | the Kerberos keytab |
| `ethernet-interfaces`, `aggregate-interfaces`, `layer3-subinterfaces`, `vlan-interfaces` | `ddns_vendor_config`, because the API spec does not say what it holds |
| `ike-gateways` | the pre-shared key and the post-quantum keys |
| `ethernet-interfaces` | the PPPoE password |
| `bgp-auth-profiles`, `ospf-auth-profiles` | `secret`, `password`, and the MD5 keys |
| `logical-routers`, `virtual-routers` | the keys and passwords of the routing protocol auth profiles inside |
| `remote-networks`, `service-connections` | the BGP secrets (`protocol.bgp.secret`, the secret of the secondary or backup peer, and the one of each ECMP tunnel) |
| `shared-infrastructure-settings` | `api_key` and `egress_ip_notification_url`, because a webhook URL can carry a token |
| `service-settings` | the NTP authentication keys and `secure_proxy_password` |
| `agent-profiles` | `agent_ui.passcode`, `agent_ui.uninstall_password`, and the value of every app setting (`gp_app_config.config`) except `connect-method` and `tunnel-mtu`, the two settings the API spec defines |
| `url-admin-override` | `password` |
| `autoscale` | the Azure `instrumentation_key` |

The fields of local users, LDAP, RADIUS, and TACACS+ server profiles, BGP and
OSPF auth profiles, and IKE gateways were checked against the lab tenant,
which returns a hash or an encrypted string there. The others come from the
API spec. Of the last six rows, the lab tenant holds a value for `api_key`,
`egress_ip_notification_url`, and the app settings of its agent profile; its
remote network and service connection use no BGP.

## Folder and snippet definitions

An export of every folder writes three files that describe the tenant
itself:

```
tenant/setup/labels.yaml
tenant/setup/snippets.yaml
tenant/setup/folders.yaml
```

`labels.yaml` holds each label with its `name` and `description`.
`snippets.yaml` holds each snippet with its `name` and, when the tenant has
them, `description`, `display_name`, `enable_prefix`, `labels`, and `type`
(`predefined` or `readonly`; a snippet you made has no `type`).
`folders.yaml` holds each folder with its `name`, `parent`, `type`,
`display_name`, `description`, `labels`, and `snippets`, which lists the
snippets attached to it. No other key of a folder or a snippet is written,
whatever the API answers. The folders are named as
the tenant's folder listing names them, so the folder that config calls
`Shared` is `Prisma Access` here. The firewalls that the listing holds next
to the folders are left out, and no serial number is written.

`import` plans these changes to the definitions:

| Change | What the plan does |
|---|---|
| A label the tenant lacks, or one that differs | create or update |
| A snippet the tenant lacks | create, then the objects and rules in it |
| A snippet that differs in `description` or `labels` | update |
| A folder the tenant lacks | create under its parent, parents first, with its labels and snippets, then the objects and rules in it |
| A folder that differs in `description`, `labels`, or attached snippets | update; this is how a snippet is attached or detached |

It never does these, and prints a `?` line instead:

- delete a folder, a snippet, or a label. A delete of a folder removes
  everything in it without a question on the API's side, and the API does not
  mark the labels a tenant comes with, so remove these by hand
- move or rename a folder
- change a predefined or read-only snippet, or write an object into one. A
  snippet whose `type` is anything other than `custom` counts as one
- attach or detach a predefined snippet, also on a folder the plan creates:
  the new folder gets the other snippets of the snapshot's list
- attach or detach a snippet that the tenant's snippet listing does not hold
- change the root folder, a Prisma Access folder such as `Mobile Users`, or
  the containers `Prisma Access`, `Mobile Users Container`, and `ngfw-shared`
- create a folder whose parent is not in the tenant and not in the plan
- create the folder that a `--map-folder` target names, or change the
  definition of that folder when the tenant has it
- detach a snippet while an object that stays in the folder, or in a folder
  below it, names an object of that snippet. The plan fails and names both

The objects and rules of a snippet you made are written like folder config:
created, updated, deleted, and moved, in the order of their references, and a
delete is refused while an object of the snippet or of a folder that sees
the snippet still names the object. A snippet has one list of rules per
rulebase, so a rule is created in it the same way whatever rulebase it was
made for.

A rulebase lists a marker for each attached snippet. When the plan attaches
or detaches a snippet, the marker comes and goes with it. A rule can be
moved to right below a marker of its own folder, and a rule that belongs
above the marker goes to the top. The marker of a snippet that comes with a
new folder has no id yet, so a rule that the snapshot holds above it is
created below it, and the plan prints a `?` line; run the import again to
move it.

A value that starts with `$` is the name of a variable, in any field of any
object. `import` creates a variable before the objects that use it and
refuses to delete one that is still used.

Devices are not exported. The device list is an inventory of hardware, and
config that belongs to one device does not carry over to another tenant.
Device onboarding and snippet sharing between tenants are not handled either.

## AI Security

scmuggler exports, compares, and imports two kinds of Prisma AIRS management
config: custom topics and AI security profiles. They belong to the tenant and
to no folder, so they live in their own part of a snapshot:

```text
tenant/airs/topics.yaml
tenant/airs/profiles.yaml
```

```yaml
- description: Questions about unreleased products
  examples:
    - When does the next model ship?
  topic_name: unreleased-products
```

The points below describe how scmuggler treats this config.

- No extra setup is needed. The service account and token of the tenant are
  used. When the API answers HTTP 403 or 404, the export prints a warning,
  records AI Security as not available in the manifest, and goes on. That is
  what a tenant without the product is expected to answer; it was not seen
  on a real tenant. A re-export into a snapshot that already holds AI
  Security files fails on such an answer and leaves the snapshot as it was,
  because a passing authorization failure looks the same. Export to another
  directory if the tenant no longer has the product.
- A topic or profile is identified by its name. Ids, revision numbers,
  timestamps, and the names of the users who changed it are not written to
  the snapshot.
- The API keeps every revision of a profile. The snapshot holds the latest
  one. An update through `import` adds a revision, as the API does for every
  change. A delete removes every revision, the oldest first, and the plan
  shows one `delete ... (revision N)` line for each.
- A profile names its custom topics. `import` creates a topic before the
  profile that names it and deletes it after that profile. The API refuses
  to delete a topic while any stored revision of a profile names it, so
  `import` does not plan such a delete and prints a `?` line that says why.
- `diff` and `import` print these objects as
  `tenant airs/profiles/<name>` and `tenant airs/topics/<name>`. A snapshot
  from an older version has no AI Security data, so `diff` prints one line
  that starts with `? tenant airs` and `import` plans nothing for it.
- `--folder` on `export` or `diff` leaves AI Security out.
- AI Security changes take effect when they are applied. There is no
  candidate config and no push for them. The plan, the confirmation
  question, and the closing report say so, and the report says that a change
  whose outcome is unknown may already be in effect.
- A snapshot from a newer version can hold files of an API this version does
  not know. `diff` and `import` print a `? tenant <api>` line for them and
  do not read them.

These limits apply.

- API keys are never read or exported. Customer apps, DLP profiles, and
  deployment profiles are not exported.
- A profile that names DLP data profiles carries their ids as the source
  tenant has them. Importing such a profile into another tenant was not
  tried.
- No flag exports or imports only the AI Security config.
- `probe` does not ask the AI Security endpoints.
- Where the SCM config API manages the "AI Security profile" that a security
  profile group can name was not found, and profile groups are not exported.

## Other tenant-level products

Next to AI Security, an export of every folder reads the config of five more
products that belong to the tenant and to no folder. Each one has a
directory of its own:

| Directory | Product | Files |
|---|---|---|
| `tenant/dlp` | Enterprise DLP | `data-patterns`, `dictionaries`, `document-types`, `edm-datasets`, `data-profiles`, `data-filtering-profiles`, `peripherals`, `endpoint-policies`, `ocr` |
| `tenant/iot` | Device Security (IoT) | `groups`, `sites`, `network-segments`, `subnets`, `custom-attributes` |
| `tenant/log-forwarding` | Strata Logging Service log forwarding | `syslog-profiles`, `https-profiles`, `email-profiles` |
| `tenant/posture` | posture checks | `checks` |
| `tenant/iam` | Identity and Access Management | `custom-roles` |

The same service account and token are used. A product the tenant does not
have, or that the service account has no role for, is taken to answer HTTP
403 or 404 (the lab tenant answered 403 for several products it lacks); the
export then prints a warning, records the product as not available, and
goes on, as for AI Security. Any other answer, such as HTTP 503, stops the
export with the server's text.

`diff` prints these objects as `tenant <product>/<collection>/<name>`, and a
snapshot from a version before them gets one `? tenant <product>` line.
`import` writes them with these rules.

- Predefined objects are exported and compared and never written: the
  predefined DLP patterns, data profiles, and dictionaries, DLP objects that
  a parent tenant manages, and the predefined posture checks.
- DLP dictionaries and document types are created by uploading files, and EDM
  datasets have no create request, so `import` never writes them. Data
  profiles are never deleted, data filtering profiles and the OCR settings
  are only updated, and Device Security network segments are never updated,
  because a snapshot leaves out their firewalls (listed by serial number).
  Device Security custom attributes are never written. Each such case gets a
  `?` line in the plan that says why.
- A DLP data profile, endpoint policy, or data filtering profile names other
  DLP objects by their ids. Such an object is written only into the tenant
  the snapshot was exported from.
- A Device Security segment or subnet names its site by the site's name, and
  a site names its group by name. A group that a site still names is not
  deleted.
- The tokens and passwords of log forwarding profiles are replaced by
  `<secret not exported>`, and a profile that holds one is never written.
- A DLP peripheral with a serial number is never written, and the URI of an
  HTTPS log forwarding profile is hidden like a token, so an HTTPS profile
  is never written either.
- Custom roles are created and updated and never deleted. A role that
  belongs to another tenant service group (an ancestor) is shown with
  `inherited_from` and never written. A role that grants `iam` permissions
  gets a `?` line in the plan that names them, and the plan, the question,
  and the report say that these operations change who can do what in the
  tenant.
- An object that a remaining DLP object names by id (a pattern a data
  profile uses, for example) is not deleted.
- Data patterns and data profiles that the server keeps as deleted are left
  out of a snapshot.
- The listing of posture checks leaves out the `data` of a check (seen on
  the lab tenant), so each custom check is also read by id. Predefined
  checks are kept as listed.
- A posture check is identified by its name, management type, and object
  type, shown as `tenant posture/checks/<name> (<management type>, <object
  type>)`, because the API lists one name for several platforms. Predefined
  copies that share all three are kept and matched by their content.
- Service accounts, access policies, SSO users, and tenant service groups
  are not read: they issue credentials, grant access to people, or change
  the tenant.
- A snapshot holds personal data from these products: the keywords of DLP
  dictionaries, the directory users and groups that DLP endpoint policies
  name, and the addresses of email log forwarding profiles. Treat it as you
  treat the tenant.
- No API spec of these products describes a push. The plan says that it is
  not known whether a change needs one.

## Products built from the specs alone

An export of every folder also asks nine product APIs that were built from
the OpenAPI specs. The lab tenant refused one list request to each of them
at first, so their list shapes, keys, and write requests come from the specs
and were tested only against a fake server. Three of them have answered the
lab tenant since: Prisma SD-WAN, and, read-only, the ADNS resolver and the
compliance frameworks. Treat a snapshot of the other six, and an import into
any of the nine, as unverified until you have checked it against your
tenant.

| Directory | Product | Files |
|---|---|---|
| `tenant/adns` | Advanced DNS Security resolver | `ca-certs`, `edls`, `custom-fqdns`, `internal-domains`, `misconfigured-domains`, `profiles`, `connection-sources`, `connection-source-subnets`, `security-policy-rules` |
| `tenant/agentless-access` | Secure Agentless Access | `application-profiles`, `applications`, `application-groups`, `application-policies` |
| `tenant/compliance` | compliance frameworks | `definitions` |
| `tenant/ztna-connector` | ZTNA Connector | `connector-groups`, `connectors`, `applications`, `subnets`, `wildcards` |
| `tenant/airs-model-security` | AIRS model security | `security-groups`, `supply-chain-security-groups`, `custom-rules` |
| `tenant/airs-red-teaming` | AIRS red teaming | `adapters`, `targets`, `custom-prompt-sets` |
| `tenant/browser` | Prisma Access Browser | `user-groups`, `tags`, `applications`, `application-groups`, `device-groups`, `cloud-storage`, `sign-in-policy`, `security-policy`, `access-and-data-policy`, `customization-policy` |
| `tenant/tls-protect` | TLS Protect Cloud | `tags`, `issuer-policies` |
| `tenant/sdwan` | Prisma SD-WAN | 55 tenant-scoped families, among them the policy sets and policy set stacks, prefixes, zones, contexts, IPFIX, DNS service, path groups, WAN networks, VRF contexts, probes, service labels, endpoints, and binding maps, and `sites`; the rules of the network, priority, NAT, security, and performance policy sets (`networkpolicyrules`, `prioritypolicyrules`, `natpolicyrules`, `ngfwsecuritypolicyrules`, `perfmgmtpolicyrules`); and the rule order of the NAT, security, and performance sets (`natpolicyset-order`, `ngfwsecuritypolicyset-order`, `perfmgmtpolicyset-order`) |

What differs from the products above:

- Nothing says what these APIs answer a tenant that does not have the
  product. The lab tenant got HTTP 403, 404, 400, 424, and 503 from them. So
  for the six products that never answered, a list request that fails, or
  whose answer scmuggler cannot read, is recorded as not available with a
  warning that holds the status or the reason, and the export goes on. A
  network error, an authentication failure, and HTTP 429 still stop the
  export. For the ADNS resolver, the compliance frameworks, and Prisma
  SD-WAN, which were seen to answer, only HTTP 403 and 404 (and HTTP 400 of
  the SD-WAN profile call) mean that the product or one of its collections
  is not there; a server error stops the export. Each product costs a tenant
  without it one request (two for Prisma SD-WAN). A collection that the
  snapshot in `--out` already holds stops the export when it turns
  unavailable, as for every other product.
- A resolver connection source whose `type` is anything but `Custom` is
  exported and compared and never written. The lab tenant's only source is
  `Predefined`; what type a source someone made has was not seen.
- The ZTNA Connector and the compliance frameworks need `region` in the
  config file (see "Setup").
- Where a listing names another object by its id, a snapshot holds that
  object's name, and an import puts the id of the target tenant back. A
  resolver connection source names its profile this way, an agentless
  application group its applications, a ZTNA application its connector
  groups, and an SD-WAN policy set stack its policy sets. An id that no
  listing resolves stays as it is, and such an object is written only into
  the tenant it was exported from, or not at all.
- A listing that says an object has a secret without showing it (a resolver
  EDL with a password, an agentless application with a password or key) puts
  `<secret not exported>` into the snapshot, and `import` never writes that
  object. The serial numbers a browser device group lists are hidden the
  same way.
- Exported and compared, and never written: resolver CA certificates, custom
  FQDN lists, subnets, and security policy rules; ZTNA connectors, which are
  deployed virtual machines; red teaming targets, which hold credentials,
  and adapters; browser applications, cloud storage integrations, and the
  rules and sections of the four browser policies; the two TLS Protect Cloud
  collections; and SD-WAN sites. The plan prints a `?` line with the reason.
- A browser policy is exported as the ordered list of its rules and sections
  without the scope and controls of each rule, and a red teaming adapter
  without its script. Those are only in the answers by id, which scmuggler
  does not read yet.
- Writes to Prisma Access Browser change its draft, and writes to a
  compliance framework land in a revision that is not released. scmuggler
  never publishes or releases. The plan, the question before an apply, and
  the report say so.
- Predefined and default objects are never written: read-only resolver and
  agentless profiles, the compliance frameworks of Palo Alto Networks,
  browser user groups of the identity provider and baseline rules, and the
  SD-WAN objects a listing marks as default or predefined.
- A planned create or update of an agentless application policy, or of a
  ZTNA application, subnet, or wildcard, gets a `?` line that says it
  changes who or what can be reached. The operation stays in the plan.
- A URL with a user and password in it (a resolver EDL, an SD-WAN liveness
  probe) is replaced by `<secret not exported>`.
- A snapshot of these products holds personal and location data: the
  directory users an agentless policy names (mail address, domain, account
  name), account names in application and EDL settings, and the addresses
  and coordinates of SD-WAN sites and service endpoints. Treat it as you
  treat the tenant.
- An SD-WAN create lists its family first and adds the attributes a listed
  object has and the snapshot's object lacks, because the API refuses a body
  that lacks one. The plan prints the body without them.
- Right after Prisma SD-WAN is activated the tenant keeps gaining default
  objects for about half an hour. Export again once `diff` against the
  tenant is clean.
- An SD-WAN update reads the object first and sends it back with the
  snapshot's keys laid over it, so what a snapshot does not hold stays as
  the tenant has it.
- The rules of an SD-WAN policy set are one file per kind of rule. Each rule
  holds the name of its set under `policyset`, and `diff` and `import` show
  it as `<rule> (<set>)`, so two sets may hold rules of one name. A rule
  names its zones, prefix filters, contexts, labels, profiles, and
  applications by name. The application names come from the catalog of
  application definitions, which is read for that purpose and is no file of
  the snapshot. An export sends one more request for each policy set.
- The rule order of a NAT, security, or performance policy set is a file of
  its own (`natpolicyset-order` and the like) that lists the rules of each
  set from top to bottom. An import writes it after every other operation,
  with one update of the set. Network and priority rules carry their place
  in `order_number`.
- Never written: the rules and the rule order of a default-rule policy set.
  A rule that names devices or directory users by id is written only into
  the tenant it was exported from. A rule that names something the export
  could not name (two application definitions or two prefix filters share
  the name, or the catalog was not served) holds the id in the snapshot and
  is not written. The plan prints a `?` line for each.
- The writes of SD-WAN policy rules and of the rule order follow the spec and
  were never sent to a tenant.
- Of Prisma SD-WAN everything below a site or a device is not read, and
  neither are custom application definitions as config.
- Not read at all: CIE cloud dynamic user groups (the spec names no server)
  and the multitenant 5G API (the spec does not define its authentication).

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

## Import safety

The plan is computed from a comparison of the live tenant with the snapshot,
and `--apply` sends exactly the plan it printed.

The plan never contains these, and prints one line that starts with `?` for
each:

- anything `diff` would mark as not compared, so missing data never becomes a
  delete or a create
- a folder that only the tenant has, which is never emptied or deleted, and
  a folder that only the snapshot has when the plan cannot create it
- an object without a name
- a snippet marker in a rulebase. It is never written or moved; it follows
  the attachment of its snippet
- a difference in a predefined or read-only snippet, or in any snippet when
  the import did not read the snippet definitions, which gets one line per
  snippet and collection
- a difference that shows only in the copy a folder lists of a snippet's
  object, while the snippet itself shows none for that object
- the objects of a snippet that one side has attached to a folder and the
  tenant will not have attached after the plan, or the reverse, which get
  one line per folder and snippet
- the delete of a folder, a snippet, or a label, and a change to a default
  folder
- a move in a rulebase the API cannot reorder (NAT, policy-based forwarding,
  DoS protection, SD-WAN, network packet broker)
- a rule that the snapshot holds without its content, which is the field
  named under "export" above (`action` for a security rule; a snapshot from
  before snippet rules were exported holds the markers this way). Writing it
  would replace the tenant's rule with an empty one

An object that several folders inherit is planned once, in the folder that
defines it.

The plan fails as a whole, and prints nothing on stdout, when a delete would
leave another object in the tenant referring to the deleted one, or when an
update, delete, or move has no usable id. The error lists every such case.
The reference check follows the members of address groups and service groups,
the addresses, services, zones, and profiles that the rules of every rulebase
name (the decryption profile of a decryption rule, the DoS protection
profile of a DoS protection rule, the authentication profile or sequence an
authentication rule enforces, and the URL categories and applications a web
security rule allows or blocks, for example), and `tag` on any object. The
objects and rules of a snippet count for the folder the snippet is attached
to and for every folder below it, so a delete of an object that one of them
names is refused too. A value that starts with `$` counts as a reference to
the variable of that name.

When the plan deletes an object and part of the tenant could not be checked
for references (a folder the API refuses, a snippet the API did not list, or
a rule of a folder or of a snippet that came back without its content), the
plan says so in a `?` line and keeps the delete. Read those lines before you confirm.

An apply works like this:

- The plan is printed in full before the question and before the first write
  request. If the plan cannot be written to stdout, nothing is sent.
- Each operation is sent once. A write is never repeated after a server error
  or a network error. The one repeat is after HTTP 401, with a fresh token.
- A `sending <operation> (N of M)` line is printed before each request and
  `applied <operation>` after it, so the output of a run that is interrupted
  ends with the operation whose outcome is unknown.
- The first failure stops the run. The report names the failed operation as
  `FAILED` (not applied), `UNKNOWN` (a server error or a lost connection, so
  check the tenant), or `UNREAD` (applied, but the answer could not be read),
  then gives the counts and one `not sent:` line per remaining operation.
- Nothing is rolled back. Run the import again and it plans what is left.
- scmuggler never pushes config. The changes are candidate config until you
  review and push them in SCM.
- AI Security changes are the exception: that API has no candidate config,
  so a topic or profile is changed as soon as its operation is applied. The
  plan says so in a `note:` line when it holds such an operation.
- Whether a change to a folder definition, a snippet definition, or a label
  is candidate config was never verified. Such a change may already be in
  effect when it is applied, and it is not known whether it needs a push.
  The plan, the confirmation question, and the closing report say so.

An import of a snapshot that `convert` wrote only creates, as described under
"convert": no delete, no update, and no move of a rule the tenant already
has. The objects the tenant holds and the converted snapshot lacks get one
`?` line per folder and collection, and an object it holds under a converted
name with other content gets one `?` line of its own.

What an apply does not protect against:

- The tenant is read once, before the plan is printed. A change someone else
  makes while the question waits is not seen, and an update overwrites it.
- A `y` typed before the question appears is taken as the answer.
- A run that is killed prints no report.

## Network access

scmuggler talks to `auth.apps.paloaltonetworks.com`,
`api.strata.paloaltonetworks.com`, and, for AI Security,
`api.sase.paloaltonetworks.com` over HTTPS with the `reqwest` crate and
rustls. The same token is used for both API hosts.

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
  line to stderr. Write requests are never retried.
- Redirects are reported as errors and are never followed.

## Limitations

- `import --apply` ran against one lab tenant on test objects only. The
  "Status" section lists what was not tried.
- `convert` gives a device group's folder the template config of the
  stacks it references with `reference-templates`; a template no device group
  references has no folder and is not converted, and a rule in the shared
  folder can name zones only the device groups' templates define (the
  `needed:` lines list them). Nothing it wrote has been applied to a tenant
  yet, and the names SCM gives ethernet and aggregate interfaces in a folder
  were never checked. An import of a converted snapshot only creates, so it
  never brings an existing object of the same name in line with Panorama.
- The 157 collections under "Collections", the folder, snippet, and label
  definitions, the two AI Security collections, and the 19 collections under
  "Other tenant-level products" are handled. Not handled:
  devices and config that belongs to one device, device onboarding, snippet
  sharing between tenants, the high availability config of a device, and
  software upgrade schedules. Of the collections that are handled, 75 hold nothing on
  the lab tenant (47 of those added first, and 28 of the 47 settings,
  deployment, and mobile agent collections added last), so their content was
  checked against the API spec only.
- A Cloud NGFW managed by Strata Cloud Manager is covered through the same
  API as an NGFW folder and was never run against a tenant. Its API spec has
  66 of the 157 collections; a folder that holds a Cloud NGFW may refuse the
  others with an answer scmuggler does not know, and then a default export
  fails, so name the collections to read with `--collection`. A Cloud NGFW
  managed natively in AWS or Azure (local rulestacks) or by Panorama is not
  covered. An entry of the folder listing with a serial number, a model, or
  the device-only flag is never taken for a folder, whatever its type.
- Of the settings, deployment, and mobile agent collections, nine are never
  written at all, a mobile authentication setting is never created, and an
  agent profile is in practice never updated (see "Settings and other
  shapes"). A snapshot made before 2026-12-14 holds the id of a remote
  network inside each site, and `diff` shows such a site as modified until
  it is exported again.
- A collection that belongs to one folder is found by the folder's name
  (`Remote Networks`, `Service Connections`, `Mobile Users`, `Shared`,
  `All`). `--map-folder` does not move it to a folder with another name; the
  plan prints a `?` line when such a folder holds an object of it.
- Two service connections that name each other as backup are planned with a
  `?` line and in no special order. The lab tenant refused every backup
  value that was tried, so this was never seen to work.
- The order of agent profiles, tunnel profiles, mobile authentication
  settings, and traffic steering rules is kept and compared, and `import`
  never changes it. That the listing order is the order they are matched in
  was not checked.
- Every app setting of an agent profile except `connect-method` and
  `tunnel-mtu` is exported as `<secret not exported>`, because the API spec
  does not say which other settings hold a passcode. An agent profile with
  any other app setting is therefore never created or updated by `import`,
  and `diff` cannot see a change in such a setting.
- `probe` asks the collections of the standard kind only.
- The settings, deployment, and mobile agent collections were read on one
  lab tenant that has those products. A tenant that answers one of them with
  an error scmuggler does not know as a refusal makes a default export fail;
  name the collections to read with `--collection` in that case.
- An object that holds a secret is exported without it and is never created
  or updated by `import`. Secret fields are found by a list per collection;
  a secret in a field that list does not name would be exported. `diff` and
  `import` cannot see that a secret changed, because both sides hold the
  placeholder.
- Of the collections that know `Shared` as `Prisma Access`, a write to that
  folder was tried with one (log forwarding profiles).
- A security profile rule whose action the API lists as an empty `action`
  (the informational and low rules of the predefined `best-practice`
  anti-spyware and vulnerability profiles) is refused when it is sent back,
  so a copy of such a profile fails on create. A vulnerability protection
  profile name may have at most 31 characters. `description` is not stored
  for application filters and decryption profiles, so it shows as a
  difference after an import.
- Predefined applications, regions, and vulnerability signatures are not in a
  snapshot. A rule that
  names one keeps the name, which `import` treats as a literal.
- A snapshot from an older scmuggler version holds fewer collections. `diff`
  against a tenant reads only those. `diff` against a newer snapshot prints
  one `?` line for each folder and collection the older one lacks; use
  `--collection` to compare what both have.
- AI Security: see the limits at the end of the "AI Security" section.
- A predefined snippet is exported only when it is attached to an exported
  folder or to a folder above it. There is no flag that selects snippets;
  they follow the folders. An export of the whole tenant reads every snippet
  you made, with 121 list requests for each, so a tenant with many custom
  snippets takes long to export.
- In a plan the changes to folder definitions come before the deletes of
  folder objects. When one plan detaches a snippet from a folder and deletes
  the objects of that folder that name the snippet's objects, the detach is
  sent first. What the API answers to that was not seen.
- An export with `--folder`, or with a `--collection` list that lacks a
  standard collection, reads no definitions and no unattached snippet, and an
  import from such a snapshot writes into no snippet.
- A snapshot from before snippets were read in full holds the rules of its
  snippets and nothing else of them. `diff` against a newer snapshot prints
  `?` lines for the rest.
- A rule that has the name of a snippet marker in its own rulebase is never
  moved by `import`.
- A rule that the snapshot holds above the marker of a snippet that is
  attached in the same plan (a new folder, for example) is created below the
  marker, with a `?` line. A second import moves it.
- Every value that starts with `$` is taken for the name of a variable. The
  API does not say which fields accept one.
- A re-export stops when the API refuses a snippet whose files the snapshot
  already holds, whichever collection of the snippet it refuses. Export to
  another directory to drop that snippet.
- NAT, policy-based forwarding, DoS protection, SD-WAN, and network packet
  broker rules cannot be reordered through the API as far as was found: the
  move request answers HTTP 500 for NAT and policy-based forwarding rules on
  the lab tenant and does not exist for the other three. `import` creates the
  rules of such a rulebase in the snapshot's order and prints a `?` line when
  the order of existing rules differs. Fix that order in SCM.
- On the lab tenant the API kept only the name, the class, and the
  description of a QoS policy rule. Match fields sent with a create were
  accepted and dropped, so a snapshot does not hold them.
- An authentication rule that is written without `authentication_enforcement`
  gets `default-no-captive-portal` from the server, which shows as a
  difference after an import.
- SD-WAN and network packet broker rules were read on the lab tenant and
  never written there. Their fields follow the API spec.
- Objects and rules of a predefined or read-only snippet are exported, but
  never written by `import`.
- A snippet that `import` created gets `enable_prefix: false` from the
  server, which shows as a difference in its definition afterwards.
- `import` never deletes a folder, a snippet, or a label, and never moves or
  renames a folder.
- The reference check of `import` does not follow expressions (dynamic
  address group and dynamic user group filters, the match of a HIP profile),
  several fields inside profiles and network objects, or references from
  config that is not exported. The API's own refusal to delete a referenced
  object is the backstop there.
- The lists that are not sorted (`static` on address groups, `members` on
  service groups, `tag` on objects) keep the API's order. If two tenants hold
  the same members in a different order, `diff` reports the object as
  modified.
- That the order of a rule listing is the order SCM evaluates and shows was
  inferred from the listings and not checked in the SCM UI.
- A folder that the API refuses is recognized by four error answers seen on
  one tenant. A tenant that words a refusal differently makes a full export
  fail with the server's text; name the working folders with `--folder`.
- A snapshot written by hand lacks what the API adds to a rule it stores
  (`log_end`, `log_setting`, and `policy_type` on a security rule,
  `authentication_enforcement` on an authentication rule, `source_user` on a
  policy-based forwarding rule, `send_to_panorama` in a log forwarding
  profile). It stays different from the tenant after its import, and every
  import plans the same updates again. A snapshot made by `export` holds
  these fields.
- The API answers HTTP 500 to a description that holds the control character
  U+0001, and `import` then stops with an unknown outcome. Line breaks, tabs,
  quotes, non-ASCII text, and the words YAML reads as other types were
  stored and returned unchanged.
- The API refuses these characters in the name of an address: `#`, `'`, `(`,
  `,`, `/`, `:`, and a non-ASCII letter. A space, `.`, `_`, and up to 63
  characters are accepted. Other kinds of object were not tried.
- An address that became an address group of the same name, or the reverse,
  is not written (see "import"). The API was asked for a folder; a snippet
  is treated the same way. Whether services and service groups share
  their names in the same way was not tried; a plan for such a pair creates
  the new object first and stops if the API refuses it.
- A rule that changes its rulebase is deleted right before it is created
  again, so a create that fails there leaves the tenant without the rule
  until the next run. The plan and the closing report say so. A rule that
  changes its rulebase and its folder at once is created first and deleted
  last, and whether the API accepts that was not tried.
- `import` has no `--folder` flag. Its scope is the snapshot's.
- There is no rollback and no resume after a failed apply.
- scmuggler never pushes config in SCM.
- Rate limits of the API were not observed, also not with four requests at a
  time. Apart from the predefined regions, no listing on the lab tenant held
  more than 200 items, which is one page.
- Nine product APIs are built from their specs alone and were never checked
  against a tenant (see "Products built from the specs alone"). A failure of
  a list request to one of them, an HTTP 5xx or an unreadable answer
  included, leaves that part out of a new snapshot with a warning instead
  of stopping the export. An id that no listing of the product resolves
  stays in the snapshot as the tenant gave it.

## Development

```
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The tests open no network connection and need no tenant. About 80 of them
run export, diff, and import against a model of the API with generated
rules and objects; they take most of the test time (about 100 s of CPU time,
spread over the test threads). `CLAUDE.md` holds the architecture, the API
facts that were verified, and the roadmap.
