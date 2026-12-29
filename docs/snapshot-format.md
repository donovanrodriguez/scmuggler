# Snapshot format

This page describes the directory layout of a snapshot, the keys of
`manifest.yaml`, the collection files, and the YAML subset scmuggler writes
and reads.

A snapshot is a directory with `manifest.yaml` and one directory per folder,
which holds one YAML file per collection (`Shared/addresses.yaml`, and so on).
Since the change after item 34, `export` and `convert` write a collection
file only when the collection holds an object, and the manifest's `files`
list names every file they wrote. A collection the manifest lists for a
place and whose file `files` leaves out is empty there, so a folder,
snippet, or tenant-level API whose collections are all empty has no
directory at all. A snapshot without `files`, written by an older version,
has a file for every collection, empty ones included, and reads as before.
The directory `snippets` holds one directory per snippet with one file per
collection (`tags.yaml`, `security-rules.yaml`, and so on).
The directory `tenant` holds the config that belongs to no folder, with one
file per collection: `tenant/airs/topics.yaml` and `tenant/airs/profiles.yaml`
for AI Security, and `tenant/setup/labels.yaml`, `tenant/setup/snippets.yaml`,
and `tenant/setup/folders.yaml` for the labels, the snippet definitions, and
the folder tree, and one directory per product under [Other
tenant-level products](tenant-level.md#other-tenant-level-products) (`tenant/dlp`, `tenant/iot`, `tenant/log-forwarding`,
`tenant/posture`, `tenant/iam`).
A snapshot that leaves out what SCM ships with (the default of an export)
also has a file `left_out.yaml` in each of those directories. It maps every
collection of that API the export read to the sorted keys of the objects it
left out there, the objects below a locked parent included, and holds an
empty list for a collection that lost none:

```yaml
natzones:
  - example-natzone
serviceendpoints: []
```

A comparison takes an object of the other side whose key is in that list out
of the comparison and prints a `?` line for it, so an object that is locked in
one tenant and not in the other is never an add or a delete. When the file is
missing or cannot be read (a snapshot written by the first version of this
default, or one that lost the file), no object of that API that only the other
side holds is compared, and one `?` line per collection says so; an import
then plans no delete there. Export the snapshot again to get the file.
The same tenant state always gives the same bytes, so you can commit a
snapshot to git and read config history with `git diff`. Only `exported_at`
in the manifest changes between two exports of an unchanged tenant.

## Manifest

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
tool_version: "0.2.0"
tsg_id: "1234567890"
```

| Key | Meaning |
|---|---|
| `tsg_id`, `exported_at`, `tool_version` | The tenant, the time of the export in UTC, and the scmuggler version |
| `collections` | Every collection the export asked for. In a snapshot without `files`, a listed collection must have a file in each folder that has it, unless it is `unavailable` there. With `files`, the collection is empty where `files` names no file of it |
| `files` | The path of every collection file the snapshot holds, below the snapshot root (`Shared/tags.yaml`, `snippets/<dir>/tags.yaml`, `tenant/<api>/topics.yaml`), sorted. A file the list names must exist and a collection file it does not name must not, so a lost file stops `diff` and `import` with an error and is never read as an empty collection. `left_out.yaml` is not listed. The `tenant` list also holds the entry `Empty_Files_Left_Out` with no collections, which makes a scmuggler from before this key refuse the manifest; a manifest with one of the two and not the other does not load |
| `folders` | One entry per exported folder, parents first. A folder that has none of the exported collections is listed too and has no directory |
| `folders[].name` | The folder's name in the tenant's config API |
| `folders[].dir` | Its directory in the snapshot |
| `folders[].listed_as` | The name in the tenant's folder listing, when it differs from `name` |
| `folders[].unavailable` | Collections the API refused for this folder. They have no file |
| `ordered_collections` | The collections whose files keep the order of the API, which are the rulebases |
| `snippet_collections` | The collections each snippet directory holds a file of. A manifest without this key holds `security-rules.yaml` only, and one from before snippets were read in full lists the ten rulebases |
| `skipped_folders` | Folders the API refused every collection for. They have no directory |
| `filter` | The names of every folder an export with `--folder` covered, parents first: the named folders and, unless `--no-children` was given, the folders below them. A folder among them that the API refused is also under `skipped_folders`. It is absent after an export of every folder |
| `filter_children` | `true` next to `filter` when the export took the folders below the named ones along (it used `--folder` without `--no-children`). A `diff` that reads a tenant side for such a snapshot also reads the tenant's folders below the named ones, so a folder the tenant added there is reported as only in the tenant. Any other value, and the key without `filter`, make the manifest fail to load. Older versions ignore the key |
| `snippet_filter` | The snippet names of an export that used `--snippet`, sorted. It is absent otherwise. Such a snapshot holds the definitions of these snippets alone (`tenant/setup/snippets.yaml`, and a `tenant` entry for `setup` with the one collection `snippets`), and without `filter` it holds no folder (`folders: []`) and an empty `attached_snippets`. Its `tenant` list also holds the entry `Limited_To_Snippets` with no collections, which makes a scmuggler from before this key refuse the manifest; a manifest with one of the two and not the other does not load |
| `predefined` | `left_out` in a snapshot that leaves out what SCM ships with, which is what an export writes unless `--with-predefined` is given (see [Predefined content](commands.md#predefined-content)). It is absent in a snapshot that holds that content: one written with the flag, by a version from before the key, or by `convert`. With the key, each tenant-level directory has a `left_out.yaml` that names the locked objects left out (see above). A snapshot with the key holds no directory for a predefined or read-only snippet, no object of such a snippet or of a predefined catalog in a folder file, and no locked tenant-level object; it still holds the snippet markers, `attached_snippets`, and every folder definition. Its `tenant` list also holds the entry `Without_Predefined` with no collections, which makes a scmuggler from before this key refuse the manifest; a manifest with one of the two and not the other does not load |
| `predefined_snippets` | Written next to `predefined`: the names of the predefined and read-only snippets the tenant had when it was exported, sorted (an empty list when it had none). `diff` uses the names to tell the shipped objects in the other snapshot's folder files from the tenant's own, also when that snapshot holds no snippet definitions. A manifest that lists a snippet here and under `snippets` too does not load |
| `secrets` | `all` in a snapshot that holds secrets, which every export writes (see [Secrets](commands.md#secrets)): the form SCM stores them in (`-AQ==...`) and local user password hashes in folder and snippet files, and what the API lists at the secret fields of tenant-level files. `kept` in a snapshot of an earlier version, whose tenant-level files hold `<secret not exported>`; a scmuggler that knows only `kept` refuses `all`. A snapshot from an earlier version has no such key and holds `<secret not exported>` in those places; a stored form typed into such a snapshot counts as the placeholder. With the key, the `tenant` list also holds the entry `Secrets_Kept` with no collections, which makes a scmuggler from before this key refuse the manifest; a manifest with one of the two and not the other does not load |
| `unread_parents` | Written only when the API refused to list a tenant-level collection for some of the objects it belongs to while it answered for others (the WAN interfaces of one Prisma SD-WAN site, for example). A list of mappings with `api`, `collection`, and `parents`, the names of those objects. The snapshot holds nothing of that collection for such an object, and that says nothing about the tenant: `diff` prints one `?` line per collection and object for what the other side holds there, and `import` plans no create, update, or delete below it. With the key, the `tenant` list also holds the entry `Parents_Not_Read` with no collections, which makes a scmuggler from before this key refuse the manifest; a manifest with one of the two and not the other does not load |
| `attached_snippets` | The snippets attached to each folder of the tenant, sorted by name, for every folder that has one, exported or not. `diff` and `import` use it to tell a snippet marker from a rule. A snapshot written before snippet rules were exported has no such key |
| `snippets` | One entry per snippet the snapshot holds, with its `name` and its directory under `snippets/` |
| `skipped_snippets` | Snippets the export wanted and the API refused to list. They have no directory |
| `tenant` | One entry per tenant-level API the export asked, with its `api` name (`airs` or `setup`), the `collections` it asked for, and `unavailable` for the ones the API refused. The key is absent after an export with `--folder` and in a snapshot from an older version |
| `converted_from` | `panorama` in a snapshot that `convert` wrote, absent after an export. Such a snapshot holds only what it converted (see [`convert`](commands.md#convert)), and its `tenant` list also holds the entry `Converted_From_Panorama` with no collections; a manifest with one of the two and not the other does not load |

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

## Compatibility

From version 1.0 on the snapshot format is stable within a major version:

- A snapshot that version 1.0 or a later 1.x wrote is read by every later
  1.x version, by `diff`, `import`, and `export` (as the snapshot in
  `--out`).
- A snapshot from a 0.x version since YAML snapshots began is still read.
  Where it holds less than a newer one (a collection it did not export,
  objects it holds in part, settings it stored differently), `diff` prints
  a `?` line and `import` plans no delete or create from the difference.
  `tool_version` in the manifest is what decides this.
- A new kind of content that an older scmuggler would misread comes with a
  marker entry under `tenant` in the manifest, which makes the older
  version refuse the snapshot instead of comparing it wrongly.
- A manifest key that a version does not know is ignored.

A saved plan (`import --plan-out`) is not part of this promise. It is
accepted only by the exact version that wrote it, within 24 hours.

## Collection files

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

## Reading a snapshot

`diff`, `import`, and an export that replaces a snapshot read each file of
it as a regular file of at most 256 MiB. A symbolic link anywhere inside the
snapshot directory (the manifest, a collection file, `left_out.yaml`, a
folder directory, `snippets`, a snippet directory, `tenant`, or an API
directory below it), a FIFO, a device, and a larger file are refused with an
error that names the path. The snapshot directory itself may be a link. A
folder or snippet `dir` that is a Windows device name (`CON`, `NUL`,
`COM1`, and so on, with or without an extension) makes the manifest fail to
load, as it is no name an export writes.

## YAML subset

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
