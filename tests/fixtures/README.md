# Test fixtures

Synthetic snapshots for CLI tests. They are hand-written, not captured from a
real tenant, so field names only approximate the SCM schema.

- `snap_a` and `snap_b` share `Shared/tags` and `Shared/security-rules`.
  Their manifests have no `ordered_collections`, as before item 9; each holds
  one rule, so `diff` has no rule order to compare.
- In `Shared/addresses`, `web-01` changes, `db-01` exists only in `snap_a`, and
  `app-01` exists only in `snap_b`.
- `snap_bad_yaml` repeats a key inside one `Shared/tags` object, which the
  parser rejects at line 3, column 3. `snap_not_array` has a `Shared/tags`
  file that holds a mapping instead of a sequence. `diff` must fail on both
  rather than read the collection as empty.
- `snap_dup_a`, `snap_dup_b`, and `snap_dup_c` hold an inherited tag and a
  local tag with the same name. `snap_dup_key` holds two tags with the same
  name, folder, and snippet, which `diff` rejects.
- `snap_airs_a` and `snap_airs_b` hold tenant-level AI Security files under
  `tenant/airs`: the topic `example-old` is only in the first, `example-new`
  only in the second, and `example-profile` differs in `max-inline-latency`.
  `snap_airs_missing` has the same manifest and no `tenant` directory, which
  `diff` must refuse.

The snapshot files were converted from the earlier JSON fixtures with the
in-tree emitter, except `snap_bad_yaml`, which is written by hand because the
emitter cannot produce a duplicate key.

Cases that need only one small `Shared/tags.yaml` (a missing folder directory,
non-object items, number spellings, control characters in names) are written
to a scratch directory by `tests/diff_cli.rs` and have no fixture here.

`snap_snippet_part` is what `export --snippet mine` writes: the snippet
`mine` with one tag, its definition, `snippet_filter`, and no folder.
`snap_snippet_whole` holds the same snippet next to a folder, a second
snippet, a label, and the definitions of both snippets, so a `diff` of the
two shows that nothing outside `mine` is compared.

`snap_predefined_kept` holds what SCM ships with next to the tenant's own
config: a predefined snippet `default` with a tag, the copy of that tag and a
predefined catalog entry in the listing of `All`, the definition of that
snippet, and a predefined DLP data pattern. `snap_predefined_left` is the
same tenant as an export writes it by default: without those five things,
with `predefined: left_out`, the name of the locked snippet under
`predefined_snippets`, the `tenant` entry `Without_Predefined`, and a
`left_out.yaml` in each tenant-level directory that names the objects of
each collection it left out (the predefined pattern and the definition of
`default`). Both
keep the custom snippet `mine`, its copy in `All`, the own tag, the custom
pattern, and the folder definitions.
