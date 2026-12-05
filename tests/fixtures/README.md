# Test fixtures

Synthetic snapshots for CLI tests. They are hand-written, not captured from a
real tenant, so field names only approximate the SCM schema.

- `snap_a` and `snap_b` share `Shared/tags` and `Shared/security-rules`.
- In `Shared/addresses`, `web-01` changes, `db-01` exists only in `snap_a`, and
  `app-01` exists only in `snap_b`.
- `snap_bad_json` repeats a key inside one `Shared/tags` object, which the
  parser rejects at line 5, column 5. `snap_not_array` has a `Shared/tags`
  file that holds an object instead of an array. `diff` must fail on both
  rather than read the collection as empty.

Cases that need only one small `Shared/tags.json` (a missing folder directory,
non-object items, number spellings, control characters in names) are written
to a scratch directory by `tests/diff_cli.rs` and have no fixture here.
