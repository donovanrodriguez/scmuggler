# Test fixtures

Synthetic snapshots for CLI tests. They are hand-written, not captured from a
real tenant, so field names only approximate the SCM schema.

- `snap_a` and `snap_b` share `Shared/tags` and `Shared/security-rules`.
- In `Shared/addresses`, `web-01` changes, `db-01` exists only in `snap_a`, and
  `app-01` exists only in `snap_b`.
- `snap_bad_yaml` repeats a key inside one `Shared/tags` object, which the
  parser rejects at line 3, column 3. `snap_not_array` has a `Shared/tags`
  file that holds a mapping instead of a sequence. `diff` must fail on both
  rather than read the collection as empty.
- `snap_dup_a`, `snap_dup_b`, and `snap_dup_c` hold an inherited tag and a
  local tag with the same name. `snap_dup_key` holds two tags with the same
  name, folder, and snippet, which `diff` rejects.

The snapshot files were converted from the earlier JSON fixtures with the
in-tree emitter, except `snap_bad_yaml`, which is written by hand because the
emitter cannot produce a duplicate key.

Cases that need only one small `Shared/tags.yaml` (a missing folder directory,
non-object items, number spellings, control characters in names) are written
to a scratch directory by `tests/diff_cli.rs` and have no fixture here.

## TLS test certificates

`tls/ca.der`, `tls/leaf.der`, and `tls/leaf.key.der` are a throwaway CA
certificate, a leaf certificate for `api.test.invalid` signed by it, and the
leaf's private key (PKCS#8, P-256). They were generated with openssl for the
in-memory TLS tests in `src/tls.rs`, are valid for 100 years, and protect
nothing. The CA's private key was deleted after signing, so no further
certificates can be issued from it. No production code trusts this CA.
