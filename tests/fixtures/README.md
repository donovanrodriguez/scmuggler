# Test fixtures

Synthetic snapshots for CLI tests. They are hand-written, not captured from a
real tenant, so field names only approximate the SCM schema.

- `snap_a` and `snap_b` share `Shared/tags` and `Shared/security-rules`.
- In `Shared/addresses`, `web-01` changes, `db-01` exists only in `snap_a`, and
  `app-01` exists only in `snap_b`.
