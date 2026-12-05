# CLAUDE.md

CLI tool (Rust) that exports Palo Alto Strata Cloud Manager (SCM) tenant
config to a serialized snapshot, diffs snapshots, and imports a snapshot into
another tenant.

## Commands

```bash
cargo build
cargo test
cargo test -- --ignored   # known-bug tests; each should fail until its roadmap item lands
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

`cargo test`, `clippy`, and `fmt --check` must all pass before a commit.

## Architecture

- `src/main.rs` - clap CLI: `tenants`, `check`, `export`, `diff`, `import`
- `src/config.rs` - `~/.config/scmuggler/config.toml` (honors `XDG_CONFIG_HOME`): tenants, TSG IDs, client IDs; secrets come from env vars only
- `src/http.rs` - `Transport` trait and plain `Request`/`Response` types; all network I/O goes through it. `ReqwestTransport` is the temporary real implementation. Also in-tree base64, percent-encoding, and `fake::FakeTransport` for tests
- `src/auth.rs` - OAuth2 client-credentials. `Authenticator` caches the token, refreshes 60 s before expiry or after `invalidate()`, and takes a `Clock` so tests control time. `Secret` redacts itself in `Debug`. Errors are `AuthError`
- `src/client.rs` - SCM REST client (`api.strata.paloaltonetworks.com`); on a 401 it drops the token and retries once. Errors are `ClientError`. `EXPORT_PATHS` lists the collections a snapshot contains, in dependency order
- `src/snapshot.rs` - snapshot read/write + canonicalization (sort by name, strip server-assigned keys) so diffs are stable
- `src/export.rs` - pull all collections for each folder, write snapshot
- `src/diff.rs` - object-level diff (A/M/D) with unified diff for modified objects
- `src/import.rs` - stub; plan = diff(live export of target, snapshot), then create/update/delete in dependency order, deletes reversed
- `tests/` - CLI tests that run the built binary; `tests/fixtures/` holds synthetic snapshots

## Dependency policy

Use an external crate only when it is very popular and the problem is hard or
dangerous to get right ourselves. Otherwise write the code in-tree. TLS is the
clearest case for a crate; JSON, YAML, config parsing, line diffs, and error
plumbing are small enough to own.

Before adding a crate, check it against this policy and record it in the table
below with the reason.

| Crate | Plan | Reason | Roadmap item |
|---|---|---|---|
| `rustls` (+ a root-cert source) | Add | TLS and certificate validation must not be hand-written | 6 |
| `clap` | Keep | Very popular; arg parsing and help text are not worth owning | - |
| `reqwest` | Replace | In-tree HTTP/1.1 client over `rustls` | 6 |
| `serde`, `serde_json` | Replace | In-tree `Value` type with JSON parser/serializer | 4 |
| `similar` | Replace | In-tree line diff (Myers) | 11 |
| `toml` | Replace | Config needs only a small TOML subset | 5 |
| `directories` | Replace | Read `XDG_CONFIG_HOME`, fall back to `$HOME/.config` | 5 |
| `anyhow` | Replace | In-tree error type with a `context` helper | 4 |
| `thiserror` | Removed | Was unused | 1 |

## SCM API facts

Checked against pan.dev on 2026-12-04. Items marked unverified still need a
live call or the OpenAPI spec.

- Token: pan.dev (getstarted, access-tokens, api-best-practices pages) gives POST `https://auth.apps.paloaltonetworks.com/oauth2/access_token` with no `/am/`; `auth.rs` uses this. Not yet confirmed against a live tenant. Basic auth client_id/secret, form `grant_type=client_credentials&scope=tsg_id:<TSG>`. Tokens live 15 min. The type of `expires_in` is unverified, so `auth.rs` accepts a number or a numeric string and falls back to 15 min
- API host `https://api.strata.paloaltonetworks.com`; pagination is `limit`/`offset`, default limit 200, max not documented; list responses put items in `data`
- `/config/security/v1/security-rules` appears in a docs example. Other `EXPORT_PATHS` prefixes (`/config/objects/v1/...`) are likely but unverified; reference pages show only `/addresses`, `/tags`, etc.
- Folders: `GET /config/setup/v1/folders`
- Rule reordering: a `move-security-rules-by-id` operation exists; its shape is unverified
- Unverified: `position=pre|post` param and default, create/update/delete shapes, which fields are read-only, `total` in list responses, rate limits (none documented)

## Error handling

Each module that can fail in more than one way the caller cares about gets
its own hand-written error enum with `Display` and `std::error::Error` impls
(no `thiserror`): `HttpError`, `AuthError`, `ClientError`. Messages say what
failed and what to check, and include a truncated server body. They never
include secrets or tokens. `anyhow` is used only at the top level (`main`,
`export`, `diff`, `import`) until item 4 replaces it.

## Rules

- Never store secrets in this repo or in config.toml; secrets are env vars named by `client_secret_env`
- Snapshot canonicalization must stay deterministic: same tenant state in, byte-identical snapshot out. Anything volatile goes in `STRIP_KEYS` in snapshot.rs
- `import --apply` must never touch a tenant without first printing the same plan the dry-run shows
- Commit/push of candidate config in SCM stays manual (out of scope) until export/diff/import are proven
- Keep collections in dependency order in `EXPORT_PATHS` (objects before policies that reference them)
- Tests never touch the network or a real tenant (see TDD workflow)

## TDD workflow

Write the failing test first, make it pass with the smallest change, then
refactor with the tests green.

1. Pick the next behavior from the roadmap and write one test for it. Run it
   and confirm it fails for the expected reason, not a compile error or typo.
2. Write the minimum code that makes it pass.
3. Refactor. Run `cargo test`, `clippy`, and `fmt --check` before moving on.
4. Repeat in small steps. A roadmap item is done when its behaviors are
   covered and all checks pass.

Where tests go:

- Pure logic (parsers, serializers, canonicalization, diff computation, plan
  building) gets unit tests in a `#[cfg(test)] mod tests` block in the same file.
- End-to-end CLI behavior goes in `tests/*.rs`, running the binary via
  `env!("CARGO_BIN_EXE_scmuggler")` against `tests/fixtures/`. Point
  `XDG_CONFIG_HOME` at a temp config under `env!("CARGO_TARGET_TMPDIR")`.
- Scratch files go under the temp dir and are removed by the test.

Specific practices for this codebase:

- Bugs: reproduce with a failing test before fixing. A bug that is not being
  fixed yet gets a test marked `#[ignore = "known bug, roadmap item N: ..."]`.
  Remove the `ignore` in the same change that fixes it.
- Network: all HTTP goes through the `Transport` trait in `src/http.rs`. Tests
  use `http::fake::FakeTransport`, which returns queued responses and records
  the requests sent, so auth, pagination, retry, and import apply are tested
  without a tenant. Time-dependent code takes a `Clock`; tests use
  `auth::test_support::FakeClock`.
- Recorded responses: after the live check in item 3, store sanitized API
  responses in `tests/fixtures/api/` (no tokens, TSG IDs, or real names) and
  build fake-transport tests on them.
- Parsers and serializers (JSON, YAML, TOML subset): test round trips
  (`parse(emit(v)) == v`), exact output bytes for known inputs, and rejection
  of malformed input with a useful error.
- Determinism: every snapshot change needs a test that two input orderings of
  the same state produce byte-identical output.
- Import safety: test that `--apply` prints the full plan before the first
  write request reaches the fake transport.

## Roadmap

1. **Done (2026-12-04):** tooling and test harness. Fixed the clippy lint, ran `cargo fmt`, removed `thiserror`, added snapshot unit tests, `tests/diff_cli.rs`, and fixture snapshots
2. **Done (2026-12-04):** auth. Fixed the token URL, added token caching with expiry and refresh on 401, the `Transport` trait with a fake for tests, typed errors, and `scmuggler check --tenant <name>`
3. Live API check: one export against a lab tenant to confirm endpoint paths, response shape, and read-only fields. Update "SCM API facts" and save sanitized responses as fixtures
4. In-tree data model: own `Value` type, JSON parser and serializer, own error type. Drop `serde`, `serde_json`, `anyhow`
5. YAML snapshots and config: snapshot files become `<folder>/<collection>.yaml` with an in-tree emitter and a parser for the subset we emit. The emitter quotes any string YAML could read as another type (`yes`, `no`, `on`, `off`, `null`, `~`, numbers, leading zeros, strings with `: ` or `#`, leading/trailing spaces). Same change replaces `toml` with a small config parser and `directories` with an XDG lookup
6. HTTP layer: HTTP/1.1 client over `rustls` implementing the existing `Transport` trait, timeouts, retry with backoff on 429/5xx. Drop `reqwest`
7. Client write operations: create, update by id, delete by id, list folders, move rule
8. Folder discovery through the setup API, parent folders before children, `--folder` filter
9. Security rule position: export `pre` and `post` as separate collections and keep rule order, since order is meaningful
10. Canonicalization: confirm strip keys (`folder`, `snippet`, other read-only fields), canonicalize recursively, keep a `name -> id` map for the live side only (import needs target ids)
11. Diff: fix duplicate folder output, error on unreadable collections instead of treating them as empty, handle objects with no `name`, in-tree line diff (drop `similar`), split computation from rendering, support `tenant:<name>`
12. Import planner: `Plan` of create/update/delete/move ops; creates and updates in `EXPORT_PATHS` order, deletes reversed; refuse to delete objects still referenced
13. Import apply: print plan, confirm, execute, stop on first failure, report what was applied
14. Docs: README status and setup

Known issues outside the roadmap order: `main.rs` loads config before
dispatching, so `diff` fails without a config file even though it does not
need one; `export.rs` writes `exported_at` as `unix:<secs>` rather than RFC3339.
