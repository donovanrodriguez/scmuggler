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

- `src/main.rs` - clap CLI: `tenants`, `check`, `probe`, `export`, `diff`, `import`
- `src/probe.rs` - one small GET per endpoint; prints status, response structure, and field names/types without config values. For folders it prints each distinct field set per `type` with a count, the names of `container`/`cloud` folders, and the root folders; device entries are only counted because their names are serials. Error lines include the server's error text, so review them before sharing. Exits non-zero if any endpoint failed
- `src/config.rs` - `~/.config/scmuggler/config.toml` (honors `XDG_CONFIG_HOME`), or any file passed with the global `-c/--config` flag: tenants, TSG IDs, client IDs; secrets come from env vars only. A parse error reports only the line and column, never the file's text, in case `-c` points at a secrets file
- `src/http.rs` - `Transport` trait and plain `Request`/`Response` types; all network I/O goes through it. `ReqwestTransport` is the temporary real implementation. Also in-tree base64, percent-encoding, and `fake::FakeTransport` for tests
- `src/auth.rs` - OAuth2 client-credentials. `Authenticator` caches the token, refreshes 60 s before expiry or after `invalidate()`, and takes a `Clock` so tests control time. `Secret` redacts itself in `Debug`. Errors are `AuthError`
- `src/client.rs` - SCM REST client (`api.strata.paloaltonetworks.com`); on a 401 it drops the token and retries once. Errors are `ClientError`; `list_all` returns `ClientError::Pagination` rather than a partial list when paging does not add up. `EXPORT_PATHS` lists the collections a snapshot contains, in dependency order, each with its path and fixed query (security rules are two collections, `security-rules` with `position=pre` and `security-rules-post` with `position=post`)
- `src/snapshot.rs` - snapshot read/write + canonicalization (strip server-assigned keys, then sort by `name`, `folder`, `snippet`, and the item's JSON text, so same-name and nameless items do not keep server order) so diffs are stable
- `src/export.rs` - pull all collections for each folder, write snapshot. `export()` takes an `ScmClient`, so tests drive it through `FakeTransport`. It writes into a sibling `<out>.partial-<pid>` directory and swaps it into place only on success, so a failed export leaves the previous snapshot as it was. It refuses to replace a non-empty `--out` that has no `manifest.json`
- `src/diff.rs` - object-level diff (A/M/D) with unified diff for modified objects. Objects are keyed by (`name`, `folder`, `snippet`), because a folder listing can hold an inherited copy and a local copy with the same name. The label adds `(folder X)` or `(snippet Y)` when the object is defined outside the listed folder. Two objects with the same key in one collection file make `diff` fail
- `src/import.rs` - stub; plan = diff(live export of target, snapshot), then create/update/delete in dependency order, deletes reversed
- `tests/` - CLI tests that run the built binary; `tests/fixtures/` holds synthetic snapshots, and `tests/fixtures/api/` holds synthetic SCM list responses (see its README) that `client.rs` unit tests load through `FakeTransport`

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

Sources: a live read-only run of `check`, `probe`, and `export` against a lab
tenant on 2026-12-04 (marked **live**), and the OpenAPI specs that pan.dev is
built from, in the `PaloAltoNetworks/pan.dev` repo under
`openapi-specs/scm/config/ngfw/` (`objects/objects_R3.yaml`,
`security/security-services.yaml`, `setup/config-setup_R3.yaml`), marked
**spec**. Anything else is unverified.

- Token (**live**): POST `https://auth.apps.paloaltonetworks.com/oauth2/access_token` (no `/am/`), basic auth client_id/secret, form `grant_type=client_credentials&scope=tsg_id:<TSG>`. `check` succeeded and reported a lifetime of 899 s. The JSON type of `expires_in` was not inspected, so `auth.rs` still accepts a number or a numeric string
- API host `https://api.strata.paloaltonetworks.com` (**live**). Spec server URLs: `/config/objects/v1`, `/config/security/v1`, `/config/setup/v1`
- All six `EXPORT_PATHS` return 200 with these exact paths (**live**); no corrections were needed
- List responses are `{"data": [...], "limit": N, "offset": N, "total": N}` (**live** for every collection and for folders). `limit` and `offset` echo the request. Default limit is 200 (**spec**); the maximum is not documented. `list_all` pages until `total` items have arrived, and treats a 200 without a `data` array as an error. It also fails on an empty page before `total` is reached, an echoed `offset` that differs from the request, a page identical to the previous one, a `total` that changes between pages, an item `id` seen twice, or more than 10,000 pages, because a partial or shifted listing would later show up as deletes or duplicates. The caller can retry the whole listing
- Folders (**live**): `GET /config/setup/v1/folders?limit=200` takes no `folder` param. Every item has `id`, `name`, `parent`, `type` (strings). `display_name` (string) is optional: 8 of the 15 container/cloud entries lack it. Some entries carry `snippets` (array of strings). `type` is `container`, `on-prem`, or `cloud`. The list includes devices as `on-prem` entries whose `name` is the firewall serial number; they also carry `device_only` (bool), `model` (string), and `serial_number` (string), so item 8 must filter by `type`. The root folder is `All` with `parent` `""`
- `Shared` is not in the folders listing (**live**): none of the 17 entries is named `Shared`, yet `folder=Shared` is a valid query value for every collection. A separate `ngfw-shared` container is listed, and it is a different folder (a reviewer saw 6 rules with `folder=ngfw-shared` against 13 with `folder=Shared`). Item 8 must add `Shared` explicitly, or find out where it comes from, rather than rely on the listing
- Inheritance (**live**): a list with `folder=Shared` also returns objects defined in ancestor folders; their `folder` field names the defining folder (`All`, for example). Objects from snippets carry a `snippet` field. Exporting several folders will repeat inherited objects unless item 10 filters on `folder`
- Security rules `position` (**live**): the spec marks it required with default `pre`, but omitting it returns 200 with the same `total` as `position=pre`, so it defaults to `pre` in practice (the two result sets were compared by count only). `position=post` returns a different set; post items carry a `position` field and can have a different schema (web-security style fields such as `allow_url_category`, `security_settings`, `devices`). Export now asks for each position explicitly and writes them as `security-rules` (pre) and `security-rules-post`. Snapshots taken before this change have no `security-rules-post` file, so diffing one against a newer snapshot shows the post rules as added
- Stub security rules (**live**): 8 of the 13 pre rules visible from `Shared` (6 of the 7 defined in `Shared`, 2 of the 6 defined in `All`) come back with only `folder`, `id`, `name`, and `policy_type` (`Security`), even though the spec makes `from`, `to`, `source`, `source_user`, `destination`, `service`, and `action` required for that policy type. A read-only follow-up ruled out the listing as the cause: `GET /security-rules/{id}` (with or without `folder`), a `name=` filter, explicit `position=pre`, and `limit=200` all return the same four keys. `position=post` with the rule's name returns 404. Why the API omits their content is unknown (item 9). Until then a snapshot cannot round-trip these rules, and `export` prints a warning with the count of rules that have no `action`
- Server-assigned or location fields seen live: `id` (UUID string, absent on predefined services), `folder`, `snippet`, and on tags `override_id`, `override_loc`, `override_type` (strings). The spec marks `id` `readOnly`. `STRIP_KEYS` still strips only `id`; deciding the rest is item 10
- Address groups and service groups were empty in every folder probed, so their item shapes are **spec** only: address groups have `static: [string]` or `dynamic: {filter: string}`, plus `tag`, `description`; service groups have `members: [string]`, `tag`
- Two back-to-back live exports (including `security-rules-post`, re-run after the review fixes) produced byte-identical collection files; only `manifest.json` `exported_at` differs. Canonicalization sorts security rules by name, so a snapshot does not record rule order and this check cannot detect a reorder (item 9)
- Rule reordering: a `move-security-rules-by-id` operation exists; its shape is unverified
- Unverified: create/update/delete request shapes, maximum `limit`, rate limits (none documented)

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
- API responses: `tests/fixtures/api/` holds synthetic list responses whose
  field names and types match the live API (item 3). Values are invented; never
  copy tokens, TSG IDs, serials, or real names from a tenant into fixtures.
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
3. **Done (2026-12-04):** live API check. `check`, `probe`, and two exports ran read-only against a lab tenant; all `EXPORT_PATHS` were correct and two exports diff clean. "SCM API facts" now records what was verified live. Added synthetic fixtures in `tests/fixtures/api/` with fake-transport tests, and `list_all` now pages by `total` and fails instead of returning a partial list. Most security rules export as stubs with no content; that gap is open under item 9, and `export` warns about it. Review fixes: post rules are exported as `security-rules-post`, canonical order no longer depends on server order for same-name or nameless items, `list_all` detects a collection changing mid-listing, config parse errors no longer echo file contents, and `snapshot/` (the default `--out`) is gitignored. Round 4: `diff` keys objects by name, folder, and snippet so changes to inherited same-name objects are reported, and `export` stages into a temp directory so a failed run cannot leave a mixed snapshot
4. In-tree data model: own `Value` type, JSON parser and serializer, own error type. Drop `serde`, `serde_json`, `anyhow`
5. YAML snapshots and config: snapshot files become `<folder>/<collection>.yaml` with an in-tree emitter and a parser for the subset we emit. The emitter quotes any string YAML could read as another type (`yes`, `no`, `on`, `off`, `null`, `~`, numbers, leading zeros, strings with `: ` or `#`, leading/trailing spaces). Same change replaces `toml` with a small config parser and `directories` with an XDG lookup
6. HTTP layer: HTTP/1.1 client over `rustls` implementing the existing `Transport` trait, timeouts, retry with backoff on 429/5xx. Drop `reqwest`
7. Client write operations: create, update by id, delete by id, list folders, move rule
8. Folder discovery through the setup API, parent folders before children, `--folder` filter. Keep only `container`/`cloud` entries, and add `Shared` explicitly because the listing does not include it
9. Security rules: find out why most rules come back as stubs with no `action` or match fields (see "Stub security rules" above; a GET by id did not help, so check the rule type in the UI, other query parameters, and pan.dev release notes). Export must not be trusted for security rules until this is resolved. Pre and post are already separate collections. Rule order is meaningful, but `canonicalize` currently sorts rules by name, so snapshots lose it. Skip the sort for ordered collections and add a test that rule order survives export (first verify live that the listing returns rulebase order)
10. Canonicalization: confirm strip keys (`folder`, `snippet`, other read-only fields), canonicalize recursively, keep a `name -> id` map for the live side only (import needs target ids)
11. Diff: fix duplicate folder output, error on unreadable collections instead of treating them as empty, handle objects with no `name` (diff now fails on duplicate keys, which covers several nameless objects in one file but does not diff them), in-tree line diff (drop `similar`), split computation from rendering, support `tenant:<name>`
12. Import planner: `Plan` of create/update/delete/move ops; creates and updates in `EXPORT_PATHS` order, deletes reversed; refuse to delete objects still referenced
13. Import apply: print plan, confirm, execute, stop on first failure, report what was applied
14. Docs: README status and setup

Known issues outside the roadmap order: `main.rs` loads config before
dispatching, so `diff` fails without a config file even though it does not
need one; `export.rs` writes `exported_at` as `unix:<secs>` rather than RFC3339.
