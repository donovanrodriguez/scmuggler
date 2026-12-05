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
- `src/probe.rs` - one small GET per endpoint; prints status, response structure, and field names/types without config values. For folders it prints each distinct field set per `type` with a count, the names of `container`/`cloud` folders, and the root folders; device entries are only counted because their names are serials. Error lines include the server's error text, so review them before sharing. Key names, folder names, `type` values, and the server's error text are escaped with `text::printable()`. Exits non-zero if any endpoint failed
- `src/config.rs` - `~/.config/scmuggler/config.toml` (honors `XDG_CONFIG_HOME`), or any file passed with the global `-c/--config` flag: tenants, TSG IDs, client IDs; secrets come from env vars only. A parse error reports only the line and column, never the file's text, in case `-c` points at a secrets file
- `src/json.rs` - in-tree JSON. `Value` (null, bool, number, string, array, object) with objects in a `BTreeMap`, so keys always serialize in sorted order. `Number` keeps the validated source lexeme, so numbers round-trip exactly and large integers never pass through `f64`; equality compares lexemes (`1.0` != `1`). `parse`/`parse_bytes` follow RFC 8259 strictly and also reject duplicate keys and nesting deeper than 128; `ParseError` gives line and column (in characters) and a specific message (leading zero, missing exponent digit, bad escape, unterminated string, and so on). No message quotes the input, so a duplicate key is reported as `duplicate object key` with the position of the second key. `to_string` (compact) and `to_string_pretty` (two-space indent) produce the same bytes serde_json did, which was checked against every snapshot and fixture file before serde_json was removed. Indexing (`v["k"]`, `v[0]`) returns `Null` when absent. The test-only `json!` macro takes string-literal keys and one token tree per value, so wrap longer expressions in parentheses: `json!({"n": (-1), "x": (f(a))})`
- `src/text.rs` - `printable()` replaces control characters (C0, DEL, C1), U+2028, U+2029, and the bidi format characters (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) with `\u{..}`; `is_unsafe_for_terminal()` is the predicate behind it. `diff` output, `Response::body_snippet` (so every `AuthError` and `ClientError` that quotes a server body), and the key names, folder names, and `type` values in `probe` output use it, and manifest folder names containing any of these characters are rejected. Other invisible characters (zero-width space and joiners, for example) are printed as they are, and a literal backslash is not escaped, so the escaped text is not strictly reversible
- `src/error.rs` - top-level `Error` (replaces `anyhow`): `Context` adds `context`/`with_context` to `Result` and `Option`, `bail!` returns early, and `?` converts any `std::error::Error` and keeps its source chain. `{}` prints the outer message, `{:#}` the chain joined by `: `, and `{:?}` (what `main` prints) a "Caused by:" list
- `src/http.rs` - `Transport` trait and plain `Request`/`Response` types; all network I/O goes through it. `ReqwestTransport` is the temporary real implementation. Also in-tree base64, percent-encoding, and `fake::FakeTransport` for tests
- `src/auth.rs` - OAuth2 client-credentials. `Authenticator` caches the token, refreshes 60 s before expiry or after `invalidate()`, caps a server-stated lifetime at 24 h so a huge `expires_in` cannot overflow `Instant`, and takes a `Clock` so tests control time. `Secret` redacts itself in `Debug`. Errors are `AuthError`
- `src/client.rs` - SCM REST client (`api.strata.paloaltonetworks.com`); on a 401 it drops the token and retries once. Errors are `ClientError`; `list_all` returns `ClientError::Pagination` rather than a partial list when paging does not add up. `EXPORT_PATHS` lists the collections a snapshot contains, in dependency order, each with its path and fixed query (security rules are two collections, `security-rules` with `position=pre` and `security-rules-post` with `position=post`)
- `src/snapshot.rs` - snapshot read/write + canonicalization (strip server-assigned keys, then sort by `name`, `folder`, `snippet`, and the item's JSON text, so same-name and nameless items do not keep server order) so diffs are stable. `manifest.json` is written with sorted keys (since item 4; earlier snapshots have struct field order and still read fine, and unknown keys are ignored). A collection file must be a JSON array of objects. Manifest and collection errors name the full file path. Reading a collection fails if the file is not an array or any item in it is not an object (the error gives the item index). Manifest folder names are used as directory names, so reading or writing a manifest fails if one is empty, `.`, `..`, or holds `/`, `\`, or any character `text::printable()` escapes (control, line separator, bidi format). Whether SCM allows such characters in a folder name is unverified
- `src/export.rs` - pull all collections for each folder, write snapshot. `export()` takes an `ScmClient`, so tests drive it through `FakeTransport`. It writes into a sibling `<out>.partial-<pid>` directory and swaps it into place only on success, so a failed export leaves the previous snapshot as it was. It refuses to replace a non-empty `--out` that has no `manifest.json`
- `src/diff.rs` - object-level diff (A/M/D) with unified diff for modified objects. Objects are keyed by (`name`, `folder`, `snippet`), because a folder listing can hold an inherited copy and a local copy with the same name. The label adds `(folder X)` or `(snippet Y)` when the object is defined outside the listed folder. Two objects with the same key in one collection file make `diff` fail. A missing collection file reads as empty (older snapshots lack newer collections); any other read or parse error makes `diff` fail and names the file, so a corrupt file can never show up as a list of deletes. For the same reason `diff` fails when a folder listed in a snapshot's own manifest has no directory in that snapshot; the missing-file rule applies only inside a folder directory that exists. An object without a string `folder` field counts as defined in the listed folder, so it pairs with a copy that names that folder and the pair is reported as modified with the `folder` line in the diff (this matters once item 10 strips `folder`). Labels, the manifest `tsg_id`, folder names, and every line of a modified object's unified diff go through `text::printable()`, so snapshot content cannot send escape sequences to the terminal or reorder a line. The snapshot files are not changed by this. Each object is diffed as pretty JSON with a trailing newline, so the output has no `\ No newline at end of file` marker. An object with no string `name` has its own key (it does not collide with an object named `?`) and is labeled `(no name)`. Objects are compared as `Value`s, and numbers compare by lexeme, so `1.0` against `1.00` or `100` against `1e2` is reported as modified (pinned by a test in `tests/diff_cli.rs`)
- `src/import.rs` - stub; plan = diff(live export of target, snapshot), then create/update/delete in dependency order, deletes reversed
- `tests/` - CLI tests that run the built binary; `tests/fixtures/` holds synthetic snapshots (`tests/diff_cli.rs` also writes small scratch snapshots under `CARGO_TARGET_TMPDIR`), and `tests/fixtures/api/` holds synthetic SCM list responses (see its README) that `client.rs` unit tests load through `FakeTransport`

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
| `reqwest` | Replace | In-tree HTTP/1.1 client over `rustls`. Its `json` feature was dropped in item 4, so `serde_json` is no longer built for native targets. It stays in `Cargo.lock` because reqwest depends on it unconditionally for `wasm32`, until item 6 drops reqwest | 6 |
| `serde_json` | Removed | Replaced by `src/json.rs` | 4 |
| `serde` | Replace | Still needed only for `#[derive(Deserialize)]` on the config structs, which `toml` deserializes into. It goes away with `toml` | 5 |
| `similar` | Replace | In-tree line diff (Myers) | 11 |
| `toml` | Replace | Config needs only a small TOML subset | 5 |
| `directories` | Replace | Read `XDG_CONFIG_HOME`, fall back to `$HOME/.config` | 5 |
| `anyhow` | Removed | Replaced by `src/error.rs` | 4 |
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
- List responses are `{"data": [...], "limit": N, "offset": N, "total": N}` (**live** for every collection and for folders). `limit` and `offset` echo the request. Default limit is 200 (**spec**); the maximum is not documented. `list_all` pages until `total` items have arrived, and treats a 200 without a `data` array, or with an item in `data` that is not an object, as an error (`ClientError::InvalidJson` with the path and item index), so `export` cannot write a snapshot that `diff` refuses to read. It also fails on an empty page before `total` is reached, an echoed `offset` that differs from the request, a page identical to the previous one, a `total` that changes between pages, an item `id` seen twice, or more than 10,000 pages, because a partial or shifted listing would later show up as deletes or duplicates. The caller can retry the whole listing
- Folders (**live**): `GET /config/setup/v1/folders?limit=200` takes no `folder` param. Every item has `id`, `name`, `parent`, `type` (strings). `display_name` (string) is optional: 8 of the 15 container/cloud entries lack it. Some entries carry `snippets` (array of strings). `type` is `container`, `on-prem`, or `cloud`. The list includes devices as `on-prem` entries whose `name` is the firewall serial number; they also carry `device_only` (bool), `model` (string), and `serial_number` (string), so item 8 must filter by `type`. The root folder is `All` with `parent` `""`
- `Shared` is not in the folders listing (**live**): none of the 17 entries is named `Shared`, yet `folder=Shared` is a valid query value for every collection. A separate `ngfw-shared` container is listed, and it is a different folder (a reviewer saw 6 rules with `folder=ngfw-shared` against 13 with `folder=Shared`). Item 8 must add `Shared` explicitly, or find out where it comes from, rather than rely on the listing
- Inheritance (**live**): a list with `folder=Shared` also returns objects defined in ancestor folders; their `folder` field names the defining folder (`All`, for example). Objects from snippets carry a `snippet` field. Exporting several folders will repeat inherited objects unless item 10 filters on `folder`
- Security rules `position` (**live**): the spec marks it required with default `pre`, but omitting it returns 200 with the same `total` as `position=pre`, so it defaults to `pre` in practice (the two result sets were compared by count only). `position=post` returns a different set; post items carry a `position` field and can have a different schema (web-security style fields such as `allow_url_category`, `security_settings`, `devices`). Export now asks for each position explicitly and writes them as `security-rules` (pre) and `security-rules-post`. Snapshots taken before this change have no `security-rules-post` file, so diffing one against a newer snapshot shows the post rules as added
- Stub security rules (**live**): 8 of the 13 pre rules visible from `Shared` (6 of the 7 defined in `Shared`, 2 of the 6 defined in `All`) come back with only `folder`, `id`, `name`, and `policy_type` (`Security`), even though the spec makes `from`, `to`, `source`, `source_user`, `destination`, `service`, and `action` required for that policy type. A read-only follow-up ruled out the listing as the cause: `GET /security-rules/{id}` (with or without `folder`), a `name=` filter, explicit `position=pre`, and `limit=200` all return the same four keys. `position=post` with the rule's name returns 404. Why the API omits their content is unknown (item 9). Until then a snapshot cannot round-trip these rules, and `export` prints a warning with the count of rules that have no `action`
- Server-assigned or location fields seen live: `id` (UUID string, absent on predefined services), `folder`, `snippet`, and on tags `override_id`, `override_loc`, `override_type` (strings). The spec marks `id` `readOnly`. `STRIP_KEYS` still strips only `id`; deciding the rest is item 10
- Address groups and service groups were empty in every folder probed, so their item shapes are **spec** only: address groups have `static: [string]` or `dynamic: {filter: string}`, plus `tag`, `description`; service groups have `members: [string]`, `tag`
- Two back-to-back live exports (including `security-rules-post`, re-run after the review fixes) produced byte-identical collection files; only `manifest.json` `exported_at` differs. Canonicalization sorts security rules by name, so a snapshot does not record rule order and this check cannot detect a reorder (item 9)
- Rule reordering: a `move-security-rules-by-id` operation exists; its shape is unverified
- Item 4 port (**live**): an export made with the in-tree JSON code produced the same bytes as the serde_json export for all seven collection files, and `diff` against the item 3 snapshot reported no differences. The in-tree parser rejects duplicate object keys (RFC 8259 says names SHOULD be unique; how serde_json handled them was not checked). The live export parsed every response without hitting one
- Numbers in snapshots: no collection file exported from the lab tenant holds a JSON number, so whether SCM returns floats in these collections is unverified. If it does, a snapshot written before item 4 can differ from a new export of the same config, because serde_json rewrote float spellings and the in-tree code keeps the server's text
- Unverified: create/update/delete request shapes, maximum `limit`, rate limits (none documented)

## Error handling

Each module that can fail in more than one way the caller cares about gets
its own hand-written error enum with `Display` and `std::error::Error` impls
(no `thiserror`): `HttpError`, `AuthError`, `ClientError`. Messages say what
failed and what to check, and include a truncated server body. They never
include secrets or tokens. At the top level (`main`, `export`, `diff`,
`import`, `probe`, `config`) errors are `error::Error`, built with `bail!`,
`Context::context`, and `?`. `json::ParseError` reports line and column only,
never the input text.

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
4. **Done (2026-12-04):** in-tree data model. Added `src/json.rs` (`Value`, strict RFC 8259 parser with line/column errors, compact and pretty serializer, exact number lexemes) and `src/error.rs` (`Error`, `Context`, `bail!`), ported every module and test, and removed `serde_json` and `anyhow`. `serde` stays until item 5 because `toml` deserializes config through it. A live read-only export after the port produced collection files byte-identical to the item 3 snapshot and diffed clean. The manifest now has sorted keys. Review fixes: `diff` fails on an unreadable or unparseable collection file instead of reading it as empty (only a missing file is empty), `\uXXXX` and surrogate-pair decoding have real escape tests, number and escape errors are tested with positions, and the token lifetime is capped at 24 h. Round 2: `diff` fails when a manifest folder has no directory, a collection item that is not an object is an error, manifest folder names must be plain directory names, diff labels escape control characters, and the duplicate-key parse error no longer includes the key. A live read-only export after these fixes was byte-identical to the earlier item 4 export and diffed clean against the item 3 snapshot. Round 3: the unified diff body is escaped like the labels, `printable()` also covers line separators and bidi format characters, `list_all` rejects non-object items, a nameless object no longer shares a key with one named `?`, manifest errors name the file path, and tests now cover unreadable collection files, non-RFC whitespace, raw DEL and C1 in strings, and the `tsg_id` header. Round 4: `printable()` moved to `src/text.rs` and now also covers server error bodies and `probe` output, manifest folder names with bidi or line-separator characters are rejected, an object without a `folder` field pairs with the copy naming the listed folder, the missing-newline marker is gone from modified objects, and tests pin the collection file bytes, canonicalization through `export()`, the order of a multi-level error chain, and the unqualified label. A live read-only export after these fixes was byte-identical to the round 3 export and diffed clean against the item 3 snapshot
5. YAML snapshots and config: snapshot files become `<folder>/<collection>.yaml` with an in-tree emitter and a parser for the subset we emit. The emitter quotes any string YAML could read as another type (`yes`, `no`, `on`, `off`, `null`, `~`, numbers, leading zeros, strings with `: ` or `#`, leading/trailing spaces). Same change replaces `toml` with a small config parser and `directories` with an XDG lookup
6. HTTP layer: HTTP/1.1 client over `rustls` implementing the existing `Transport` trait, timeouts, retry with backoff on 429/5xx. Drop `reqwest`
7. Client write operations: create, update by id, delete by id, list folders, move rule
8. Folder discovery through the setup API, parent folders before children, `--folder` filter. Keep only `container`/`cloud` entries, and add `Shared` explicitly because the listing does not include it. Folder names will then come from the API and become directory names, so check them with the same rule the manifest uses before `export` joins one onto `--out` (whether SCM allows `/` in a folder name is unverified)
9. Security rules: find out why most rules come back as stubs with no `action` or match fields (see "Stub security rules" above; a GET by id did not help, so check the rule type in the UI, other query parameters, and pan.dev release notes). Export must not be trusted for security rules until this is resolved. Pre and post are already separate collections. Rule order is meaningful, but `canonicalize` currently sorts rules by name, so snapshots lose it. Skip the sort for ordered collections and add a test that rule order survives export (first verify live that the listing returns rulebase order)
10. Canonicalization: confirm strip keys (`folder`, `snippet`, other read-only fields), canonicalize recursively, keep a `name -> id` map for the live side only (import needs target ids)
11. Diff: fix duplicate folder output, handle objects with no `name` (diff now fails on duplicate keys, which covers several nameless objects in one file but does not diff them), in-tree line diff (drop `similar`), split computation from rendering, support `tenant:<name>`
12. Import planner: `Plan` of create/update/delete/move ops; creates and updates in `EXPORT_PATHS` order, deletes reversed; refuse to delete objects still referenced
13. Import apply: print plan, confirm, execute, stop on first failure, report what was applied
14. Docs: README status and setup

Known issues outside the roadmap order: `main.rs` loads config before
dispatching, so `diff` fails without a config file even though it does not
need one; `export.rs` writes `exported_at` as `unix:<secs>` rather than RFC3339.
