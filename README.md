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
snapshots or live tenants, and imports a snapshot into another tenant. It
also converts a Panorama config into a snapshot. Next to the folder config it
handles tenant-level config such as the AI Security (Prisma AIRS) profiles
and custom topics (see [Tenant-level config](docs/tenant-level.md)).

## Build and install

scmuggler is built from source with Cargo. You need:

- a Rust toolchain with Cargo, for example from <https://rustup.rs>. Rust 1.88
  is the oldest version that works (the dependencies need it); the tests
  pass with 1.88 and with 1.100 on Linux.
- a C compiler (`gcc` or `clang`), because the TLS library's cryptography
  (aws-lc-rs) is compiled from C. On Linux with GCC it builds without CMake
  and without other system libraries.
- network access to crates.io for the first build, which downloads the
  dependencies.

```
git clone https://github.com/donovanrodriguez/scmuggler.git
cd scmuggler
cargo build --release          # the binary is target/release/scmuggler
./target/release/scmuggler --version
cargo install --path .         # optional: install into ~/.cargo/bin
```

The release binary is about 8 MB and needs nothing else at run time but the
system's CA certificates. To update, pull and build again. `cargo test` runs
the test suite, which never contacts a tenant.

## Setup

1. Create a service account for each tenant and assign it a role, as
   described at <https://pan.dev/scm/docs/service-accounts/>. Record the
   client secret when it is shown, because it cannot be read again. Which
   role is the smallest one that works was not determined.
2. Copy `config.example.toml` to `~/.config/scmuggler/config.toml`, or to
   `$XDG_CONFIG_HOME/scmuggler/config.toml` when that variable holds an
   absolute path. Fill in each tenant's TSG ID, client ID, and client secret:

   ```toml
   [tenants.prod]
   tsg_id = "1234567890"
   client_id = "svc-scmuggler@1234567890.iam.panserviceaccount.com"
   client_secret = "..."
   ```

   The same location is used on every operating system. To use another file,
   pass `-c <FILE>` or `--config <FILE>` to any command.

   A tenant may also have `region = "americas"` (or `europe`, `de`, `uk`, and
   so on): the region the tenant was set up in. The ZTNA Connector API and
   the compliance framework API want it in the `x-panw-region` header, and
   scmuggler does not look it up (the Aggregate Monitoring APIs list the
   tenant hierarchy with its region). Without it those two products are not
   asked and are recorded as not available, with a warning.
3. Make the file readable by you alone: `chmod 600` it. On Linux and macOS
   scmuggler refuses a config file that holds a secret (any key whose name
   contains `secret`) when group or others can read it, or when its
   directory can be written by group or others; other systems are not
   checked. Secrets are read from this file only, never from the environment,
   and never go into this repository.
4. Check the credentials with `scmuggler check --tenant prod`.

The config file is read with a small TOML parser. It accepts
`[tenants.<name>]` tables, quoted string values, and comments. Arrays, inline
tables, multi-line strings, floats, and dates are errors anywhere in the file,
also under a key scmuggler does not use. An error names the file, the line,
and the column, and never quotes the file.

## Quick start

```
scmuggler check --tenant prod                                  # check the credentials
scmuggler folders --tenant prod                                # list the folders
scmuggler export --tenant prod --out ./snapshots/prod          # every folder
scmuggler diff ./snapshots/prod ./snapshots/lab                # two snapshots
scmuggler diff ./snapshots/prod tenant:prod                    # snapshot against the live tenant
scmuggler import --tenant lab --from ./snapshots/prod          # print the plan, change nothing
scmuggler import --tenant lab --from ./snapshots/prod --apply  # print the plan, ask, then write
scmuggler convert --from panorama-running.xml --out ./pano-snapshot  # Panorama XML to a snapshot
```

An export leaves out what SCM ships with (predefined and read-only snippets
and their objects, predefined DLP patterns, posture checks, and the like),
which cannot be written through the API. `scmuggler export --tenant prod
--out ./snapshots/prod-full --with-predefined` keeps it; see
[Predefined content](docs/commands.md#predefined-content).

A `diff` prints one line per added (`A`), modified (`M`), and deleted (`D`)
object, with a unified diff for a modified one:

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

## Commands

`scmuggler --help` lists the commands, a command's own help (`scmuggler export
--help`, for example) shows its flags, and `scmuggler --version` prints the
version. Every command except `tenants`, `convert`, and a `diff` of two
directories contacts the tenant, and only `import --apply` changes anything
there.

| Command | Purpose | Details |
|---|---|---|
| `tenants` | Lists the tenant names in the config file | [tenants](docs/commands.md#tenants) |
| `check` | Requests an OAuth2 token for a tenant and prints how long it is valid | [check](docs/commands.md#check) |
| `probe` | Sends one small read request to each endpoint and prints the shape of the response | [probe](docs/commands.md#probe) |
| `folders` | Prints the tenant's config folders as a tree | [folders](docs/commands.md#folders) |
| `export` | Writes a snapshot of the tenant into a directory | [export](docs/commands.md#export) |
| `diff` | Compares two sides, each a snapshot directory or `tenant:<name>` | [diff](docs/commands.md#diff) |
| `import` | Makes a tenant match a snapshot; a dry run without `--apply` | [import](docs/commands.md#import) |
| `convert` | Converts a Panorama config into a snapshot directory | [convert](docs/commands.md#convert) |

The [exit codes](docs/commands.md#exit-codes) are listed with the commands.

## Safety

- `import` without `--apply` changes nothing. With `--apply` the plan is
  printed before the question and before the first write request, and
  exactly that plan is sent. The plan names every operation; `-v` adds the
  body of each create.
- scmuggler never pushes config. The changes are candidate config until you
  review and push them in SCM. AI Security changes are the exception: they
  are in effect as soon as they are applied.
- `import` never deletes a folder, a snippet, or a label.
- A snapshot holds the tenant's secrets (the form SCM stores them in,
  local user password hashes, and tenant-level secret fields), so
  treat it like the tenant's config (see
  [Secrets](docs/commands.md#secrets)). `diff` and `import` never print
  them.
- The server certificate is always checked against the operating system's
  trust store and against the host name. There is no option to skip the
  check.

[Import safety](docs/import-safety.md) describes what a plan leaves out, how
an apply ends, and what an apply does not protect against.

## Limitations

These are the limits that matter most for a move from one tenant to another
or from Panorama. [Limitations](docs/limitations.md) has the full list.

- Nothing has been imported into a second tenant yet. Every round trip so
  far went back into the tenant it was exported from, so it is not known
  whether a tenant accepts the encrypted secrets (`-AQ==...`) that another
  tenant stored.
- Some secrets cannot be read through the API and are never in a snapshot:
  the pre-shared key of a Prisma SD-WAN IPsec profile, a secret a listing
  only flags as present, and the password of a local user (the snapshot
  holds its hash, which the API does not take back). `import` creates a
  missing local user with a new random password and writes the passwords
  to a file only you can read. It does not create or update the other
  objects and says so in the plan.
- A leaf certificate is exported and created with its private key. The
  API never gives out the key of a CA certificate, so that key has to come
  from a file (see below). A certificate is never updated: one that
  differs is reported and left.
- When an object is left out, what names it is left out too, each with a
  line in the plan, so an apply does not stop at a refused request. Run the
  import again after you created the missing object.
- A few collections are exported and never written, because a change
  provisions infrastructure or the API gives no usable write request (the
  decryption settings and bandwidth allocations, for example).
- NAT, PBF, DoS protection, SD-WAN, and packet broker rules cannot be
  reordered through the API. A new rulebase is created in order; a
  different order among existing rules is reported and left.
- Devices, device onboarding, and licenses are not moved, and scmuggler
  never pushes config.
- Six product APIs were built from their specs alone, because the test
  tenant has no license for them ([Coverage](docs/coverage.md)).

## Preparation outside scmuggler

Some things have to be collected or set up by hand before an import can be
complete.

- **Panorama certificates with private keys.** A Panorama config holds each
  private key encrypted under Panorama's master key, which scmuggler cannot
  read, so `convert` carries the certificate without its key. Before the
  move, export every certificate that needs its key from Panorama with the
  key (PEM). `import --apply` asks for those key files, one certificate
  after the other, when it runs at a terminal without `--yes`. It asks for
  certificates used for decryption (forward trust and inbound inspection),
  TLS service profiles, and GlobalProtect cookies. A certificate that only
  an IKE gateway uses is not asked for; import that one with its key in SCM
  before the import.
- **CA certificates between SCM tenants.** SCM gives out the private key
  of a leaf certificate and never the key of a CA certificate, so have the
  key files of your CAs (the forward trust CA, for one) ready in the same
  way.
- **Local user passwords.** An import gives each local user it creates a
  new random password and names the file it wrote them to. Hand the
  passwords out or reset them, and delete the file.
- **SD-WAN IPsec keys and other secrets the API hides.** Take the values
  from your own records, or plan to set a new key on both ends of each
  tunnel.
- **Secrets in a Panorama config.** Pre-shared keys, RADIUS and TACACS+
  secrets, and passwords are encrypted under Panorama's master key too. Have
  the clear values ready to enter in SCM.
- **Access.** Each tenant needs a service account whose role covers what
  you move, and the target tenant needs the licenses for the products in
  the snapshot. Two product APIs also need the tenant's `region` in the
  config file ([Tenant-level config](docs/tenant-level.md)).
- **Folders and firewalls.** The Prisma Access folders exist only once the
  product is set up, and firewalls are onboarded and moved into their
  folders in SCM. A port that a folder above already assigns cannot be
  assigned again below it; `import` reports such an interface.
- **A backup and a review.** Export the target tenant before an apply, read
  the plan, and review and push the candidate config in SCM afterwards.

## Troubleshooting

When a command fails against an API, a trace of its HTTP requests shows what
was asked and what came back. Every command takes `-v`. A single `-v` makes
`diff` print the `?` and `=` lines it leaves out by default, `import` print
its full plan, progress, and report, and `convert` list what it did not
convert; from
`-vv` on it adds a trace of the requests, up to `-vvvv`, and `--trace-file`
writes the trace to a file:

```bash
scmuggler export --tenant lab --out ./snapshot -vv
scmuggler export --tenant lab --out ./snapshot -vvv --trace-file ./trace.jsonl
scmuggler import --tenant lab --from ./snapshot -vvvv --trace-file ./trace.jsonl
```

A trace of `-vv` or `-vvv` holds no config value, but it does hold names, so
read the file once before you send it. A trace of `-vvvv` holds tenant config;
use it for your own debugging. No level writes a token.
[Request tracing](docs/tracing.md) has the details.

## Documentation

- [Commands](docs/commands.md): every command with its flags, examples, and
  exit codes
- [Coverage](docs/coverage.md): what is read and written, and what was
  tested against a real tenant
- [Snapshot format](docs/snapshot-format.md): the manifest, the collection
  files, and the YAML subset
- [Collections](docs/collections.md): the collections of the config API,
  settings objects, and folder and snippet definitions
- [Tenant-level config](docs/tenant-level.md): AI Security, the other
  tenant-level products, and the products built from the specs alone
- [Import safety](docs/import-safety.md): what a plan never contains and how
  an apply runs
- [Request tracing](docs/tracing.md): the trace flags and what is safe to
  share
- [Network access](docs/network.md): hosts, TLS, proxies, timeouts, and
  retries
- [Limitations](docs/limitations.md): the known limits

## Development

```
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The tests open no network connection and need no tenant. About 80 of them
run export, diff, and import against a model of the API with generated
rules and objects; they take most of the test time (about 100 s of CPU time,
spread over the test threads).
