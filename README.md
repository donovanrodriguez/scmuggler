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

scmuggler moves Palo Alto Strata Cloud Manager (SCM) configuration between
tenants. It exports a tenant to a directory of YAML files, compares
snapshots and live tenants, imports a snapshot into another tenant, and
converts a Panorama config into a snapshot.

## Features

- **Export** a whole tenant, or named folders or snippets, to plain YAML
  that diffs well in git (keep such a repository private, because a
  snapshot holds secrets).
- **Diff** two snapshots, a snapshot and a live tenant, or two tenants.
- **Import** a snapshot into a tenant. A dry run prints the plan; `--apply`
  prints the same plan, asks, and then sends it.
- **Convert** a Panorama running or candidate config (XML) into a snapshot
  that `diff` and `import` read.
- Covers folder and snippet config (objects, policy, network, identity,
  device settings, Prisma Access) and tenant-level products such as AI
  Security, Enterprise DLP, and Prisma SD-WAN. See
  [Coverage](docs/coverage.md).
- Keeps the secrets the API returns and the private keys of leaf
  certificates, and reads Panorama secrets that are under the default
  master key. [Limitations](#limitations) says what cannot be carried.

## Install

You need a Rust toolchain (1.88 or newer, from <https://rustup.rs>) and a C
compiler, which the TLS library needs.

```
git clone https://github.com/donovanrodriguez/scmuggler.git
cd scmuggler
cargo install --path .
scmuggler --version
```

`cargo build --release` leaves the binary in `target/release/scmuggler` if
you would rather not install it.

## Configuration

1. Create a service account for each tenant and give it a role
   (<https://pan.dev/scm/docs/service-accounts/>). Record the client secret
   when it is shown.
2. Copy `config.example.toml` to `~/.config/scmuggler/config.toml` and fill
   in each tenant:

   ```toml
   [tenants.prod]
   tsg_id = "1234567890"
   client_id = "svc-scmuggler@1234567890.iam.panserviceaccount.com"
   client_secret = "..."
   ```

3. Run `chmod 600` on the file. scmuggler refuses a config file with a
   secret that others can read.
4. Check the credentials with `scmuggler check --tenant prod`.

Secrets are read from this file only. Two products also need the tenant's
`region` in it; see [Config file](docs/commands.md#config-file).

## Usage

```
scmuggler folders --tenant prod                                # list the folders
scmuggler export --tenant prod --out ./snapshots/prod          # export every folder
scmuggler diff ./snapshots/prod ./snapshots/lab                # compare two snapshots
scmuggler diff ./snapshots/prod tenant:prod                    # snapshot against the live tenant
scmuggler import --tenant lab --from ./snapshots/prod          # print the plan, change nothing
scmuggler import --tenant lab --from ./snapshots/prod --apply  # print the plan, ask, then write
scmuggler convert --from panorama-running.xml --out ./pano     # Panorama XML to a snapshot
```

A `diff` prints one line per added (`A`), modified (`M`), and deleted (`D`)
object:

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

| Command | Purpose |
|---|---|
| [`tenants`](docs/commands.md#tenants) | List the tenants in the config file |
| [`check`](docs/commands.md#check) | Request a token for a tenant |
| [`probe`](docs/commands.md#probe) | Ask each endpoint once and print the shape of the answer |
| [`folders`](docs/commands.md#folders) | Print the tenant's folders as a tree |
| [`export`](docs/commands.md#export) | Write a snapshot of the tenant |
| [`diff`](docs/commands.md#diff) | Compare two snapshots or tenants |
| [`import`](docs/commands.md#import) | Make a tenant match a snapshot |
| [`convert`](docs/commands.md#convert) | Convert a Panorama config into a snapshot |

`scmuggler export --help` shows the flags of `export`, and so on for each
command. `-v` gives more output, and `-vv` and above add a trace of the
HTTP requests
([Request tracing](docs/tracing.md)).

## Safety

- `import` changes nothing without `--apply`, and `--apply` sends exactly
  the plan it printed.
- scmuggler never pushes config. Folder and snippet config is candidate
  config until you push it in SCM. AI Security changes take effect when
  they are applied, and for most other tenant-level products it is not
  known whether a push is needed. The plan says which applies.
- `import` never deletes a folder, a snippet, or a label.
- A snapshot and a saved plan hold the tenant's secrets. Treat them like the
  tenant's config. `diff` and `import` never print a secret.
- TLS certificates are always verified.

See [Import safety](docs/import-safety.md) for what a plan leaves out and
how an apply ends.

## Prepare a migration

Some things have to be collected or set up by hand before an import can be
complete.

- **Panorama secrets and private keys.** `convert` reads the secrets and
  private keys that are under Panorama's default master key and carries
  them into the snapshot. With another master key they cannot be read: have
  the clear secrets ready, and export each certificate that needs its key
  from Panorama with the key (PEM).
- **CA certificates.** SCM gives out the private key of a leaf certificate
  but never the key of a CA certificate, so have the key files of your CAs
  ready (the forward trust CA, for one). A CA that SCM made itself has no
  key file: the target tenant keeps its own, and clients have to trust
  that one.
- **Key files at import.** `import --apply` asks for a key file for each
  certificate it creates without a key, when the snapshot uses that
  certificate for decryption, a TLS service profile, GlobalProtect cookies,
  or an IKE gateway and the command runs at a terminal, also with `--yes`.
  What uses the certificate is written in the same run. With an empty
  answer, or without a terminal, the certificate is created without its
  key and what needs the key is left out.
- **Local user passwords.** The API never returns a password, so an import
  gives each local user it creates a new random password and names the file
  it wrote them to. Hand the passwords out or reset them, and delete the
  file.
- **SD-WAN IPsec keys.** The API never returns the pre-shared key of a
  Prisma SD-WAN IPsec profile, so an import gives each profile it creates
  a new random key and writes it to the same file as the passwords. Set
  that key on the other end of each tunnel that is not managed by the
  tenant. A profile the tenant already has keeps its key.
- **Secrets between tenants.** SCM returns most secrets encrypted, and
  only the tenant that stored one takes it back. For an import into
  another tenant, a dry run writes `missing-secrets.yaml` into the snapshot
  directory with one empty line per secret (RADIUS, LDAP, IKE pre-shared
  keys, and so on). Fill in the values and run the import again; an object
  whose secret is still empty is left out. The secrets of tenant-level
  objects (SD-WAN and log forwarding profiles, for example) come from the
  same file when the API lists them masked. See
  [Missing secrets](docs/commands.md#missing-secrets).
- **Other secrets the API hides.** A profile that authenticates with a
  certificate, or uses a second secret, is not created, and the plan says
  so. Create it by hand.
- **Files the API does not give back.** A DLP document type is made from
  training documents, and a Prisma Access Browser rule can use an uploaded
  logo, icon, background image, PAC file, or license text. Have them
  ready: `import --apply` asks for each file at a terminal, and
  `missing-secrets.yaml` takes the paths.
- **Access.** Each tenant needs a service account whose role covers what
  you move, and the target tenant needs the licenses for the products in
  the snapshot.
- **Mobile Users setup.** Run through the initial Mobile Users setup in
  the target tenant in SCM before the import. Until then the tenant has no Mobile Users
  infrastructure settings and locations, and the ones in the snapshot
  have nowhere to go.
- **Folders and firewalls.** The Prisma Access folders exist only once the
  product is set up, and firewalls are onboarded and moved into their
  folders in SCM.
- **A backup and a review.** Export the target tenant before an apply, read
  the plan, and review and push the candidate config in SCM afterwards.

## Limitations

- scmuggler never pushes config, and it never deletes a folder, a snippet,
  a label, or an SD-WAN site.
- Devices, device onboarding, and licenses are not moved.
- Config that SCM ships with (predefined and read-only snippets and
  objects) is never written.
- Secrets the API does not return cannot be copied. A local user and an
  SD-WAN IPsec profile with a pre-shared key are created with a new
  password or key. An SD-WAN IPsec profile that uses a certificate, a
  post-quantum key, or XAuth is not created. Any other tenant-level secret
  that the API lists masked is written only with a value you put into
  `missing-secrets.yaml`.
- The API gives out the private key of a leaf certificate but never the
  key of a CA certificate, so that key has to come from a file.
- The API keeps the private key of an imported certificate only when a CA
  with the name of its issuer is in the tenant. Where the target keeps its
  own CA, a certificate that another CA issued is not replaced, and the
  plan says so.
- A DLP document type needs its training files, and a browser rule that
  uses an uploaded file needs that file again in another tenant, because
  the API never gives such files back. The icon of a browser shortcut or
  application has no upload request, so it is left out in another tenant.
  A DLP EDM dataset cannot be created through the API and a GlobalProtect
  agent profile cannot be updated through it; the plan and the closing
  report list both under "To do by hand in the product".
- NAT, PBF, DoS protection, SD-WAN, and packet broker rules cannot be
  moved through the API. To change their order, `import` deletes the rules
  that are in the way and creates them again, each delete right before its
  create.
- When an object is left out, what names it is left out too, each with a
  line in the plan.
- Panorama secrets and private keys under a master key other than the
  default cannot be read.
- Support for the ZTNA Connector, TLS Protect Cloud, AIRS model security,
  and Secure Agentless Access is experimental: it was built from the API
  specs and never ran against a tenant that has the product.

[Limitations](docs/limitations.md) has the full list.

## Documentation

- [Commands](docs/commands.md): every command with its flags, examples, and
  exit codes
- [Coverage](docs/coverage.md): what is read and written, and what was
  tested against a real tenant
- [Snapshot format](docs/snapshot-format.md): the manifest, the collection
  files, and the YAML subset
- [Collections](docs/collections.md): the collections of the config API
- [Tenant-level config](docs/tenant-level.md): AI Security and the other
  tenant-level products
- [Import safety](docs/import-safety.md): what a plan never contains and
  how an apply runs
- [Request tracing](docs/tracing.md): the trace flags and what is safe to
  share
- [Network access](docs/network.md): hosts, TLS, proxies, timeouts, and
  retries

## Development

```
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The tests open no network connection and need no tenant.

## License

scmuggler is released under the MIT license. See [LICENSE](LICENSE).
