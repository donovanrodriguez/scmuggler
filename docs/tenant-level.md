# Tenant-level config

This page describes the config that belongs to no folder: AI Security
(Prisma AIRS), the other tenant-level products that the lab tenant
answered, and the products that are built from their API specs alone.

## AI Security

scmuggler exports, compares, and imports two kinds of Prisma AIRS management
config: custom topics and AI security profiles. They belong to the tenant and
to no folder, so they live in their own part of a snapshot:

```text
tenant/airs/topics.yaml
tenant/airs/profiles.yaml
```

```yaml
- description: Questions about unreleased products
  examples:
    - When does the next model ship?
  topic_name: unreleased-products
```

The points below describe how scmuggler treats this config.

- No extra setup is needed. The service account and token of the tenant are
  used. When the API answers HTTP 403 or 404, the export prints a warning,
  records AI Security as not available in the manifest, and goes on. That is
  what a tenant without the product is expected to answer; it was not seen
  on a real tenant. A re-export into a snapshot that already holds AI
  Security files fails on such an answer and leaves the snapshot as it was,
  because a passing authorization failure looks the same. Export to another
  directory if the tenant no longer has the product.
- A topic or profile is identified by its name. Ids, revision numbers,
  timestamps, and the names of the users who changed it are not written to
  the snapshot.
- The API keeps every revision of a profile. The snapshot holds the latest
  one. An update through `import` adds a revision, as the API does for every
  change. A delete removes every revision, the oldest first, and the plan
  shows one `delete ... (revision N)` line for each.
- A profile names its custom topics. `import` creates a topic before the
  profile that names it and deletes it after that profile. The API refuses
  to delete a topic while any stored revision of a profile names it, so
  `import` does not plan such a delete and prints a `?` line that says why.
- `diff` and `import` print these objects as
  `tenant airs/profiles/<name>` and `tenant airs/topics/<name>`. A snapshot
  from an older version has no AI Security data, so `diff` prints one line
  that starts with `? tenant airs` and `import` plans nothing for it.
- `--folder` on `export` or `diff` leaves AI Security out.
- AI Security changes take effect when they are applied. There is no
  candidate config and no push for them. The plan, the confirmation
  question, and the closing report say so, and the report says that a change
  whose outcome is unknown may already be in effect.
- A snapshot from a newer version can hold files of an API this version does
  not know. `diff` and `import` print a `? tenant <api>` line for them and
  do not read them.

These limits apply.

- API keys are never read or exported. Customer apps, DLP profiles, and
  deployment profiles are not exported.
- A profile that names DLP data profiles carries their ids as the source
  tenant has them, so such a profile is written only into the tenant the
  snapshot was exported from.
- A topic keeps only `topic_name`, `active`, `description`, and `examples`,
  and a profile only `profile_name`, `active`, and `policy`, so a key the
  server adds later does not reach a snapshot.
- No flag exports or imports only the AI Security config.
- `probe` does not ask the AI Security endpoints.
- Where the SCM config API manages the "AI Security profile" that a security
  profile group can name was not found, and profile groups are not exported.

## Other tenant-level products

Next to AI Security, an export of every folder reads the config of five more
products that belong to the tenant and to no folder. Each one has a
directory of its own:

| Directory | Product | Files |
|---|---|---|
| `tenant/dlp` | Enterprise DLP | `data-patterns`, `dictionaries`, `document-types`, `edm-datasets`, `data-profiles`, `data-filtering-profiles`, `peripherals`, `endpoint-policies`, `ocr` |
| `tenant/iot` | Device Security (IoT) | `groups`, `sites`, `network-segments`, `subnets`, `custom-attributes` |
| `tenant/log-forwarding` | Strata Logging Service log forwarding | `syslog-profiles`, `https-profiles`, `email-profiles` |
| `tenant/posture` | posture checks | `checks` |
| `tenant/iam` | Identity and Access Management | `custom-roles` |

The same service account and token are used. A product the tenant does not
have, or that the service account has no role for, is taken to answer HTTP
403 or 404 (the lab tenant answered 403 for several products it lacks); the
export then prints a warning, records the product as not available, and
goes on, as for AI Security. Any other answer, such as HTTP 503, stops the
export with the server's text. A first listing that answers HTTP 401 with a fresh token
counts as not available too, and a product the tenant's subscription does
not list is not asked at all (see "Licensed products and --tenant-api" in
[commands.md](commands.md#licensed-products-and---tenant-api)).

`diff` prints these objects as `tenant <product>/<collection>/<name>`, and a
snapshot from a version before them gets one `? tenant <product>` line.
`import` writes them with these rules.

- Predefined objects are exported and compared and never written: the
  predefined DLP patterns, data profiles, and dictionaries, DLP objects that
  a parent tenant manages, and the predefined posture checks.
- A DLP dictionary is sent as a file: `import` uploads the keywords the
  snapshot holds. Data profiles and data filtering profiles are created and
  updated and never deleted (the API answers a delete of a data profile and
  keeps the profile). SCM makes the data filtering profile of a new data
  profile itself, and `import` then updates that one. The OCR settings are
  only updated. EDM datasets are never written, because the API has no request
  that creates one.
- A DLP document type is made from training files that the API never gives
  back. A new one needs the path of each file: an `import --apply` at a
  terminal asks for it, and `missing-secrets.yaml` takes it under `tenant
  dlp/document-types/<name>/training_files.<part>`, where the part is `file`
  for a fingerprint and `positive` and `negative` for a classifier. The plan
  names every file it reads and sends. An update sends no file. When the API
  refuses a file it keeps an untrained document type, which `import` deletes
  again.
- Device Security network segments, sites, subnets, groups, and custom
  attributes are created, updated, and deleted. A snapshot leaves out the
  firewalls of a segment (listed by serial number), so an update of a segment
  sends the tenant's own list back. The values of a custom attribute name
  their saved filters by name; a filter has to exist in the tenant.
- A DLP data profile, endpoint policy, or data filtering profile names
  other DLP objects. A snapshot holds their names and an import puts the
  ids of the target tenant back. A name that a data pattern, a dictionary,
  and a document type share is stored with its kind in front
  (`dictionaries/HR`). An object that still holds an id (of a directory
  user or group, for example) is written only into the tenant it came from.
- A Device Security segment or subnet names its site by the site's name, and
  a site names its group by name. A group that a site still names is not
  deleted. An update of a group that the snapshot holds at the top sends an
  empty parent, which the API takes as a move to the top-level group.
- A delete that an object the import leaves in place still names is a plan
  problem: an object of a collection that is never deleted (a DLP data
  profile, for example), a locked object, or an object the plan holds back
  for another reason. A DLP pattern that a data profile names by id is
  therefore never deleted.
- The tokens and passwords of log forwarding profiles are in the snapshot
  as the API lists them (see [Secrets](commands.md#secrets)). `import`
  sends one back when the API lists it as text. A masked or encrypted one
  comes from `missing-secrets.yaml`. The URI of an HTTPS log forwarding
  profile is a secret field like a token, so the plan shows its host and
  not the URI.
- The serial number of a DLP peripheral is exported and written like the
  rest of the rule.
- Custom roles are created and updated and never deleted. A role that
  belongs to another tenant service group (an ancestor) is shown with
  `inherited_from` and never written. A role that grants `iam` permissions
  gets a `?` line in the plan that names them, and the plan, the question,
  and the report say that these operations change who can do what in the
  tenant.
- An object that a remaining DLP object names by id (a pattern a data
  profile uses, for example) is not deleted.
- Data patterns and data profiles that the server keeps as deleted are left
  out of a snapshot.
- The listing of posture checks leaves out the `data` of a check (seen on
  the lab tenant), so each custom check is also read by id. Predefined
  checks are kept as listed.
- A posture check is identified by its name, management type, and object
  type, shown as `tenant posture/checks/<name> (<management type>, <object
  type>)`, because the API lists one name for several platforms. Predefined
  copies that share all three are kept and matched by their content.
- Service accounts, access policies, SSO users, and tenant service groups
  are not read: they issue credentials, grant access to people, or change
  the tenant.
- A snapshot holds personal data from these products: the keywords of DLP
  dictionaries, the directory users and groups that DLP endpoint policies
  name, and the addresses of email log forwarding profiles. Treat it as you
  treat the tenant.
- No API spec of these products describes a push. The plan says that it is
  not known whether a change needs one.

## Products built from the specs alone

An export of every folder also asks nine product APIs that were built from
the OpenAPI specs. The lab tenant refused one list request to each of them
at first, so their list shapes, keys, and write requests come from the specs.
Five of them have answered a lab tenant since. Prisma SD-WAN, the ADNS
resolver, the compliance frameworks, and Prisma Access Browser were written
through `import`, and AIRS red teaming was read (its license had expired, so
the API refused writes). Treat a snapshot of the other four, and an import
into them, as unverified until you have checked it against your tenant.

| Directory | Product | Files |
|---|---|---|
| `tenant/adns` | Advanced DNS Security resolver | `ca-certs`, `edls`, `custom-fqdns`, `internal-domains`, `misconfigured-domains`, `profiles`, `connection-sources`, `connection-source-subnets`, `security-policy-rules` |
| `tenant/agentless-access` | Secure Agentless Access | `application-profiles`, `applications`, `application-groups`, `application-policies` |
| `tenant/compliance` | compliance frameworks | `definitions` |
| `tenant/ztna-connector` | ZTNA Connector | `connector-groups`, `connectors`, `applications`, `subnets`, `wildcards` |
| `tenant/airs-model-security` | AIRS model security | `security-groups`, `supply-chain-security-groups` (with their member groups), `custom-rules`, `rule-instances` (the rules of each security group with their state), `custom-rule-assignments` |
| `tenant/airs-red-teaming` | AIRS red teaming | `adapters`, `targets`, `property-names`, `property-values`, `custom-prompt-sets`, `custom-prompts` |
| `tenant/browser` | Prisma Access Browser | `user-groups`, `user-group-members`, `tags`, `applications`, `catalog-applications`, `application-groups`, `device-groups`, `cloud-storage`, `sign-in-policy`, `security-policy`, `access-and-data-policy`, `customization-policy`, and the order of each policy (`sign-in-policy-order` and so on) |
| `tenant/tls-protect` | TLS Protect Cloud | `tags`, `issuer-policies`, `tag-values`, `issuing-templates`, `request-approval-rules`, `revocation-approval-rules`, `auto-renewal`, `expiration-notifications`, `updates-config` |
| `tenant/sdwan` | Prisma SD-WAN | 55 tenant-scoped families, among them the policy sets and policy set stacks, prefixes, zones, contexts, IPFIX, DNS service, path groups, WAN networks, VRF contexts, probes, service labels, endpoints, and binding maps, and `sites`; the rules of the network, priority, NAT, security, and performance policy sets (`networkpolicyrules`, `prioritypolicyrules`, `natpolicyrules`, `ngfwsecuritypolicyrules`, `perfmgmtpolicyrules`); and the rule order of the NAT, security, and performance sets (`natpolicyset-order`, `ngfwsecuritypolicyset-order`, `perfmgmtpolicyset-order`). Also the legacy and event policies (`securitypolicysets`, `securitypolicyrules`, `securitypolicyset-order`, `policysets`, `policyrules`, `eventcorrelationpolicysets`, `eventcorrelationpolicyrules`, `eventcorrelationpolicyset-order`), `sites-service-binding` (the service binding map each site uses), `enterpriseprefixset`, `appdefs-custom` (the application definitions a tenant made), and 21 files of config below a site, each named `site-...` (WAN interfaces, LAN networks, DHCP servers, hub and spoke clusters, zones, the prefixes of the five local prefix kinds, prefix filters, multicast, ADEM, device ID, extensions, path prefix distribution, Prisma Access config, and ciphers) |

What differs from the products above:

- Nothing says what these APIs answer a tenant that does not have the
  product. The lab tenant got HTTP 403, 404, 400, 424, and 503 from them. So
  for the four products that never answered, a list request that fails, or
  whose answer scmuggler cannot read, is recorded as not available with a
  warning that holds the status or the reason, and the export goes on. A
  network error, an authentication failure, and HTTP 429 still stop the
  export. For the five
  that were seen to answer, only HTTP 403 and 404 (and HTTP 400 of
  the SD-WAN profile call) mean that the product or one of its collections
  is not there; a server error stops the export. Each product costs a tenant
  without it one request (two for Prisma SD-WAN). A collection that the
  snapshot in `--out` already holds stops the export when it turns
  unavailable, as for every other product.
- A resolver connection source whose `type` is anything but `Custom`, or that
  has no `type`, is exported and compared and never written. The same holds
  for a browser user group without a `provider`. A source that scmuggler made
  was listed as `Custom` on the lab tenant.
- The ZTNA Connector and the compliance frameworks need `region` in the
  config file (see [Config file](commands.md#config-file)). scmuggler does not look it
  up; the Aggregate Monitoring APIs list the tenant hierarchy with it.
- Where a listing names another object by its id, a snapshot holds that
  object's name, and an import puts the id of the target tenant back. A
  resolver connection source names its profile this way, an agentless
  application group its applications, a ZTNA application its connector
  groups, and an SD-WAN policy set stack its policy sets. An id that no
  listing resolves stays as it is, and such an object is written only into
  the tenant it was exported from, or not at all.
- A listing that says an object has a secret without showing it (a resolver
  EDL with a password, an agentless application with a password or key) puts
  `<secret not exported>` into the snapshot. `import` writes that object only
  with the secret from `missing-secrets.yaml`. The same holds for a secret
  that the API masks: the secret variables of a red teaming adapter, the
  credentials of a red teaming target, and the client secret of a browser
  cloud storage integration. The serial numbers a browser device group lists
  are hidden, and such a group is never written.
- A resolver CA certificate and a custom FQDN list are sent as files, made
  from the snapshot. A certificate cannot be changed, only created and
  deleted. An FQDN list that an export could read only in part is not sent,
  because an upload replaces the whole list.
- Exported and compared, and never written: the issuing templates and the
  approval rules of TLS Protect Cloud, which name accounts, people, or
  workspaces by ids that no listing gives a name for. A rule instance of AIRS
  model security is only changed, because the API makes it with its group or
  with the assignment of a custom rule. Properties of red teaming prompts and
  their values are only created, because the API has no other request for
  them.
- A resolver profile with a category override names the category by an id
  of the tenant's catalog. scmuggler reads the catalog for its names, so a
  snapshot holds the category's name and a write carries the id the target
  tenant gives that name.
- A resolver subnet is created under its connection source. It is used only
  after someone opened its verification address, which the resolver shows,
  from that network, and the plan says so. A subnet larger than /28 needs a
  verified one first. DNS security policy rules are written in the order of
  their priority.
- A ZTNA connector is created with its name, its description, and its group,
  and its virtual machine then has to be deployed with the token the product
  shows for it. A connector is never deleted.
- Of TLS Protect Cloud a snapshot holds config without the ids of accounts,
  workspaces, applications, teams, and people. An approval rule therefore has
  its name, type, priority, and thresholds, and not its approvers, conditions,
  or exceptions. An update of the expiration notifications sends the tenant's
  own additional recipients back. The three settings objects (`auto-renewal`,
  `expiration-notifications`, `updates-config`) are one item each, named
  `settings`, and are only updated.
- A Prisma Access Browser snapshot is the draft configuration, which all
  admins of the tenant share, so it may hold another admin's edits that
  were never published. The service account needs the role Super User or
  View-Only Administrator; the guide of that API says that any other gets
  HTTP 403 for every call, and that the API allows 600 requests a minute and
  then blocks for one to two minutes without a `Retry-After`, which is
  longer than scmuggler waits.
- The applications of the browser's catalog (the types `catalog` and
  `localdesktopcatalog`, and any type other than the four a tenant can create)
  are content the vendor ships: an export leaves them out unless
  `--with-predefined` is given. One tenant listed 75,915 applications, of
  which 6 were its own. The listing is read 1,000 at a time. A catalog
  application whose classification or tags someone changed is in
  `catalog-applications.yaml` with just those two, and an import sets them in
  the target tenant.
- An application of the browser's catalog keeps only its name, type,
  classification, and tags in a snapshot, because the catalog changes on
  its own. An application group whose applications are all of the catalog
  is never written: the product manages two such groups itself and no field
  tells them apart from one you made. A tag that an application carries is
  not deleted (the plan fails and names the application), and a tag under a
  new name is a delete and a create, which takes it off its applications.
- Of the ZTNA Connector: an application whose `spec` names another FQDN is
  not updated, because the update request cannot change it. A plan with
  more than one application delete gets a `?` line, because the admin guide
  asks for 30 seconds between two deletes and scmuggler does not wait. A
  wildcard that is created or deleted gets a `?` line, because that can set
  off a commit on the Prisma Access side.
- Of Secure Agentless Access: the subdomain of a web application is kept as
  `assigned_subdomain` and sent as `subdomain`, on the reading that they are
  one value. An update of an application that a group lists gets a `?` line,
  because the request holds no group list and may take it out of its groups.
- A browser policy is exported as its rules and sections with the scope and
  the settings of each rule, which scmuggler reads from the rule's own answer,
  and a second file (`sign-in-policy-order`, for example) holds their order.
  Users (by email address), user groups, device groups, applications,
  application groups, and DLP profiles are names, and an import puts the ids
  of the target tenant back. A baseline rule is changed and never created or
  deleted, and it is the tenant's baseline under whatever name it has there:
  a baseline and an ordinary rule of one name are two rules, `diff` shows
  them as a `D` and an `A` line, and the ordinary one is created by a later
  import, once the baseline has its new name. A rule can name an uploaded file by its id: a company logo, a browser
  icon, a background image, a PAC file, a license text, or a web app icon.
  The API takes such a file and never gives it back, so for another tenant
  you name the file: `import --apply` asks for its path at a terminal, and a
  dry run writes a line for it into `missing-secrets.yaml` of the snapshot
  (`tenant browser/<policy>/<rule>/uploaded_files.<place>`), which takes the
  path. The plan names each file it reads, and the apply uploads it and puts
  the new id into the rule. Without the file the rule is left out with a `?`
  line. Where the tenant's rule already has a file in that place, its file
  stays, and `diff` between two tenants takes a file in the same place on
  both sides for no difference, because each tenant gives the file an id of
  its own. The icon of a shortcut has no upload request, so another tenant gets
  the rule without that icon. The plan does not mention it.
- The value of a custom HTTP header, the extra user agent text, the
  configuration of a forced extension, the value of an enterprise browser
  policy, and the two preference texts of a browser rule are secret fields:
  they are in the snapshot as listed, `diff` prints `<secret>` for them, and
  an import sends them.
- A supply chain security group has its member groups from the answer by id,
  and an import sends its name and description alone. A red teaming adapter
  has its script, which is a secret field because code can hold a credential,
  and a target has its connection settings.
- Writes to Prisma Access Browser change its draft, and writes to a
  compliance framework land in a revision that is not released. scmuggler
  never publishes or releases. The plan, the question before an apply, and
  the report say so.
- Predefined and default objects are never written: read-only resolver and
  agentless profiles, the compliance frameworks of Palo Alto Networks, browser
  user groups of the identity provider, and the SD-WAN objects a listing marks
  as default or predefined.
- A planned create or update of an agentless application policy, or of a
  ZTNA application, subnet, or wildcard, gets a `?` line that says it
  changes who or what can be reached. The operation stays in the plan.
- A URL with a user and password in it (a resolver EDL, an SD-WAN liveness
  probe), also in the forms `scheme:/user:pw@host` and `//user:pw@host`, and
  a URL with a query, fragment, or path parameter named like a credential is
  a secret: `diff` and a plan print `<secret>` for it, and a plan names its
  host. A name counts, percent-decoded and in any letter case, when it holds
  `token`, `secret`, `password`, `passwd`, `passphrase`, `credential`,
  `apikey`, `accesskey`, `privatekey`, `authkey`, `signature`, `sessionid`,
  `authorization`, `jwt`, `bearer`, `passcode`, or `sessid` anywhere (`authToken`,
  `clientSecret`, `userpassword`, `%74oken`, `%u0074oken`), or when one of
  its parts, split at every character that is no letter or digit and where
  a lower case letter or digit is followed by an upper case one, is `key`,
  `sig`, `auth`, `pwd`, `pass`, `pw`, or `sid` (`api_key`, `X-Amz-Sig`). `keyword`,
  `design`, `author`, and `monkey` do not count. In the query a part
  without `=` counts by the same rule; in the fragment only `name=value`
  parts count, so a route (`#/auth/login`) or an anchor (`#key-features`)
  is no credential; in the path the named parameters of a segment count
  (`/list.txt;jsessionid=...`). When a value of such a field is not
  a text (a list or an object), any text in it that is such a URL hides
  the whole value.
- A snapshot of these products holds personal and location data: the
  directory users an agentless policy names (mail address, domain, account
  name), account names in application and EDL settings, and the addresses
  and coordinates of SD-WAN sites and service endpoints. Treat it as you
  treat the tenant.
- An SD-WAN create lists its family first and adds the attributes a listed
  object has and the snapshot's object lacks, because the API refuses a body
  that lacks one. The plan prints the body without them.
- Right after Prisma SD-WAN is activated the tenant keeps gaining default
  objects for about half an hour. Export again once `diff` against the
  tenant is clean.
- An SD-WAN update reads the object first and sends it back with the
  snapshot's keys laid over it, so what a snapshot does not hold stays as
  the tenant has it.
- The rules of an SD-WAN policy set are one file per kind of rule. Each rule
  holds the name of its set under `policyset`, and `diff` and `import` show
  it as `<rule> (<set>)`, so two sets may hold rules of one name. A rule
  names its zones, prefix filters, contexts, labels, profiles, and
  applications by name. The application names come from the catalog of
  application definitions, which is read for that purpose and is no file of
  the snapshot. An export sends one more request for each policy set.
- The rule order of a NAT, security, or performance policy set is a file of
  its own (`natpolicyset-order` and the like) that lists the rules of each
  set from top to bottom. An import writes it with one update of the set.
  For a security or performance set that update comes after every other
  operation. For a NAT set it comes before the deletes, because the API
  refuses the delete of a NAT rule that the order of its set names (seen on
  a lab tenant on 2026-12-16). When a NAT set goes with its rules, the plan
  first empties the order lists of the set with one update and prints a
  `note:` line that says why. Network and priority rules carry their place
  in `order_number`.
- Never written: the rules and the rule order of a default-rule policy set.
  A rule that names devices or directory users by id is written only into
  the tenant it was exported from. A rule that names something the export
  could not name (two application definitions or two prefix filters share
  the name, or the catalog was not served) holds the id in the snapshot and
  is not written. The plan prints a `?` line for each.
- Network, security, and NAT rules and the rule order of a security and of
  a NAT set were created, updated, and deleted on a lab tenant. Performance
  and priority rules and the order of a performance set follow the spec and
  were never sent to a tenant.
- SD-WAN sites and the config below them are created and updated. The
  config below a site is deleted when the snapshot lacks it, and a site
  itself never is: SCM refuses the delete of a site that has a WAN
  interface, and devices may be deployed there. Each object holds the name
  of its site. SCM makes some of them with the site (the default hub
  cluster, the ADEM and device ID settings, the ciphers), and `import`
  updates those. A site names its service binding map in a file of its own
  (`sites-service-binding`), because the map can exist only after the site.
- What names a device is left out of a snapshot: the elements of a hub
  cluster, the interfaces of an element in a zone, and the source interface
  of a DHCP relay. An update keeps what the tenant has there. The static
  mappings of a DHCP server are exported; they hold MAC addresses and host
  names. The settings of a site extension are a secret field, because they
  have no fixed shape and can hold a key. An extension of a device is
  written only into the tenant it came from.
- An export sends 21 list requests for every site, so a tenant with many
  sites takes longer.
- Nothing below an SD-WAN element (a device) is read, and neither are the
  elements, the machines, and the element shells. Config of one device does
  not carry over to another tenant's hardware, and scmuggler puts no serial
  number or hardware id into a snapshot.
- When a tenant answers one of the files below a site, or one of the legacy
  and event policies, in a way scmuggler cannot read, that file is left out
  with a warning and the export goes on. A site that answers HTTP 400 or 404
  for one kind of config, while other sites answer, is recorded as not read
  for it (`unread_parents` in the manifest): `diff` prints a `?` line for
  what the other side holds there, and `import` plans nothing below that
  site for that kind of config and does not delete the site. The side
  with the refused listing holds the id of such an object wherever another
  object names it (a security zone that names a LAN network of the site).
  An object with such an id gets a `?` line and is neither compared nor
  written when the other side names something that was not read there, and
  also when only the side with the id holds the object. An object without
  such an id is compared as it is. A site that only the side with the
  refused listing holds gets one line that names every kind of config that
  was not read for it, and the deletes of objects that the unread config
  could name share one note per kind of config, which says that those
  references were not checked.
- A custom SD-WAN application definition is one whose `app_type` is
  `custom`. Its IP and UDP rules name prefix filters by name.
- A snapshot from a version before 0.3 holds only a part of the SD-WAN
  sites, what is below them, the event policies, the resolver uploads, and
  the DLP objects that name others. `diff` and `import` leave those files
  out with a `?` line. Export again to include them.
- AIRS red teaming prompts are written with their prompt set: a prompt is
  identified by its text, so a changed text is a delete and a create. The
  value of every adapter variable is a secret field, because only its `type`
  says whether it is a secret.
- The FQDNs of a resolver custom FQDN list are read from the answer by id,
  1,000 at a time, until the list's total is reached. When a later page
  cannot be read or repeats the page before it, the file holds the part
  that was read next to `total`, and the export prints a warning with both
  numbers.
- What belongs to another object (a prompt to its prompt set, a rule to its
  policy set) stays in the tenant when the snapshot lacks that object and
  scmuggler never deletes it. The plan has one `?` line for it.
- A snapshot of these products holds content to treat as you treat the
  tenant: the full text of red teaming prompts, the variable names of
  adapters, the scopes of browser policy rules with the names of user and
  device groups, cloud account ids in tenant conditions, and the network
  plan of every Prisma SD-WAN site with its addresses and prefixes.
- Not read at all: CIE cloud dynamic user groups (the spec names no server)
  and the multitenant 5G API (the spec does not define its authentication).
