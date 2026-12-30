# Limitations

This page lists the known limits of scmuggler: what was not tried against
a tenant, what is never read or written, and where the output can
mislead.

- `import --apply` ran against one lab tenant on test objects only. [Coverage](coverage.md#live-test-rounds)
  lists what was not tried.
- `convert` gives a device group's folder the template config of the
  stacks it references with `reference-templates`; a template no device group
  references has no folder and is not converted, and a rule in the shared
  folder can name zones only the device groups' templates define (the
  `needed:` lines list them). `shared` goes to the root folder `All`, so its
  rules also apply to Prisma Access unless `--shared-folder` names another
  folder. An ethernet or aggregate interface is named `$` and its PAN-OS name
  (`$ethernet1_1`), as a lab tenant stores its own ethernet interfaces. A
  layer 3 subinterface is named after its parent and its tag
  (`$ethernet1_1.102`), which a lab tenant accepted, and is placed in the
  folders that define its parent interface together with the zones and
  routers that name it; a rule in the folder above that names such a zone
  then names a zone its folder does not list. Aggregate interfaces, their
  layer 3 subinterfaces, and layer 2 subinterfaces of ethernet interfaces
  follow the same rules, and a lab tenant accepted them; a layer 2
  subinterface of an aggregate interface was never checked. An import of a converted snapshot only creates, so it
  never brings an existing object of the same name in line with Panorama.
- What an export leaves out by default is what the API marks: a snippet
  whose definition says it is predefined or read-only, an object whose
  `snippet` field names such a snippet, and a tenant-level object that a
  lock flag of its API marks (predefined, default, read-only, managed by a
  parent). Shipped objects that carry no such mark stay in a snapshot and
  are compared and planned like the tenant's own: the stock IPsec profiles,
  service endpoints, service labels, and path groups of Prisma SD-WAN, the
  labels a tenant comes with, and any object that SCM defines directly in
  a default folder without a snippet. The reverse also holds: an object with
  a lock flag is left out even when someone set that flag (a Prisma SD-WAN
  NAT zone that was made the default for public interfaces), and a
  read-only snippet is left out although another tenant of yours may be
  its owner. `--with-predefined` exports all of it.
- With a snapshot that leaves predefined content out, `import` does not read
  the predefined and read-only snippets of the tenant. Their objects are in
  the folder listings, which are read. When the plan deletes something, the
  rule collections of the locked snippets attached to the tenant's folders
  are read too (ten more list requests for each such snippet) and the plan
  is made again, so a delete that such a rule names is refused as before.
  A locked snippet the API refuses to list gets the `?` line of a refused
  snippet. The plan also has no note any more
  for an own object that names a predefined object the target tenant lacks
  (a snippet that is not attached there), because the snapshot does not hold
  the predefined object to compare with; the API refuses such a write.
- An object that is locked on one side and the side's own on the other (a
  flag that someone set or cleared, or a snippet that one tenant shares
  with another, which is read-only there) is not compared: `diff` prints a
  `?` line for it and `import` neither creates, changes, nor deletes it.
  A snapshot written by the first version of this default has no
  `left_out.yaml`, so it does not say which tenant-level objects it left
  out; no object of that API that only the tenant holds is then planned as
  a delete, each collection gets a `?` line, and an export into the same
  directory writes the file.
- An export without `--with-predefined` stops when the snapshot in `--out`
  holds a custom snippet that the tenant now lists as predefined or
  read-only; `--with-predefined` keeps it, or export to another directory.
- A `diff` of a snapshot without predefined content against one with it
  says how much was left out of the comparison in one `?` line and exits
  with 1, also when nothing else differs. Which snippets count as predefined
  comes from the names the first snapshot recorded and from the snippet
  definitions either side holds. A snippet that is predefined only in the
  tenant of a snapshot that holds no snippet definitions (an export limited
  with `--folder`, compared across tenants) is not known to be one, and its
  objects are printed as differences.
- A scmuggler from before the `predefined` key refuses a snapshot that was
  written without predefined content, and an export without
  `--with-predefined` refuses to replace a snapshot that holds the content.
  A snapshot directory that an earlier version wrote therefore needs
  `--with-predefined` or a new directory for its next export.
- An export limited with `--folder` or `--collection` sends one more
  request, for the snippets listing, unless `--with-predefined` is given.
- `convert --device-group` converts the device groups above a selected one
  and `shared` in full, so an import of the result also creates their
  objects and rules. With `--device-group-only` they are left out, and the
  `needed:` lines list what the selected objects name there by the fields
  scmuggler follows as references; a name in an expression or in a field it
  does not follow is not listed. A device group that is converted only
  because a selected one is below it gets no `-firewalls` folder: the
  template objects that only its own firewalls get are left out, with a
  `note:` line that counts them. One leaf device group was imported into a
  lab tenant both ways; a selection of several device groups was not.
- `convert --shared-needed` follows the reference fields scmuggler knows,
  tags, `$` variable names, the tags in the filter of a dynamic address
  group, a few fields no reference covers, and the HIP objects and tags in
  the expressions of dynamic user groups and HIP profiles. An object named
  in another way, or in a field scmuggler does not follow, is left out, and
  the tenant must have it. A custom threat signature is kept only when a
  kept object uses a profile of its kind. It was built against unit tests
  and the model tenant and was never imported into a tenant.
- An import of a converted snapshot does not create an object that a folder
  above or a snippet of the tenant provides under the same name. That the
  API then takes what names that object in the new folder was seen with the
  model tenant only. That the API refuses an address and an address group of
  one name in two folders of one line was not tried; such a create is left
  out to be safe, and so is what names it. What names an object a folder
  above holds with other content is held back with that object, also when
  the converted config only meant its own copy. A folder path and
  `--create-parents` were built against unit tests and the model tenant
  only.
- The check of a converted object against the tenant looks at the copy of
  the place only. A device group that defines an object whose name a folder
  above it in the conversion also defines counts as overriding it on
  purpose, and its object is created as before.
- The 162 collections under [Collections](collections.md), the folder, snippet, and label
  definitions, the two AI Security collections, and the 19 collections under
  [Other tenant-level products](tenant-level.md#other-tenant-level-products) are handled. Not handled:
  devices and config that belongs to one device, device onboarding, snippet
  sharing between tenants, the high availability config of a device, and
  software upgrade schedules. Of the collections that are handled, 75 hold nothing on
  the lab tenant (47 of those added first, and 28 of the 47 settings,
  deployment, and mobile agent collections added last), so their content was
  checked against the API spec only.
- No lab tenant has the ZTNA Connector, TLS Protect Cloud, AIRS model
  security, or the applications and groups of Secure Agentless Access, so none
  of their writes was ever sent. Their rules follow the specs and the vendor's
  guides. scmuggler sends two ZTNA application deletes without the 30 seconds
  the admin guide asks for (the plan says so), and a ZTNA connector it creates
  still needs its virtual machine. Of TLS Protect Cloud the issuing templates
  and the approval rules are only compared.
- scmuggler cannot wait out the rate limit of Prisma Access Browser (600
  requests a minute). It never writes a browser application group that holds
  only catalog applications, also one you made. A browser rule that uses an
  uploaded logo, icon, background image, PAC file, license text, or web app
  icon is written into another tenant only with that file, which you name
  (see [Prisma Access Browser](tenant-level.md)). The icon of a shortcut has
  no upload request, so another tenant gets the rule without that icon, and
  an application is created without its custom icon. The plan mentions
  neither. Where the rule of the target tenant already has a file in the
  same place, that file stays, and scmuggler cannot tell whether it is the
  same one. The members of a browser user group were never
  written on a lab tenant, because neither has browser users.
- A DLP document type cannot be copied without its training files, and a DLP
  EDM dataset cannot be created through the API at all; the plan lists it
  under "To do by hand in the product", as it lists an agent profile that
  differs, with the change to make. The credentials of a
  red teaming target and the secret variables of an adapter are masked by the
  API and come from `missing-secrets.yaml`; writes to red teaming were never
  sent, because the license of the lab tenant had expired. Device Security
  custom attributes could not be written on a lab tenant either (HTTP 403).
- Two objects of one tenant-level collection that have the same name are kept
  as `copy: 2` and so on in the order of their content, and copies with the
  same content in the order of what they name and of what names them, so two
  tenants with the same config get the same numbers. When one of them
  changes, the numbers can change places, and an import then updates both. An
  object that names one of them holds the number with the name. Where the API
  names an object by its name alone (a Device Security site, group, or subnet,
  for example), such an object is compared and not written.
- Of Prisma SD-WAN, a site is created and updated and never deleted, and
  nothing of a single device (an element) is read. A site prefix filter
  could not be created on the lab tenant (every body that was tried was
  refused). An export asks 21 kinds of config for every site, one request
  each, so a tenant with S sites costs up to 21 x S requests more, and each
  policy set, security group, custom rule, and prompt set costs one request
  for what belongs to it.
- When an SD-WAN hub cluster takes a spoke from a cluster that the same plan
  deletes, the delete comes after the update, and whether SCM accepts that
  was not seen.
- The rule order of an SD-WAN NAT policy set is written before the deletes
  of a plan, because the API refuses the delete of a NAT rule that the
  order names. A NAT set that goes with its rules gets one update first
  that empties its order, so a run that stops right after that update
  leaves the set with its rules and without an order. Whether a
  performance policy set refuses such a delete was not seen; its order is
  written after the deletes, as for a security set, which took the delete.
  Performance and priority rules were never written to a tenant.
  The requests go out several at a time (`--jobs`). When the first three
  sites all refuse a kind of config, the others are not asked for it, so a
  kind the tenant does not serve costs three requests. A site that refuses
  a kind while others answer is named in a warning, and an export into a
  snapshot that holds config of that site there stops.
- A browser makes one more request for every rule of its four policies.
- A red teaming prompt is identified by its text, so two prompts with the
  same text in one prompt set make that file unreadable, and it is left out
  with a warning. A plan line shows the first 80 characters of a prompt.
- A snapshot holds the full text of red teaming prompts, the variable names
  of red teaming adapters, the scopes of browser policy rules with group
  names, and the network plan of each Prisma SD-WAN site with addresses.
  Keep it where you would keep the tenant's config.
- A Cloud NGFW managed by Strata Cloud Manager is covered through the same
  API as an NGFW folder and was never run against a tenant. Its API spec has
  66 of the 162 collections; a folder that holds a Cloud NGFW may refuse the
  others with an answer scmuggler does not know, and then a default export
  fails, so name the collections to read with `--collection`. A Cloud NGFW
  managed natively in AWS or Azure (local rulestacks) or by Panorama is not
  covered. An entry of the folder listing with a serial number, a model, or
  the device-only flag is never taken for a folder, whatever its type.
- The mobile user infrastructure settings are only updated: a tenant has one
  entry, which gets the settings of the snapshot and keeps its own name and
  portal host name. A mobile authentication setting is never created (see
  [Settings
and other shapes](collections.md#settings-and-other-shapes)). A snapshot made before 2026-12-14 holds the id of a remote
  network inside each site, and `diff` shows such a site as modified until
  it is exported again.
- A collection that belongs to one folder is found by the folder's name
  (`Remote Networks`, `Service Connections`, `Mobile Users`, `Shared`,
  `All`). `--map-folder` does not move it to a folder with another name; the
  plan prints a `?` line when such a folder holds an object of it.
- Two service connections that name each other as backup are planned with a
  `?` line and in no special order. The lab tenant refused every backup
  value that was tried, so this was never seen to work.
- Routers that name each other through static routes are created in two
  steps: one without those routes, then an update that adds them. If the run
  stops between the two, the tenant holds that router without the routes and
  the report says so. An ordinary import adds them on its next run. An
  import of a converted snapshot never updates an object the tenant has, so
  there the routes have to be added by hand. A loop of deletes cannot be
  broken when the router holds a secret, and the plan then fails.
- An interface whose port or unit (`default_value`) the tenant already gave
  to an interface with another name is not created. The plan prints a `?`
  line for it. A zone, a router, a tunnel, a subinterface, or any other
  object that names the new interface through a field `import` follows is
  left out of the plan too, with its own `?` line, and so is a rule that
  names such a zone. A name that an expression holds, or a field `import`
  does not follow (the interface of an LLDP profile, the OSPFv3 areas of a
  logical router), is not
  seen, and the API refuses that object. Only the tenant's listing of the
  target folder is checked (for a new folder, the listing of the folder
  above it), and the rule was seen on a tenant for ethernet interfaces
  only. When the plan itself deletes the interface that holds the port, the
  delete is sent right before the create. If that delete has to wait for
  other deletes, or an object the plan only updates still names the
  interface, neither is planned.
- An update that changes an interface's port or unit to one another object
  of the folder's line holds in the tenant is not planned, with a `?` line;
  that the API refuses such an update was not seen. When the same plan
  updates one interface away from a port and creates another on it, the
  create is not planned either, because updates are sent after creates; run
  the import again once the update applied.
- When an update is left out because it would name an interface that is not
  created, the object keeps what it names now. If the plan also deletes an
  object it still names, the plan fails and names the referrer.
- A member of an aggregate interface is created after the aggregate
  interface it names and deleted before it, because a lab tenant refused a
  member port whose aggregate interface did not exist yet. The new order was
  tested against the model tenant only.
- The order of agent profiles, tunnel profiles, mobile authentication
  settings, and traffic steering rules is kept and compared, and `import`
  never changes it. That the listing order is the order they are matched in
  was not checked.
- A text the API lists at a secret field (an app setting of an agent
  profile, a header value of an HTTP server profile) is kept in an export
  and sent back as it was listed. A mask of asterisks is the only listed
  form scmuggler knows not to be the secret; if the API shows a hidden
  secret in another way, that text would be kept and sent as the secret.
- `probe` asks the collections for one folder at a time and no snippet.
- The settings, deployment, and mobile agent collections were read on one
  lab tenant that has those products. A tenant that answers one of them with
  an error scmuggler does not know as a refusal makes a default export fail;
  name the collections to read with `--collection` in that case.
- Of folder and snippet objects a snapshot keeps the secrets the API lists
  in its stored form (`-AQ==...`), the plain texts it lists at secret
  fields, the private keys of certificates, and the password hash of a
  local user. Of tenant-level objects it keeps what the API lists at their
  secret fields. `import` sends back all of these but the hash and the
  tenant-level values that the API lists masked or encrypted: those come
  from `missing-secrets.yaml`, and an object that lacks one is not created
  or updated. A local user is created with a new random password and never
  updated.
  Secrets the API does not return (the pre-shared key of a Prisma SD-WAN
  IPsec profile) are not exported. A new IPsec profile with a pre-shared
  key is created with a new random key, which is in the passwords file; a
  profile with a certificate or a second secret is not created, and a
  profile whose kind of authentication changes is not updated. A certificate is exported with its
  private key and created with it, which was tested on one lab tenant into
  the same tenant; a certificate that differs is replaced under
  its name by the same request, which keeps the old private key when the
  snapshot holds none. An export sends one more request for each certificate. The
  round trip of the stored form was tested on one lab tenant for five kinds
  of object, into the same tenant; an import into another tenant was not.
  Secret fields are found by a list per collection.
- An export sends one more request for each local user.
- Against a snapshot from an earlier version, which holds placeholders,
  `diff` and `import` cannot see that a secret changed.
- Of the collections that know `Shared` as `Prisma Access`, a write to that
  folder was tried with one (log forwarding profiles).
- A security profile rule whose action the API lists as an empty `action`
  (the informational and low rules of the predefined `best-practice`
  anti-spyware and vulnerability profiles) is refused when it is sent back,
  so a copy of such a profile fails on create. A vulnerability protection
  profile name may have at most 31 characters. `description` is not stored
  for application filters and decryption profiles, so it shows as a
  difference after an import.
- Predefined applications, regions, and vulnerability signatures are not in a
  snapshot. A rule that
  names one keeps the name, which `import` treats as a literal.
- An agent profile is created and deleted and never updated. The API lists
  app settings it does not take back (it takes `connect-method` and
  `tunnel-mtu` alone) and resets the others to its defaults on a write, so
  a new profile gets the server's defaults for them.
- What uses a certificate with its private key (a TLS service profile,
  inbound inspection, the decryption trust settings, an IKE gateway) is
  left out of a plan while the certificate would have no key in the
  tenant. Give the key file when the import asks for it, and it is
  written in the same run.
- Custom vulnerability signatures are exported only when `--collection`
  names `vulnerability-protection-signatures`, because every folder lists
  the whole predefined catalog with them. A profile that names one is
  refused by the target tenant until the signature exists there.
- A snapshot from before custom applications were part of the default
  export holds none. Against a newer snapshot `diff` prints one `?` line per
  folder for `applications`; export again to get them.
- A snapshot from an older scmuggler version holds fewer collections. `diff`
  against a tenant reads only those. `diff` against a newer snapshot prints
  one `?` line for each folder and collection the older one lacks; use
  `--collection` to compare what both have.
- AI Security: see the limits at the end of [AI Security](tenant-level.md#ai-security).
- Without `--snippet`, a predefined snippet is exported only when it is
  attached to an exported folder or to a folder above it, and an export of
  the whole tenant reads every snippet you made, with 128 list requests for
  each, so a tenant with many custom snippets takes long to export.
  `--snippet` reads only the snippets it names.
- `--snippet` was built against the fake transport and the model tenant and
  never ran against a real tenant.
- An import limited to snippets (`--snippet`, or a snapshot that
  `export --snippet` wrote) reads the folders the named snippets are
  attached to in the tenant and every folder below them, for every
  collection the snapshot holds. For a snippet that is attached to `All`
  that is every folder of the tenant. It reads no other snippet, so a
  delete in a named snippet is not checked against the objects of another
  snippet that is attached to the same folders; the plan says so, and the
  API refuses the delete of an object that is still named.
- Such an import creates a snippet with the labels its definition names. It
  does not read the tenant's labels, so a label the tenant lacks makes the
  API refuse that create, and the plan does not say so beforehand.
- Such an import never attaches a snippet it created to a folder.
- A snapshot of folders and named snippets (`--folder` with `--snippet`)
  holds the definitions of the named snippets only, so an import of it
  writes into those snippets and into no other snippet of its folders. That
  import also reads the folders the named snippets are attached to in the
  tenant and every folder below them, for the check of its deletes.
- An export without `--snippet` reads a predefined or read-only snippet
  only when it is attached to one of the exported folders. When the
  snapshot in `--out` holds such a snippet because an earlier export named
  it with `--snippet`, the export stops and says to name the snippet again
  or to use another directory, as long as the tenant still has it.
- A scmuggler from before `--snippet` refuses a snapshot that was exported
  with it. A version from before tenant-level config was exported does not
  know the guard and was not tried with such a snapshot.
- In a plan the changes to folder definitions come before the deletes of
  folder objects. When one plan detaches a snippet from a folder and deletes
  the objects of that folder that name the snippet's objects, the detach is
  sent first. What the API answers to that was not seen.
- An export with `--folder`, or with a `--collection` list that lacks a
  standard collection, reads no definitions and no unattached snippet, and an
  import from such a snapshot writes into no snippet.
- A snapshot from before snippets were read in full holds the rules of its
  snippets and nothing else of them. `diff` against a newer snapshot prints
  `?` lines for the rest.
- A rule that has the name of a snippet marker in its own rulebase is never
  moved by `import`.
- A rule that the snapshot holds above the marker of a snippet that is
  attached in the same plan (a new folder, for example) is created below the
  marker, with a `?` line. A second import moves it.
- Every value that starts with `$` is taken for the name of a variable. The
  API does not say which fields accept one.
- A re-export stops when the API refuses a snippet whose files the snapshot
  already holds, whichever collection of the snippet it refuses. Export to
  another directory to drop that snippet.
- NAT, policy-based forwarding, DoS protection, SD-WAN, and network packet
  broker rules cannot be reordered through the API as far as was found: the
  move request answers HTTP 500 for NAT and policy-based forwarding rules on
  the lab tenant and does not exist for the other three. `import` creates the
  rules of such a rulebase in the snapshot's order. When the order of
  existing rules differs, it deletes the rules that are in the way and
  creates them again, so such a rule gets a new id and is missing between
  its delete and its create; if that create fails, the report names the
  rule. An import of a converted Panorama config never does this, and
  where it cannot give the order (a snippet marker between the rules, a
  rule without a name, or a rule whose create may be refused) the plan
  prints a `?` line and the order is left.
- On the lab tenant the API kept only the name, the class, and the
  description of a QoS policy rule. Match fields sent with a create were
  accepted and dropped, so a snapshot does not hold them.
- An authentication rule that is written without `authentication_enforcement`
  gets `default-no-captive-portal` from the server, which shows as a
  difference after an import.
- SD-WAN and network packet broker rules were read on the lab tenant and
  never written there. Their fields follow the API spec.
- Objects and rules of a predefined or read-only snippet are exported, but
  never written by `import`.
- A snippet that `import` created gets `enable_prefix: false` from the
  server, which shows as a difference in its definition afterwards.
- `import` never deletes a folder, a snippet, or a label, and never moves or
  renames a folder.
- The reference check of `import` does not follow expressions (dynamic
  address group and dynamic user group filters, the match of a HIP profile),
  several fields inside profiles and network objects, or references from
  config that is not exported. The API's own refusal to delete a referenced
  object is the backstop there.
- The lists that are not sorted (`static` on address groups, `members` on
  service groups, `tag` on objects) keep the API's order. If two tenants hold
  the same members in a different order, `diff` reports the object as
  modified.
- That the order of a rule listing is the order SCM evaluates and shows was
  inferred from the listings and not checked in the SCM UI.
- A folder that the API refuses is recognized by four error answers seen on
  one tenant. A tenant that words a refusal differently makes a full export
  fail with the server's text; name the working folders with `--folder`.
- A snapshot written by hand lacks what the API adds to a rule it stores
  (`log_end`, `log_setting`, and `policy_type` on a security rule,
  `authentication_enforcement` on an authentication rule, `source_user` on a
  policy-based forwarding rule, `send_to_panorama` in a log forwarding
  profile). It stays different from the tenant after its import, and every
  import plans the same updates again. A snapshot made by `export` holds
  these fields.
- The API answers HTTP 500 to a description that holds the control character
  U+0001, and `import` then stops with an unknown outcome. Line breaks, tabs,
  quotes, non-ASCII text, and the words YAML reads as other types were
  stored and returned unchanged.
- The API refuses these characters in the name of an address: `#`, `'`, `(`,
  `,`, `/`, `:`, and a non-ASCII letter. A space, `.`, `_`, and up to 63
  characters are accepted. Other kinds of object were not tried.
- An address that became an address group of the same name, or the reverse,
  is not written (see [`import`](commands.md#import)). The API was asked for a folder; a snippet
  is treated the same way. Whether services and service groups share
  their names in the same way was not tried; a plan for such a pair creates
  the new object first and stops if the API refuses it.
- A rule that changes its rulebase is deleted right before it is created
  again, so a create that fails there leaves the tenant without the rule
  until the next run. The plan and the closing report say so. A rule that
  changes its rulebase and its folder at once is created first and deleted
  last, and whether the API accepts that was not tried.
- `import` has no `--folder` flag. Its scope is the snapshot's.
- `diff --folder` finds the folders below a named one in the tree of a
  tenant side or in the folder definitions of a snapshot. Two snapshots that
  were both exported with `--folder` hold no definitions, so only the named
  folders are compared, with a note on stderr; name the folders below with
  `--folder` as well. With two tenant sides, a folder that is below the named
  one in one tenant and elsewhere in the other is left out with a note.
- An export with `--folder` drops the directory of a folder the tenant no
  longer lists, with a warning. A manifest does not record the folder tree,
  so this also holds for a folder that was named in an earlier export and
  was not below the folders named now.
- A snippet whose name differs from a predefined or read-only one only in
  letter case is never created or written to, also when SCM would keep the
  two apart.
- A snapshot file larger than 256 MiB, and a symbolic link anywhere inside
  a snapshot directory, are refused (see [Snapshot
  format](snapshot-format.md#reading-a-snapshot)).
- An export stops while a directory `<out>.old-<digits>` next to `--out`
  holds entries from an earlier run that stopped half way, whichever
  process left it; move them back or out of it and remove it.
- An object of a folder or snippet listing that carries a `device` key is
  left out of every snapshot, with a warning that counts it.
- A `diff` of two directories, one of which holds only named snippets,
  compares those snippets alone and can end with exit status 0 while the
  other side holds folders and tenant-level config; a note on stderr says
  so.
- The credentials scmuggler takes out of server answers in error messages
  and the trace are replaced raw, escaped in JSON, and percent-encoded, and
  an answer that holds one after decoding is hidden whole. A server that
  echoes one split, in another encoding (base64 of it, for example), with
  `+` for a space, or JSON-escaped (a `"` or `\\` in it) and then
  percent- or HTML-encoded is not caught.
- A URL credential is found by the name of its parameter. A name that holds
  none of the words of [Tenant-level config](tenant-level.md) (`?k=`,
  `?rlkey=`, `?api_keys=`, or a nameless credential in a path segment such
  as `/api/<key>/list.txt`) is not caught, and such a URL reaches a
  snapshot, and so does a URL with user info percent-encoded inside a query
  value. A query part without `=` is caught only when the part itself
  holds such a word. The rule also takes some harmless names for
  credentials (`pageToken`, `sortKey`, `publicKey`, `authMethod`,
  `tokenize`), so such a URL is not exported or written.
- A level-3 trace does not hide a URL with a credential inside a longer
  text with spaces (a server message that quotes it).
- A delete is refused while an object scoped to a device names the object,
  also when that device has its own object of the same name. Whether SCM
  resolves a device's reference to the device's own object first, as
  PAN-OS does, was never seen. Change the device's object in the tenant
  first.
- A snapshot whose files are symbolic links (git-annex, stow) cannot be
  read, because every link inside a snapshot directory is refused.
- A listing whose first page gives a total and a later page none fails.
- `--trace-file` refuses a file of another user through the mode change,
  so root can still write into such a file. A FIFO put at the path after the
  check makes the open block.
- `convert` does not convert a rule with a child it does not map that can
  change what the rule matches (a device target with any content but an
  empty `devices`, an empty `tags`, and `negate no`, or a second target, a
  negated policy-based forwarding or DoS protection rule, a QoS rule with a
  real match, also a member named `no`), and a rule with a mapped field it
  cannot read, that leaves part of a mapped field out, that holds an empty
  member list (`<destination/>`, `<from><zone/></from>`; an empty `tag`
  and `profile-setting/group` are fine), or a security rule that lacks
  `from`, `to`, `source`, `destination`, `service`, or `application`;
  recreate such a rule by hand. A rule of another rulebase that lacks a
  match field is converted without it. An
  external dynamic list
  whose URL has a query parameter named like a credential is not converted,
  also when the value is harmless. A firewall's own value of a stack
  variable is not converted.
- There is no rollback and no resume after a failed apply.
- scmuggler never pushes config in SCM.
- Rate limits of the API were not observed, also not with four requests at a
  time. Apart from the predefined regions, no listing on the lab tenant held
  more than 200 items, which is one page.
- Four product APIs are built from their specs alone and were never checked
  against a tenant (see [Products built from the specs alone](tenant-level.md#products-built-from-the-specs-alone)). A failure of
  a list request to one of them, an HTTP 5xx or an unreadable answer
  included, leaves that part out of a new snapshot with a warning instead
  of stopping the export. An id that no listing of the product resolves
  stays in the snapshot as the tenant gave it.
- The Advanced DNS Security resolver accepts a `description` and
  `is_dynamic_ip` on a connection source and lists neither back, so an
  export does not hold them and a snapshot written by hand that sets them
  always differs from the tenant.
