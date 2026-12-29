# Collections

This page lists the collections of the SCM config API that scmuggler
handles, describes the settings objects and the other collections that
differ from the standard kind, and describes the folder, snippet, and label
definitions.

Each collection is one file per folder, named after the collection. They are
exported and imported in this order, so that an object comes after the
objects it can refer to. The first table holds the collections of the
standard kind, which are named objects that every folder can hold. A snippet
holds the same collections as a folder, except the ones that exist in one
folder only (the second table says which) and the two that are read on
request.

| Area | Collections |
|---|---|
| Objects | `addresses`, `address-groups`, `services`, `service-groups`, `tags`, `regions`, `schedules`, `application-filters`, `application-groups`, `external-dynamic-lists`, `url-categories`, `hip-objects`, `hip-profiles`, `dynamic-user-groups`, `syslog-server-profiles`, `http-server-profiles`, `log-forwarding-profiles`, `advanced-device-objects`, `application-tags`, `variables`, `applications` (custom ones; the predefined catalog is left out) |
| Certificates and identity | `certificates`, `certificate-profiles`, `ocsp-responders`, `scep-profiles`, `tls-service-profiles`, `kerberos-server-profiles`, `ldap-server-profiles`, `radius-server-profiles`, `saml-server-profiles`, `tacacs-server-profiles`, `mfa-servers`, `local-users`, `local-user-groups`, `authentication-profiles`, `authentication-sequences` |
| Log settings | `config-match-list`, `globalprotect-match-list`, `hipmatch-match-list`, `iptag-match-list`, `system-match-list`, `userid-match-list` |
| Network | `interface-management-profiles`, `zone-protection-profiles`, `lldp-profiles`, `link-tags`, `ethernet-interfaces`, `aggregate-interfaces`, `layer2-subinterfaces`, `layer3-subinterfaces`, `vlan-interfaces`, `loopback-interfaces`, `tunnel-interfaces`, `dhcp-interfaces`, `zones`, `ike-crypto-profiles`, `ipsec-crypto-profiles`, `ike-gateways`, `ipsec-tunnels`, `gre-tunnels`, `dns-proxies`, `qos-profiles`, `network_packet_broker_profiles`, `bgp-auth-profiles`, `bgp-address-family-profiles`, `route-community-lists`, `route-path-access-lists`, `bgp-route-maps`, `bgp-route-map-redistributions`, `bgp-filtering-profiles`, `bgp-redistribution-profiles`, `ospf-auth-profiles`, `logical-routers`, `virtual-routers`, `sdwan-path-quality-profiles`, `sdwan-saas-quality-profiles`, `sdwan-error-correction-profiles`, `sdwan-traffic-distribution-profiles` |
| Security | `anti-spyware-profiles`, `vulnerability-protection-profiles`, `wildfire-anti-virus-profiles`, `dns-security-profiles`, `file-blocking-profiles`, `url-access-profiles`, `data-objects`, `data-filtering-profiles`, `decryption-profiles`, `dos-protection-profiles`, `http-header-profiles`, `decryption-exclusions`, `profile-groups`, `saas-tenant-restrictions` |
| Rulebases | `security-rules` (the pre rulebase) and `security-rules-post`, `decryption-rules` and `decryption-rules-post`, `authentication-rules` and `authentication-rules-post`, `app-override-rules` and `app-override-rules-post`, `qos-policy-rules` and `qos-policy-rules-post`, `nat-rules` and `nat-rules-post`, `pbf-rules` and `pbf-rules-post`, `dos-protection-rules` and `dos-protection-rules-post`, `sdwan-rules` and `sdwan-rules-post`, `network_packet_broker_rules` and `network_packet_broker_rules-post` |

## Settings and other shapes

The collections of the second table differ from the standard kind in one of
these ways, and scmuggler handles each as the table says.

- A settings object has no name. A folder defines at most one, and `diff`
  and `import` show it as `<folder>/<collection>/settings`. A change is one
  `M` line and one update.
- Some settings exist once and the API can only replace them (`bgp-routing`,
  `auto-vpn-settings`, `mobile-agent-global-settings`). `import` sends one
  `PUT` of the whole object and never creates or deletes one. When only the
  snapshot or only the tenant holds it, the plan prints a `?` line.
- A collection that belongs to one folder is read, stored, and compared in
  that folder only. The folders are `Remote Networks`, `Service Connections`,
  `Mobile Users`, `Shared`, and `All`, which holds the config the API does
  not list by folder. A tenant without a folder of that name does not have
  the file.
- The objects that are addressed by name (agent profiles, tunnel profiles,
  mobile authentication settings, bandwidth allocations, and the mobile
  user infrastructure settings) need a name. One whose name is empty
  or only spaces gets a `?` line in a plan and is never written.
- A custom threat signature is identified by its `threat_id`, which is what
  `diff` and `import` show in place of a name.
- Four collections are ordered lists that are matched from the top. Their
  files keep the order of the listing and `diff` reports a change of order.
  `import` sends no move request for them and prints a `?` line when the
  order differs.

| Area | Collections | Kind |
|---|---|---|
| Device settings | `authentication-settings`, `content-id-settings`, `device-redistribution-collector`, `general-settings`, `management-interface`, `motd-banner-settings`, `service-route`, `service-settings`, `session-settings`, `session-timeouts`, `tcp-settings`, `update-schedule`, `vpn-settings`, `autoscale` (written by folder) | settings object per folder |
| Identity and decryption | `authentication-portals`, `ssl-decryption-settings` (written by folder), `url-admin-override` (an update deletes the settings and creates them again) | settings object per folder |
| Device context | `device-context-segments`, `device-context-segment-association` | named objects per folder |
| Routing | `route-access-lists`, `route-prefix-lists` | named objects per folder |
| High availability | `ha-interface-profiles`, `ha-group-profiles`, `ha-monitoring-profiles`, `ha-templates` | named objects per folder. A tenant that does not serve the interface profiles yet is exported without them, with one warning. HA pairs are not read, because a pair names its two firewalls |
| VM-Series | `steering-rules` | named objects per folder; a tenant that does not serve them yet is exported without them, with one warning |
| Threat signatures | `anti-spyware-signatures`, and on request `vulnerability-protection-signatures` | identified by `threat_id`; the predefined vulnerability signatures are left out |
| Prisma Access, folder `Remote Networks` | `remote-networks`, `sites`, `bandwidth-allocations` (written by name) | named objects |
| Prisma Access, folder `Service Connections` | `service-connections`, `service-connection-groups`, `traffic-steering-rules` (ordered), `bgp-routing` (one object, replaced whole) | named objects and one settings object |
| Prisma Access, folder `Shared` | `internal-dns-servers`, `shared-infrastructure-settings` (one object, updated in four fields) | named objects and one settings object |
| Mobile agent, folder `Mobile Users` | `agent-profiles` (ordered), `tunnel-profiles` (ordered), `mobile-agent-authentication-settings` (ordered), `forwarding-profile-destinations`, `forwarding-profile-source-applications`, `forwarding-profile-user-locations`, `forwarding-profile-regional-and-custom-proxies`, `forwarding-profiles`, `mobile-agent-global-settings` (one object, replaced whole), `mobile-agent-infrastructure-settings` (one entry, only updated), `mobile-agent-locations` (one object, replaced whole) | named objects and settings objects |
| Whole tenant, stored under `All` | `auto-vpn-clusters`, `auto-vpn-settings` (one object, replaced whole) | named objects and one settings object |

Every collection is written by `import` in some way. Three are written in
a way of their own, each seen on a lab tenant:

| Collection | How it is written |
|---|---|
| `saas-tenant-restrictions` | created, updated by its name, and deleted by its id |
| `url-admin-override` | created and deleted; the API has no update request, so settings that differ are deleted and created again, and the plan says so |
| `shared-infrastructure-settings` | only updated, and only in the infrastructure subnet, the BGP AS number, and the connector blocks; the other fields are the server's. A change provisions Prisma Access infrastructure once it is pushed |

The decryption settings and the autoscale settings are settings that their
folder names: `import` creates the settings of a folder that has none of its
own, replaces them, and deletes them, after which the folder lists the
settings it inherits again. A folder's own decryption settings are listed
with the snippet their inherited form comes from, and an export stores them
as the folder's own object. On a lab tenant both were created and deleted
through `import` in a test folder; the replace request ran against the model
tenant only.

Three infrastructure collections have rules of their own. A bandwidth
allocation is updated, created, and deleted by its name; an update or a delete
sends the names of its service nodes as the tenant lists them. The mobile user
infrastructure settings are one entry per tenant, named after its portal host.
That entry is only updated: it gets the settings of the snapshot's entry,
whatever that one is called, and keeps its own name and portal host name. The
mobile user locations are one object that is replaced. On a lab tenant a
bandwidth allocation and the infrastructure settings were changed and restored
through `import`; the locations request was sent with the listed object only.
A tenant whose mobile users are not set up answers the locations listing with
a server error, which an export reads as no locations. When the snapshot in
`--out` holds the locations, such an answer stops the export and leaves the
snapshot as it was, because the error may pass; export to another directory
if the locations are really gone.

The collections in this section were written to a real tenant on test
objects: custom threat signatures, remote networks, sites, service
connections and their groups, traffic steering rules, internal DNS servers,
the mobile agent forwarding objects, tunnel and agent profiles, two device
settings, the route lists, an authentication portal, and the device context
collections, and the settings that exist once were changed and restored
(see [Coverage](coverage.md#live-test-rounds)). Not written: auto VPN clusters, ten of the device settings,
and the three collections above. Treat an `import --apply` that touches a
remote network, a service connection, a site, or the mobile agent config
with care, because such a change can provision infrastructure once it is
pushed. The plan shows every operation before anything is sent.

What the lab tenant showed for these collections:

- A new mobile authentication setting gets its name from the API
  (`UserAuth_` and digits), whatever name the request holds. `import`
  therefore creates none and prints a `?` line; it updates and deletes the
  ones the tenant has. Two authentication settings that differ only in their
  name count as the same entry in `diff` and `import`, so an entry you
  create by hand after that `?` line matches the snapshot on the next run.
  An entry that only the tenant has is not deleted while the snapshot has an
  entry the tenant lacks in that folder; the plan prints a `?` line for it
  instead.
- The API fills a new agent profile with app settings, which a snapshot
  holds like every other value at a secret field.
- A new entry of an ordered list (agent profiles, tunnel profiles,
  authentication settings, traffic steering rules) lands at the end.
- `bgp-routing` is sent without `outbound_routes_for_services` when that
  list is empty, because the API refuses the empty list. A request without
  the key stored an empty list on the lab tenant. Whether it also clears a
  list that holds entries was not seen, so when the tenant's list has
  entries and the snapshot's is empty, the plan prints a `?` line next to
  the update; check the tenant afterwards.
- A write that names its object by name (agent profiles, tunnel profiles,
  authentication settings) stops the run when the API answers with an
  object of another name. The report counts it as applied (`UNREAD`).
- A snapshot from before 0.4 holds the device context segments of `All`
  alone, so for every other folder they get a `?` line.

These fields hold a secret. A value the API lists in its stored form
(`-AQ==...`) is kept, and so is the password hash of a local user. Any
other text the API lists there is kept as plain text in a form of its own
(`scmx1-` and hex digits), and `import` sends it back. A mask of asterisks
and anything that is no text is written as `<secret not exported>`:

| Collection | Fields |
|---|---|
| `local-users` | `password` |
| `ldap-server-profiles` | `bind_password` |
| `radius-server-profiles`, `tacacs-server-profiles` | `secret` of each server |
| `mfa-servers` | the vendor keys and tokens (`duo_integration_key`, `duo_secret_key`, `okta_token`, `ping_token`, `ping_use_base64_key`, `rsa_accesskey`) |
| `scep-profiles` | the fixed challenge and the password of a dynamic challenge |
| `external-dynamic-lists` | `auth.password` of each list type, and the list `url` when it holds a user name and password or a query or fragment parameter named like a credential (a plain URL stays) |
| `http-server-profiles` | the value of every header and parameter of a payload format and its `url_format`, because a header or a webhook URL can carry a token. The `payload` templates are exported as they are, so do not put a token there |
| `authentication-profiles` | the Kerberos keytab |
| `ethernet-interfaces`, `aggregate-interfaces`, `layer3-subinterfaces`, `vlan-interfaces` | `ddns_vendor_config`, because the API spec does not say what it holds |
| `ike-gateways` | the pre-shared key and the post-quantum keys |
| `ethernet-interfaces` | the PPPoE password |
| `bgp-auth-profiles`, `ospf-auth-profiles` | `secret`, `password`, and the MD5 keys |
| `logical-routers`, `virtual-routers` | the keys and passwords of the routing protocol auth profiles inside |
| `remote-networks`, `service-connections` | the BGP secrets (`protocol.bgp.secret`, the secret of the secondary or backup peer, and the one of each ECMP tunnel) |
| `shared-infrastructure-settings` | `api_key` and `egress_ip_notification_url`, because a webhook URL can carry a token |
| `service-settings` | the NTP authentication keys and `secure_proxy_password` |
| `agent-profiles` | `agent_ui.passcode`, `agent_ui.uninstall_password`, and the value of every app setting (`gp_app_config.config`) except `connect-method` and `tunnel-mtu`, the two settings the API spec defines |
| `url-admin-override` | `password` |
| `autoscale` | the Azure `instrumentation_key` |

The fields of local users, LDAP, RADIUS, and TACACS+ server profiles, BGP and
OSPF auth profiles, and IKE gateways were checked against the lab tenant,
which returns a hash or an encrypted string there. The others come from the
API spec. Of the last six rows, the lab tenant holds a value for `api_key`,
`egress_ip_notification_url`, and the app settings of its agent profile; its
remote network and service connection use no BGP.

## Folder and snippet definitions

An export of every folder writes three files that describe the tenant
itself:

```
tenant/setup/labels.yaml
tenant/setup/snippets.yaml
tenant/setup/folders.yaml
```

`labels.yaml` holds each label with its `name` and `description`.
`snippets.yaml` holds each snippet with its `name` and, when the tenant has
them, `description`, `display_name`, `enable_prefix`, `labels`, and `type`
(`predefined` or `readonly`; a snippet you made has no `type`).
`folders.yaml` holds each folder with its `name`, `parent`, `type`,
`display_name`, `description`, `labels`, and `snippets`, which lists the
snippets attached to it. No other key of a folder or a snippet is written,
whatever the API answers. The folders are named as
the tenant's folder listing names them, so the folder that config calls
`Shared` is `Prisma Access` here. The firewalls that the listing holds next
to the folders are left out, and no serial number is written.

`import` plans these changes to the definitions:

| Change | What the plan does |
|---|---|
| A label the tenant lacks, or one that differs | create or update |
| A snippet the tenant lacks | create, then the objects and rules in it |
| A snippet that differs in `description` or `labels` | update |
| A folder the tenant lacks | create under its parent, parents first, with its labels and snippets, then the objects and rules in it |
| A folder that differs in `description`, `labels`, or attached snippets | update; this is how a snippet is attached or detached |

It never does these, and prints a `?` line instead:

- delete a folder, a snippet, or a label. A delete of a folder removes
  everything in it without a question on the API's side, and the API does not
  mark the labels a tenant comes with, so remove these by hand
- move or rename a folder
- change a predefined or read-only snippet, or write an object into one. A
  snippet whose `type` is anything other than `custom` counts as one
- attach or detach a predefined snippet, also on a folder the plan creates:
  the new folder gets the other snippets of the snapshot's list
- attach or detach a snippet that the tenant's snippet listing does not hold
- change the root folder, a Prisma Access folder such as `Mobile Users`, or
  the containers `Prisma Access`, `Mobile Users Container`, and `ngfw-shared`
- create a folder whose name, trimmed and in any letter case, is the root
  `All` or the config or listed name of a folder in the tenant's folders
  listing (the plan fails and names it). A tenant without Prisma Access
  can get a folder of its own called `Shared` or `Remote Networks`
- create a snippet whose name begins or ends with whitespace, or is the
  name of a predefined or read-only snippet in another letter case (a
  `?` note)
- create a folder whose name begins or ends with whitespace (a `?` note),
  or two folders whose names differ only in letter case (the plan fails)
- create a snippet whose name, trimmed and in any letter case, is the name
  of another snippet of the tenant (a `?` note)
- create a folder whose parent is not in the tenant and not in the plan
- create the folder that a `--map-folder` target names, or change the
  definition of that folder when the tenant has it
- detach a snippet while an object that stays in the folder, or in a folder
  below it, names an object of that snippet. The plan fails and names both

The objects and rules of a snippet you made are written like folder config:
created, updated, deleted, and moved, in the order of their references, and a
delete is refused while an object of the snippet or of a folder that sees
the snippet still names the object. A snippet has one list of rules per
rulebase, so a rule is created in it the same way whatever rulebase it was
made for.

A rulebase lists a marker for each attached snippet. When the plan attaches
or detaches a snippet, the marker comes and goes with it. A rule can be
moved to right below a marker of its own folder, and a rule that belongs
above the marker goes to the top. The marker of a snippet that comes with a
new folder has no id yet, so a rule that the snapshot holds above it is
created below it, and the plan prints a `?` line; run the import again to
move it.

A value that starts with `$` is the name of a variable, in any field of any
object. `import` creates a variable before the objects that use it and
refuses to delete one that is still used.

Devices are not exported. The device list is an inventory of hardware, and
config that belongs to one device does not carry over to another tenant.
Device onboarding and snippet sharing between tenants are not handled either.
