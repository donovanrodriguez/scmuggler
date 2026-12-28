# Coverage

This page says what scmuggler reads and writes, how far each area and each
command was checked against a real tenant, what each round of live tests
covered, and which parts of `import --apply` were never tried.

## Areas

What scmuggler reads and writes, and how far each part was checked against
a real tenant (one lab tenant). "Spec only" means built from the published
API specs and tested without a tenant.

| Area | Export and diff | Import | Checked live |
|---|---|---|---|
| Folder config of the SCM config API (objects, security profiles, network, identity, device settings, Prisma Access deployment, mobile agent; 157 collections) | Yes | Yes | Read and write |
| Rulebases (security, decryption, authentication, application override, QoS, NAT, PBF, DoS protection, SD-WAN, packet broker) | Yes, with order | Yes; moves where the API has a move request | Read and write, except SD-WAN and packet broker rules |
| Snippets, variables, labels, folder tree | Yes | Yes; folders, snippets, and labels are never deleted | Read and write |
| AI Security (Prisma AIRS) topics and profiles | Yes | Yes | Read and write |
| Enterprise DLP | Yes | Yes, except EDM datasets | Read; data patterns, dictionaries, document types, data profiles, data filtering profiles, a peripheral, and endpoint policies written, also from one lab tenant into another |
| Device Security (IoT) | Yes | Yes | Read; a group, a site, and a network segment written |
| Log forwarding profiles | Yes | Yes | Read only |
| Posture checks | Yes | Custom checks | Read and write |
| IAM custom roles | Yes | Create and update, never delete | Read and write |
| Prisma SD-WAN: 55 tenant-scoped families and the rules of policy sets with their order | Yes | Yes | Read; zones, contexts, labels, prefixes, a path group, a threshold profile, policy sets, and network, security, and NAT rules with their order written; performance and priority rules not |
| Prisma SD-WAN: sites, config below a site (21 kinds), legacy and event policies, the enterprise prefix set, custom application definitions | Yes | Yes; a site is never deleted | Read and write, also from one lab tenant into another; a site prefix filter could not be created |
| Advanced DNS Security resolver | Yes | Yes | Read; an EDL, two domains, a profile, a connection source, a subnet, a CA certificate, and an FQDN list written |
| Compliance frameworks | Yes | Custom frameworks | Read; a custom framework created, updated, and deleted |
| Prisma Access Browser | Yes | Yes, into the draft | Read and write: 20 test objects (applications of all four types, groups, tags, policy rules and sections) were exported, deleted, and imported again on a second lab tenant, and `diff` was clean |
| AIRS red teaming | Yes | Yes | Read only: the license of the lab tenant had expired |
| ZTNA Connector, TLS Protect Cloud, AIRS model security | Yes | In part | No: spec only |
| Secure Agentless Access | Yes | In part | In part, read-only: profiles and policies listed, applications and groups HTTP 404; writes spec only |
| Panorama conversion (`convert`) | Converts a Panorama XML to a snapshot | Creates only | Two Panorama configs converted and applied in full to test folders, then removed; see the table under [Commands](#commands) |

By default a snapshot holds none of what SCM ships with in these areas (the
predefined and read-only snippets with their objects, and the locked
tenant-level objects); `--with-predefined` exports it, and `import` never
writes it either way. See [Predefined content](commands.md#predefined-content).

Not covered: devices and config of a single device, device onboarding,
pushes, IAM service accounts and access policies, Prisma SD-WAN config
below a device (an element), and the SP interconnect API of the multitenant
portal.

## Commands

| Command | Tested against a real tenant | Notes |
|---|---|---|
| `tenants`, `check`, `probe`, `folders` | Yes, read-only, one lab tenant | |
| `export` | Yes, read-only | Two exports in a row give byte-identical files |
| `diff` | Yes, read-only | Snapshot against tenant and tenant against itself |
| `import` (dry run) | Yes, read-only | Sends list requests only |
| `--snippet` on `export`, `diff`, and `import` | No | Built on 2026-12-16 and tested against the fake transport and the model tenant only |
| Leaving out predefined content (the default) and `--with-predefined` on `export`, `diff`, and `import` | No | Built on 2026-12-16 and tested against the fake transport and the model tenant only. The numbers in [Predefined content](commands.md#predefined-content) are counts from a snapshot of the lab tenant that holds the content |
| `import --apply` | Yes, on test objects in one lab tenant, in every area of the config API | Creates, updates, moves, and deletes were applied and removed again. See the list under [Live test rounds](#live-test-rounds) for what was not tried |
| `convert` | Needs no tenant | Two Panorama configs (PAN-OS 11.2) were converted and applied in full to test folders of the lab tenant on 2026-12-15 through `import --apply`: 240 and 345 objects with their rule order, interfaces, zones, routers, and device settings. The test folders were deleted afterwards and a diff against the export taken before showed no differences. The interfaces were moved to free ports by hand, because the lab's own folders hold the ports the configs use. The default layout, with `shared` in the folder `All` and the device groups below `ngfw-shared`, was applied with the first config on 2026-12-16 (239 creates, 116 of them in `All`) and removed again, with the same clean diff. A conversion of one leaf device group (`--device-group`) was applied on 2026-12-16 with 162 creates and one router update, and after the leaf folder was deleted a conversion with `--device-group-only` created that folder and its 23 objects and nothing else. A selection of several device groups was not applied. The first config was also applied with its own ports, which the lab already uses: the interfaces and what names them were left out with notes, and the other 192 objects applied without a refusal |
| Other tenant-level products | Yes, in part | Enterprise DLP, Device Security, log forwarding, posture checks, and custom roles are built from the API specs. On 2026-12-15 a data pattern, a peripheral, a Device Security group and site, a posture check, and a custom role were created and removed again in the lab tenant through `import --apply`. On 2026-12-16 a DLP endpoint policy was created, updated, and removed the same way. Other updates, log forwarding, data profiles, subnets, and segments were never written to a tenant |
| Products built from the specs alone | In part | The ZTNA Connector, AIRS model security, and TLS Protect Cloud were never seen to answer. On 2026-12-27 Prisma Access Browser was written on a second lab tenant (20 test objects exported, deleted, and imported again with one apply of 25 operations), and AIRS red teaming was read there. Secure Agentless Access answered in part: its application profiles (one) and policies (none) were listed, and its applications and application groups answered HTTP 404. The ZTNA Connector, Secure Agentless Access, and TLS Protect Cloud were checked against the vendor's specs and guides on 2026-12-15, which corrected several write rules. Every shape and every write of them is from the specs and was tested without a tenant. The ADNS resolver and the compliance frameworks answered the lab tenant on 2026-12-15 in a read-only export: the resolver listed one read-only profile and one predefined connection source and refused its security policy rules, and the compliance listing held 27 frameworks of Palo Alto Networks and no custom one. Writes to both followed later (see the table above). Prisma SD-WAN answered the lab tenant on 2026-12-15: an export read 53 of its 55 families, and a network context, a security zone, a network policy set, and a service label were created, updated, and removed again through `import --apply`. On 2026-12-15 and 2026-12-16 policy sets with network, security, and NAT rules, their order, prefixes, a path group, and a threshold profile were created, updated, and removed the same way. The delete of a NAT rule that the order of its set still named was refused, so `import` now writes that order before the deletes; that order of requests was not run again. Performance and priority rules were never sent to a tenant |

## Live test rounds

`import --apply` ran against the lab tenant on 2026-12-06 with objects named
`scmuggler-test-*`: tags, addresses, an address group, a service, a service
group, and pre security rules in one leaf folder, with moves to the top and
after another rule, and an AI Security topic and profile. Every plan applied
as printed, the diffs afterwards were clean apart from defaults the server
adds, and the tenant was restored.

A second round on the same day covered 26 of the collections added since: a
region, a schedule, an application filter and group, an external dynamic
list, a custom URL category, HIP object and profile, a dynamic user group, a
log forwarding profile, ten kinds of security profile, a data object, a
decryption exclusion, a profile group that names the profiles, and a security
rule that names the group and the other objects. They were created, each
updated with one PUT, and deleted again, and a diff against the snapshot taken
before showed no difference at the end. Three create requests were refused
along the way for a reason in the request (see [Limitations](limitations.md)), and each time
the import stopped there and the next run planned what was left.

A third round on 2026-12-07 covered the other rulebases. Three pre rules and
one post rule were created in each of the decryption, authentication,
application override, QoS, NAT, policy-based forwarding, and DoS protection
rulebases of the test folder, with a tag and an address they refer to (30
creates and 16 moves in one plan). The rules were then reordered (four moves,
one in each rulebase that has a move request, and three `?` lines for the
ones that have none), one rule of each rulebase was updated, and everything
was deleted again (30 deletes). Every plan applied as printed, and a diff
against the snapshot taken before showed no difference at the end. SD-WAN and
network packet broker rules could not be created on the lab tenant, because
the profiles they need could not be created there, so they were only read.

A fourth round on 2026-12-07 covered the settings, deployment, and mobile
agent collections, and there the lab tenant was only read, with one
exception: a custom spyware signature was created, updated, and deleted in
the test folder, and a custom vulnerability signature was created and
deleted. Every other write to these collections followed the API spec
and was tested against a fake API only until the seventh round below (see
[Settings and other shapes](collections.md#settings-and-other-shapes)).

These parts of `import --apply` were not tried against a real tenant:

- a service connection that names a backup connection (the lab tenant refused
  every value that was tried for it), an update of an agent profile, and
  writes to auto VPN clusters and to ten of the thirteen device settings
- an update of `bgp-routing` that empties a route list that holds entries
  (the request leaves the list out, and the plan says so with a `?` line)
- the HTTP 409 answer to a delete of a referenced object inside a plan. A
  direct delete of a tag that an address carried was refused with HTTP 409,
  as the API spec says, and `import` refuses to plan such a delete
- writes to local users and their groups, to the server profiles that hold a
  secret, to interfaces other than a tunnel interface, and to routers
- writes of SD-WAN and network packet broker rules
- an unknown outcome in the middle of a plan (an HTTP 5xx or a lost
  connection after a write was sent), which was tested against a fake API
  only. A plan that stopped at a request the API refused was seen, with its
  report of what was applied and what was not sent
- a profile that names DLP data profiles, and a tenant without AI Security
- a label on a snippet, a folder below one of the Prisma Access folders, and
  a rule of a snippet in a rulebase other than the security rules

A fifth round on 2026-12-13 covered snippets, folders, labels, and
variables. A test snippet with a tag, an address, a variable, and two rules, a test label, and a test folder with the label and the snippet attached and with a variable, an address that uses the variable, and security, NAT, and decryption rules were created in one plan of 14 operations. A second plan updated the tag and the folder, moved a rule of the folder above the snippet's marker, and reordered the snippet's rules (4 operations). A third moved a rule to right below the marker, and a fourth detached the snippet and deleted the objects again (12 operations). Every plan applied as printed, and the diffs against the tenant were clean. The folder, the snippet, and the label were then deleted by hand, because `import` never deletes these, and a diff against the snapshot taken before showed no difference.

A sixth round on 2026-12-14 was a search for bugs. Tests now generate the
variants of every rulebase and of the objects rules refer to (each action and
option, each reference to a local, an inherited, and a snippet object, hostile
text, every order of three rules) and run them through export, diff, and
import against a model of the API. A subset ran on the lab tenant: 64 objects
and 50 rules of the security, decryption, authentication, application
override, QoS, NAT, policy-based forwarding, and DoS protection rulebases
were created, changed, reordered, and deleted, among them rules in the post
rulebase of the security rules, a rule that changes its rulebase, and
descriptions with text that YAML could misread. Five bugs were found and
fixed (see [Limitations](limitations.md) for what remains), and a diff against the snapshot
taken before showed no difference at the end.

A seventh round on 2026-12-14 sent every kind of write that had only run
against a fake API. Test objects were created, updated, and deleted in the
folder that holds the Prisma Access config (objects, profiles, and rules of
four rulebases), among the network and identity collections (crypto
profiles, an IPsec tunnel, a zone, a tunnel interface, certificate and TLS
service profiles, authentication profiles, a sequence, and a rule), under
`Service Connections` (two service connections, a group, traffic steering
rules, an internal DNS server), under `Remote Networks` (a remote network
and a site), under `Mobile Users` (forwarding profiles and their parts, a
tunnel profile, an agent profile, an authentication setting), and in a test
folder (two device settings, route lists, an authentication portal). An AI
Security topic and profile went through the same steps again. Four settings
objects that the tenant already had (`bgp-routing`, `auto-vpn-settings`,
`mobile-agent-global-settings`, and the service settings of one folder) were
each changed in one field and restored, and the answer of the API afterwards
was byte for byte the one saved before. Four bugs were found and fixed (see
[Limitations](limitations.md) for what remains). At the end a diff against the snapshot
taken before showed no difference, and a new export held no test object.
Nothing was pushed, so what such a change does once it is pushed was not
seen.

A Cloud NGFW for AWS or Azure that Strata Cloud Manager manages sits in an
SCM folder and is configured through the same API endpoints as an NGFW
folder, so scmuggler covers it with the collections it already has. This
was checked against the API spec only: no tenant with a Cloud NGFW was
available, so it never ran against one.

Try a new kind of change on a test object first.

Everything was verified on one lab tenant on Linux. macOS and Windows were not
tried.
