# API response fixtures

Synthetic SCM and AI Security (Prisma AIRS) list responses for fake-transport
tests. Field names, nesting,
and JSON types match what `scmuggler probe` reported from a live tenant on
2026-12-04. Every value is invented: names start with `example-`, UUIDs are
zero-filled, and addresses come from the RFC 5737 documentation range.

| File | Endpoint | Shape source |
|---|---|---|
| `folders.json` | `GET /config/setup/v1/folders` | live, including optional `display_name`, `snippets`, the on-prem device fields, and root `parent` `""`. Like the live listing, it has no `Shared` entry |
| `addresses.json` | `GET /config/objects/v1/addresses` | live (`fqdn` item); `ip_netmask` item from the OpenAPI spec |
| `address-groups.json` | `GET /config/objects/v1/address-groups` | OpenAPI spec only; the live tenant had none |
| `services.json` | `GET /config/objects/v1/services` | live; predefined services come back without `id` |
| `service-groups.json` | `GET /config/objects/v1/service-groups` | OpenAPI spec only; the live tenant had none |
| `tags.json` | `GET /config/objects/v1/tags` | live, including the `override_*` fields |
| `security-rules-pre.json` | `GET /config/security/v1/security-rules?position=pre` | live, including a snippet marker that carries only `folder`, `id`, `name`, `policy_type`; its `name` is a snippet attached to the folder its `folder` names (`example-branch` in `folders.json`), and it marks where that snippet's rules sit in the rulebase |
| `security-rules-post.json` | `GET /config/security/v1/security-rules?position=post` | live; exported as the `security-rules-post` collection |
| `security-rules-snippet.json` | `GET /config/security/v1/security-rules?snippet=<name>&position=pre` | live (2026-12-06): each rule has `snippet` and no `folder`, and a web security rule (`policy_type` `Internet`) has no `action` |
| `<collection>.json` for the 83 collections added in item 17 (`regions.json`, `zones.json`, `profile-groups.json`, and so on) | `GET` of that collection's path | OpenAPI spec: one object with `id`, `name`, `folder`, and the fields the tests use. The reference fields hold names of the form `example-<collection>`. Where the collection has a secret field, the fixture holds the text `example-secret-value` there; the live API returns a hash or an encrypted string in such a field (2026-12-06) |
| `applications.json` | `GET /config/objects/v1/applications` | live (2026-12-06) for the layout: predefined entries carry `snippet: predefined-snippet` and no `id`, and each predefined name is listed twice. The custom application is from the spec |
| `error-folder-missing-prisma.json` | HTTP 400 body of a list request with a `folder` that one group of collections does not know | live (2026-12-06): code `PRISMA_ACCESS_API_I00013` with `details.errors[].msg` |
| `error-folder-one-of.json` | HTTP 400 body of a list request for a collection that exists in named folders only | live (2026-12-06): code `API_I00035` with a `details` string that starts with `"folder" must be one of` |
| `error-folder-missing.json` | HTTP 400 body of any list request with a `folder` the config API does not know | live (2026-12-05): code `API_I00013` with `details.message` |
| `<rulebase>.json` and `<rulebase>-post.json` for the nine rulebases added in item 18 (`decryption-rules.json`, `nat-rules-post.json`, and so on) | `GET` of that rulebase's path with `position=pre` or `position=post` | live (2026-12-07) for decryption, authentication, application override, QoS, NAT, PBF, and DoS protection rules, including the object form of `from` and `to` in a DoS protection rule and the translation fields of a NAT rule; OpenAPI spec for SD-WAN and network packet broker rules. Each pre file ends with a snippet marker (`folder`, `id`, `name`; `snippet_ref` in the SD-WAN file; `loc` and `type` in the packet broker file) |
| `decryption-rules-snippet.json` | `GET /config/security/v1/decryption-rules?snippet=<name>&position=pre` | live (2026-12-07): each rule has `snippet` and no `folder` |
| `decryption-rules-merged.json` | `GET /config/security/v1/decryption-rules` for a folder that answers both positions with one list | live (2026-12-07) for the marker with `position: pre`; the rule without `position` after it is invented, to exercise the placement of an unmarked item (live, the only unmarked item was a marker) |
| `rules-count-only.json` | HTTP 200 answer of `sdwan-rules` and `network_packet_broker_rules` for a folder they do not serve | live (2026-12-07): `data` is one object with the single key `count` |
| `error-snippet-missing-prisma.json` | HTTP 400 body of an `sdwan-rules` or `network_packet_broker_rules` list request with a `snippet` the API does not know | live (2026-12-07): code `PRISMA_ACCESS_API_I00013` with `details.errors[].msg` |
| `error-snippet-missing.json` | HTTP 400 body of a list request with a `snippet` the config API does not know | live (2026-12-06): code `API_I00013` with `details.message` |
| `error-folder-pattern.json` | HTTP 400 body of a security-rules list request for a folder the API excludes | live (2026-12-05): code `API_I00035` with a `details` list of strings |
| `<collection>.json` for the 47 default collections added in item 19 and for `vulnerability-protection-signatures.json` | `GET` of that collection's path | The file has the shape of the answer: `data`, `limit`, `offset`, `total` for a paged list; a bare JSON array for the device settings, the route lists, and `mobile-agent-infrastructure-settings.json`; and one JSON object for `bgp-routing.json`, `shared-infrastructure-settings.json`, `auto-vpn-settings.json`, `mobile-agent-global-settings.json`, and `mobile-agent-locations.json`. Key names are live (2026-12-07) where the lab tenant holds an object (remote network with `details` and `connection_type`, service connection, bandwidth allocation, BGP routing, shared infrastructure settings, the mobile-agent files, `service-settings`, `update-schedule`, `ssl-decryption-settings`, `saas-tenant-restrictions`, `auto-vpn-settings`, and a custom spyware signature) and from the OpenAPI spec otherwise. The secret fields hold `example-secret-value`; they are from the spec, because no lab object uses one, except `api_key` and `egress_ip_notification_url` of the shared infrastructure settings, which are live key names. In `agent-profiles.json` the app settings (`gp_app_config.config`) hold one entry of each kind the secret rule tells apart: the two settings the spec defines (`connect-method` and `tunnel-mtu`, which are kept), a setting with another name, an entry without a name, and an entry that is a map of a setting name to its value (all three hidden); the last three are invented. A settings object has no `name`, a signature has `threat_id` and `threatname`, and the mobile-agent profiles have no `id` |
| `airs-topics.json` | `GET /aisec/v1/mgmt/topics` on `api.sase.paloaltonetworks.com` | live (2026-12-06): `custom_topics`, `next_offset`, and `pagination` with `limit`, `skip`, `total_items` |
| `airs-profiles.json` | `GET /aisec/v1/mgmt/profiles` | live (2026-12-06): `ai_profiles` with two revisions of one profile, each with its own `profile_id`; the topic guardrail entry with `topic_id` and `revision` as the API stores a reference. The last page of a listing has no `next_offset` |
| `airs-error-access-denied.json` | HTTP 403 body of a path the AIRS API does not serve | live (2026-12-06): `error.code` `AUTHZ_DENIED` |

Each SCM list file of a paged collection is a single page: `data`, `limit`, `offset`, `total`. The
AIRS list files are single pages too. Email addresses in them end in
`example.com`.
