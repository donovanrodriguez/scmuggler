use super::*;
use std::collections::HashMap;
use std::sync::OnceLock;

pub(super) const SECURITY_RULES: &str = "/config/security/v1/security-rules";

/// The security rule arrays the OpenAPI spec marks `uniqueItems: true`
/// (`base-rule-properties` and `security-rule-type`). Arrays the spec does
/// not mark that way (`source_hip`, `profile_setting.group`, `devices`,
/// `allow_url_category`, and the rest) are not listed and keep their order.
const RULE_SETS: &[&str] = &[
    "application",
    "category",
    "destination",
    "destination_hip",
    "from",
    "service",
    "source",
    "source_user",
    "tag",
    "to",
];

/// A listed rule can carry `position`, which repeats the rulebase its file
/// is named after and is absent from the same rule in other listings.
const RULE_STRIP: &[&str] = &["position"];

/// What `source` and `destination` of a rule can name.
const ADDRESS_KINDS: &[&str] = &[
    "addresses",
    "address-groups",
    "regions",
    "external-dynamic-lists",
];
const SERVICE_KINDS: &[&str] = &["services", "service-groups"];
const APPLICATION_KINDS: &[&str] = &["applications", "application-groups", "application-filters"];
const CATEGORY_KINDS: &[&str] = &["url-categories", "external-dynamic-lists"];

pub(super) const fn to(field: &'static str, to: &'static [&'static str]) -> Reference {
    Reference {
        field,
        to,
        peer: false,
        deferrable: false,
        unchecked: false,
        words: &[],
    }
}

const fn peer(field: &'static str, to: &'static [&'static str]) -> Reference {
    Reference {
        field,
        to,
        peer: true,
        deferrable: false,
        unchecked: false,
        words: &[],
    }
}

/// A reference the API does not check on a write (`Reference::unchecked`).
const fn unchecked(field: &'static str, to: &'static [&'static str]) -> Reference {
    Reference {
        field,
        to,
        peer: false,
        deferrable: false,
        unchecked: true,
        words: &[],
    }
}

/// A reference whose entry a create can leave out and a later update adds
/// (`Reference::deferrable`).
const fn later(field: &'static str, to: &'static [&'static str]) -> Reference {
    Reference {
        field,
        to,
        peer: false,
        deferrable: true,
        unchecked: false,
        words: &[],
    }
}

/// The key that holds the port (or the unit) an interface with a variable
/// name stands for. The spec gives it to the ethernet, aggregate, VLAN,
/// loopback, and tunnel interfaces ("Default interface assignment").
const PORT: &[&str] = &["default_value"];

/// Collections whose objects share one set of names in a folder: the API
/// refuses a create in one under a name the other holds. Seen live on
/// 2026-12-14 for an address group under the name of an address (HTTP 400,
/// `is already in use`); no other pair was tried.
pub const SHARED_NAMES: &[&[&str]] = &[&["addresses", "address-groups"]];

/// What a security rule can name (PAN-OS object semantics; see "Reference
/// fields" in CLAUDE.md for what was seen live).
const RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("application", APPLICATION_KINDS),
    to("category", CATEGORY_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    hip("source_hip"),
    hip("destination_hip"),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("schedule", &["schedules"]),
    to("log_setting", &["log-forwarding-profiles"]),
    to("profile_setting.group", &["profile-groups"]),
    // The fields of a web security rule (**spec**, `security-rule-type`
    // of `security-services.yaml`; no such rule could be written to the
    // lab tenant).
    to("block_url_category", CATEGORY_KINDS),
    to("allow_url_category.name", CATEGORY_KINDS),
    to("block_web_application", APPLICATION_KINDS),
    to("allow_web_application.name", APPLICATION_KINDS),
];

/// Interfaces a rule can name. Interface objects are named by the variable
/// or port they stand for (`$example-uplink`, for instance).
const INTERFACE_KINDS: &[&str] = &[
    "ethernet-interfaces",
    "aggregate-interfaces",
    "layer3-subinterfaces",
    "vlan-interfaces",
    "loopback-interfaces",
    "tunnel-interfaces",
];

/// Every collection that holds interfaces. A zone, a router, a tunnel, or
/// a settings object names an interface of any of them.
pub(super) const ANY_INTERFACE: &[&str] = &[
    "ethernet-interfaces",
    "aggregate-interfaces",
    "layer2-subinterfaces",
    "layer3-subinterfaces",
    "vlan-interfaces",
    "loopback-interfaces",
    "tunnel-interfaces",
];
/// The interfaces a subinterface can sit below.
const PARENT_INTERFACES: &[&str] = &["ethernet-interfaces", "aggregate-interfaces"];

/// The reference fields of the rulebases other than security rules. The
/// field names are the spec's, except where "Item 18 API facts" in
/// CLAUDE.md records another live shape (`from.zone` and `to.zone` of a
/// DoS protection rule, the translation fields of a NAT rule).
const DECRYPTION_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("category", CATEGORY_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    hip("source_hip"),
    hip("destination_hip"),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("log_setting", &["log-forwarding-profiles"]),
    to("profile", &["decryption-profiles"]),
    to(
        "type.ssl_inbound_inspection.certificates",
        &["certificates"],
    ),
];

/// **spec** field names (`ha-templates` and `link-group` of
/// `device-settings.yaml`); none was seen on a tenant.
const HA_TEMPLATE_REFS: &[Reference] = &[
    to("ha_interface_profile", &["ha-interface-profiles"]),
    to("ha_group_profile", &["ha-group-profiles"]),
    to("ha_monitoring_profile", &["ha-monitoring-profiles"]),
];

/// `location` repeats the folder and `type` says that it is one (seen live
/// for the device context segments and, on 2026-12-28, for the HA group
/// and monitoring profiles; taken to hold for the other three).
const FOLDER_ECHO_KEYS: &[&str] = &["location", "type"];

const HA_MONITORING_REFS: &[Reference] =
    &[to("link_monitoring.link_group.interface", ANY_INTERFACE)];

const AUTHENTICATION_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("category", CATEGORY_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    hip("source_hip"),
    hip("destination_hip"),
    hip("hip_profiles"),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("log_setting", &["log-forwarding-profiles"]),
    to("group_tag", &["tags"]),
    // The lab tenant says the value "must be a valid authentication-object,
    // authentication-profile, or authentication-sequence" (seen live on
    // 2026-12-14). Authentication objects are in no exported collection.
    to(
        "authentication_enforcement",
        &["authentication-profiles", "authentication-sequences"],
    ),
];

const APP_OVERRIDE_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("application", APPLICATION_KINDS),
    to("group_tag", &["tags"]),
];

const QOS_RULE_REFS: &[Reference] = &[to("schedule", &["schedules"])];

const NAT_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("to_interface", INTERFACE_KINDS),
    to(
        "destination_translation.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.dynamic_ip_and_port.interface_address.interface",
        INTERFACE_KINDS,
    ),
    to(
        "source_translation.dynamic_ip_and_port.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.dynamic_ip.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.static_ip.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.dynamic_ip.fallback.translated_address",
        &["addresses", "address-groups"],
    ),
    to(
        "source_translation.dynamic_ip.fallback.interface_address.interface",
        INTERFACE_KINDS,
    ),
    to(
        "dynamic_destination_translation.translated_address",
        &["addresses", "address-groups"],
    ),
];

const PBF_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("application", APPLICATION_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    unchecked("from.zone", &["zones"]),
    to("from.interface", INTERFACE_KINDS),
    to("schedule", &["schedules"]),
    to("action.forward.egress_interface", INTERFACE_KINDS),
];

const DOS_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    unchecked("from.zone", &["zones"]),
    to("from.interface", INTERFACE_KINDS),
    unchecked("to.zone", &["zones"]),
    to("to.interface", INTERFACE_KINDS),
    to("schedule", &["schedules"]),
    to("log_setting", &["log-forwarding-profiles"]),
    to("protection.aggregate.profile", &["dos-protection-profiles"]),
    to(
        "protection.classified.profile",
        &["dos-protection-profiles"],
    ),
    // The spec gives `from` and `to` as arrays of zone names; the lab
    // tenant stores the object form above.
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
];

const SDWAN_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("application", APPLICATION_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to("path_quality_profile", &["sdwan-path-quality-profiles"]),
    to("saas_quality_profile", &["sdwan-saas-quality-profiles"]),
    to(
        "error_correction_profile",
        &["sdwan-error-correction-profiles"],
    ),
    to(
        "action.traffic_distribution_profile",
        &["sdwan-traffic-distribution-profiles"],
    ),
];

const PACKET_BROKER_RULE_REFS: &[Reference] = &[
    to("source", ADDRESS_KINDS),
    to("destination", ADDRESS_KINDS),
    to("service", SERVICE_KINDS),
    to("application", APPLICATION_KINDS),
    to("source_user", &["dynamic-user-groups"]),
    hip("source_hip"),
    hip("destination_hip"),
    unchecked("from", &["zones"]),
    unchecked("to", &["zones"]),
    to(
        "action.packet_broker_profile",
        &["network_packet_broker_profiles"],
    ),
    to("group_tag", &["tags"]),
];

const DECRYPTION_RULES: &str = "/config/security/v1/decryption-rules";
const AUTHENTICATION_RULES: &str = "/config/identity/v1/authentication-rules";
const APP_OVERRIDE_RULES: &str = "/config/security/v1/app-override-rules";
const QOS_RULES: &str = "/config/network/v1/qos-policy-rules";
const NAT_RULES: &str = "/config/network/v1/nat-rules";
const PBF_RULES: &str = "/config/network/v1/pbf-rules";
const DOS_RULES: &str = "/config/security/v1/dos-protection-rules";
const SDWAN_RULES: &str = "/config/network/v1/sdwan-rules";
const PACKET_BROKER_RULES: &str = "/config/network/v1/network_packet_broker_rules";

const PROFILE_GROUP_REFS: &[Reference] = &[
    to("spyware", &["anti-spyware-profiles"]),
    to("vulnerability", &["vulnerability-protection-profiles"]),
    to(
        "virus_and_wildfire_analysis",
        &["wildfire-anti-virus-profiles"],
    ),
    to("url_filtering", &["url-access-profiles"]),
    to("file_blocking", &["file-blocking-profiles"]),
    to("dns_security", &["dns-security-profiles"]),
    to("data_filtering", &["data-filtering-profiles"]),
];

const URL_ACCESS_REFS: &[Reference] = &[
    to("alert", CATEGORY_KINDS),
    to("allow", CATEGORY_KINDS),
    to("block", CATEGORY_KINDS),
    to("continue", CATEGORY_KINDS),
    to("redirect", CATEGORY_KINDS),
    to("credential_enforcement.alert", CATEGORY_KINDS),
    to("credential_enforcement.allow", CATEGORY_KINDS),
    to("credential_enforcement.block", CATEGORY_KINDS),
    to("credential_enforcement.continue", CATEGORY_KINDS),
];

const AUTH_PROFILE_REFS: &[Reference] = &[
    to(
        "method.kerberos.server_profile",
        &["kerberos-server-profiles"],
    ),
    to("method.ldap.server_profile", &["ldap-server-profiles"]),
    to("method.radius.server_profile", &["radius-server-profiles"]),
    to("method.saml_idp.server_profile", &["saml-server-profiles"]),
    to(
        "method.saml_idp.certificate_profile",
        &["certificate-profiles"],
    ),
    to("method.tacplus.server_profile", &["tacacs-server-profiles"]),
    to("multi_factor_auth.factors", &["mfa-servers"]),
];

const LOG_MATCH_REFS: &[Reference] = &[
    to("send_syslog", &["syslog-server-profiles"]),
    to("send_http", &["http-server-profiles"]),
];

/// The header and parameter values and the URL format of a payload format,
/// which the API lists as plain text.
const HTTP_FORMAT_SECRETS: &[&str] = &[
    "format.*.headers.value",
    "format.*.params.value",
    "format.*.url_format",
];

const EDL_SECRETS: &[&str] = &[
    "type.domain.auth.password",
    "type.imei.auth.password",
    "type.imsi.auth.password",
    "type.ip.auth.password",
    "type.url.auth.password",
    "type.*.url@url",
];

const OSPFV3_KEYS: &[&str] = &[
    "vrf.ospf.auth_profile.password",
    "vrf.ospf.auth_profile.md5.key",
    "vrf.ospfv3.auth_profile.esp.authentication.*.key",
    "vrf.ospfv3.auth_profile.esp.encryption.key",
    "vrf.ospfv3.auth_profile.ah.*.key",
];

const VIRTUAL_ROUTER_SECRETS: &[&str] = &[
    "protocol.bgp.auth_profile.secret",
    "protocol.ospf.auth_profile.password",
    "protocol.ospf.auth_profile.md5.key",
    "protocol.ospfv3.auth_profile.ah.*.key",
    "protocol.ospfv3.auth_profile.esp.authentication.*.key",
    "protocol.ospfv3.auth_profile.esp.encryption.key",
    "protocol.rip.auth_profile.password",
    "protocol.rip.auth_profile.md5.key",
];

/// How an object with a private key is exported and imported: `POST
/// <path>/<id><export>` with `format: pem` and a passphrase answers the
/// PEM text under `answer`, with an encrypted key block when the object
/// has a key, and `POST <path><import>` creates the object from the
/// base64 of the PEM text a listing holds under `public`, and of the key
/// with its passphrase when the snapshot holds them (both seen live for
/// certificates on 2026-12-24). A snapshot holds the key under `key` and
/// the passphrase under `passphrase`; no listing has those two keys, so a
/// comparison leaves them out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keyed {
    pub export: &'static str,
    pub import: &'static str,
    pub answer: &'static str,
    pub public: &'static str,
    pub key: &'static str,
    pub passphrase: &'static str,
}

pub(crate) const fn collection(name: &'static str, path: &'static str) -> Collection {
    Collection {
        name,
        path,
        refs: &[],
        everywhere_since: None,
        list: Listing {
            query: &[],
            page_size: None,
            answer: Answer::Paged,
            listed_folder_name: false,
            drop_predefined: false,
            catalog: None,
            folders_only: false,
            bound_to: &[],
            unset_statuses: &[],
            unserved: false,
        },
        shape: Shape {
            identity: Identity::Name,
            order: Order::Unordered,
            content_key: None,
            server_named: false,
            one_entry: false,
            unique_in_line: &[],
        },
        canon: Canonical {
            strip: &[],
            sets: &[],
        },
        secret: Secrets {
            paths: &[],
            listed: &[],
            by_id: &[],
            keyed: None,
            new_secret: None,
        },
        write: WriteRules {
            address: Address::Id,
            folder_in: FolderIn::Body,
            writes: Writes::Allowed,
            no_create: None,
            no_update: None,
            no_delete: None,
            delete_by_id: false,
            recreated: false,
            takes_capacity: false,
            server_kept: &[],
            only_sends: &[],
            unsent_when_empty: &[],
            unsent_when_false: &[],
            unsent_empty_objects: &[],
            unsent_defaults: &[],
            unsent_words: &[],
            sent_entries: None,
        },
    }
}

pub(super) const PRE: &[(&str, &str)] = &[("position", "pre")];
const POST: &[(&str, &str)] = &[("position", "post")];

/// One rulebase of `path`: an ordered collection listed and created with
/// `position`. The name of the post rulebase ends in `-post`.
const fn rulebase(
    name: &'static str,
    path: &'static str,
    position: &'static [(&'static str, &'static str)],
) -> Collection {
    collection(name, path)
        .query(position)
        .in_order()
        .strip(RULE_STRIP)
}

const fn rules(
    name: &'static str,
    position: &'static [(&'static str, &'static str)],
) -> Collection {
    rulebase(name, SECURITY_RULES, position)
        .sets(RULE_SETS)
        .refs(RULE_REFS)
        .movable()
        .content("action")
}

// Item 19: reasons a collection is exported and compared but never written.
/// Seen live on 2026-12-24 for the shared infrastructure settings: `PUT
/// <path>` takes `infrastructure_subnet`, `infra_bgp_as`, and the two
/// connector block lists under hyphenated names (the listed underscore
/// names are refused) and answers the whole object. A changed
/// `infra_bgp_as` was stored and restored. The other listed keys are the
/// server's (addresses it assigns, the API key, the notification URL,
/// which is refused unless it is a non-empty text).
const INFRASTRUCTURE_SENDS: &[(&str, &str)] = &[
    ("infrastructure_subnet", "infrastructure_subnet"),
    ("infra_bgp_as", "infra_bgp_as"),
    ("connector_connector_blocks", "connector-connector-blocks"),
    (
        "connector_application_blocks",
        "connector-application-blocks",
    ),
    (
        "connector_connector_blocks_v6",
        "connector-connector-blocks-v6",
    ),
    (
        "connector_application_blocks_v6",
        "connector-application-blocks-v6",
    ),
];
/// Seen live on 2026-12-24: `PUT <path>` with the listed object and
/// another `allocated_bandwidth` answers 200 with the object and the
/// listing shows the change; a `POST` under the name of an allocation that
/// exists is refused. The delete (a query with the name and the SPN names,
/// spec only) was never sent.
/// The mobile user infrastructure settings: one entry that the tenant has
/// once Mobile Users is set up. Seen live on 2026-12-24: `PUT
/// <path>?folder=Mobile Users` with the listed entry without `id` and
/// `folder` answers 200 with the stored object.
const ONE_PER_TENANT: &str =
    "a tenant has one such entry, which exists once Mobile Users is set up, so it is only updated";
const REMOTE_NETWORKS: &[&str] = &["Remote Networks"];
const SERVICE_CONNECTIONS: &[&str] = &["Service Connections"];
const MOBILE_USERS: &[&str] = &["Mobile Users"];
const PRISMA_ACCESS: &[&str] = &["Shared"];
const ROOT: &[&str] = &["All"];

const COOKIE_CERT_REFS: &[Reference] = &[
    to(
        "authentication_override.cookie_encrypt_decrypt_cert",
        &["certificates"],
    ),
    to(
        "authentication_override.accept_cookie.cookie_encrypt_decrypt_cert",
        &["certificates"],
    ),
];
const FORWARDING_PROFILE_REFS: &[Reference] = &[
    to(
        "type.pac_file.forwarding_rules.user_locations",
        &["forwarding-profile-user-locations"],
    ),
    to(
        "type.pac_file.forwarding_rules.destinations",
        &["forwarding-profile-destinations"],
    ),
    to(
        "type.pac_file.forwarding_rules.connectivity",
        &["forwarding-profile-regional-and-custom-proxies"],
    ),
    to(
        "type.global_protect_proxy.forwarding_rules.user_locations",
        &["forwarding-profile-user-locations"],
    ),
    to(
        "type.global_protect_proxy.forwarding_rules.destinations",
        &["forwarding-profile-destinations"],
    ),
    to(
        "type.global_protect_proxy.forwarding_rules.connectivity",
        &["forwarding-profile-regional-and-custom-proxies"],
    ),
    to(
        "type.ztna_agent.forwarding_rules.user_locations",
        &["forwarding-profile-user-locations"],
    ),
    to(
        "type.ztna_agent.forwarding_rules.source_applications",
        &["forwarding-profile-source-applications"],
    ),
    to(
        "type.ztna_agent.forwarding_rules.destinations",
        &["forwarding-profile-destinations"],
    ),
    to(
        "type.ztna_agent.forwarding_rules.connectivity",
        &["forwarding-profile-regional-and-custom-proxies"],
    ),
];
const NTP_KEYS: &[&str] = &[
    "services.ntp_servers.primary_ntp_server.authentication_type.symmetric_key.algorithm.md5.authentication_key",
    "services.ntp_servers.primary_ntp_server.authentication_type.symmetric_key.algorithm.sha1.authentication_key",
    "services.ntp_servers.secondary_ntp_server.authentication_type.symmetric_key.algorithm.md5.authentication_key",
    "services.ntp_servers.secondary_ntp_server.authentication_type.symmetric_key.algorithm.sha1.authentication_key",
    "services.secure_proxy_password",
];

/// The app settings of an agent profile are name and value pairs. The value
/// of every entry is hidden, except for the two names the spec defines,
/// which are plain modes (`connect-method` and `tunnel-mtu`). Whether the
/// API returns a passcode under another name was not seen, so every other
/// entry counts as a secret.
const APP_SETTINGS: &str = "gp_app_config.config.value@!connect-method,tunnel-mtu";

/// A device setting: every folder defines at most one object, which has an
/// `id` and no `name`, and the listing is a bare array (HTTP 500 when
/// `limit` and `offset` are sent, seen live).
const fn device_setting(name: &'static str, path: &'static str) -> Collection {
    collection(name, path)
        .bare()
        .single()
        .by_listed_folder_name()
}

/// A collection of the mobile-agent API, which exists in the folder
/// `Mobile Users` only and takes the folder as a query parameter.
pub(super) const fn mobile_agent(name: &'static str, path: &'static str) -> Collection {
    collection(name, path)
        .bound_to(MOBILE_USERS)
        .folder_in(FolderIn::Query)
}

/// Config collections exported per snapshot, in dependency order (objects
/// before the profiles, groups, and policies that reference them). Every
/// entry is listed with `folder`, `limit`, and `offset`, answers
/// `{data, limit, offset, total}`, and identifies its objects by `name`.
/// Security rules are split by `position` because the API lists the pre and
/// post rulebases separately, and both are `ordered`: a rulebase is
/// evaluated top to bottom. "Config paths" in CLAUDE.md accounts for every
/// path of the spec, also the ones that are not here.
pub const EXPORT_PATHS: &[Collection] = &[
    collection("addresses", "/config/objects/v1/addresses"),
    collection("address-groups", "/config/objects/v1/address-groups")
        .refs(&[to("static", &["addresses", "address-groups"])]),
    collection("services", "/config/objects/v1/services"),
    collection("service-groups", "/config/objects/v1/service-groups")
        .refs(&[to("members", SERVICE_KINDS)]),
    collection("tags", "/config/objects/v1/tags"),
    // Every folder lists the 568 predefined regions, 250 of them twice.
    collection("regions", "/config/objects/v1/regions").without_predefined(),
    collection("schedules", "/config/objects/v1/schedules"),
    collection("certificates", "/config/identity/v1/certificates")
        .secrets(&["private_key", "passphrase"])
        .keyed(CERTIFICATE_KEYS),
    collection(
        "certificate-profiles",
        "/config/identity/v1/certificate-profiles",
    )
    .refs(&[to("ca_certificates.name", &["certificates"])]),
    collection(
        "application-filters",
        "/config/objects/v1/application-filters",
    ),
    collection(
        "application-groups",
        "/config/objects/v1/application-groups",
    )
    .refs(&[to("members", APPLICATION_KINDS)]),
    collection(
        "external-dynamic-lists",
        "/config/objects/v1/external-dynamic-lists",
    )
    .secrets(EDL_SECRETS)
    .listed_secrets(&["type.*.url@url"])
    .refs(&[
        to("type.domain.certificate_profile", &["certificate-profiles"]),
        to("type.imei.certificate_profile", &["certificate-profiles"]),
        to("type.imsi.certificate_profile", &["certificate-profiles"]),
        to("type.ip.certificate_profile", &["certificate-profiles"]),
        to("type.url.certificate_profile", &["certificate-profiles"]),
    ]),
    collection("url-categories", "/config/security/v1/url-categories"),
    collection("hip-objects", "/config/objects/v1/hip-objects"),
    collection("hip-profiles", "/config/objects/v1/hip-profiles"),
    collection(
        "dynamic-user-groups",
        "/config/objects/v1/dynamic-user-groups",
    ),
    collection(
        "syslog-server-profiles",
        "/config/objects/v1/syslog-server-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "http-server-profiles",
        "/config/objects/v1/http-server-profiles",
    )
    .secrets(HTTP_FORMAT_SECRETS)
    .listed_secrets(HTTP_FORMAT_SECRETS)
    .refs(&[to("server.certificate_profile", &["certificate-profiles"])])
    .by_listed_folder_name(),
    collection(
        "log-forwarding-profiles",
        "/config/objects/v1/log-forwarding-profiles",
    )
    .refs(&[
        to("match_list.send_syslog", &["syslog-server-profiles"]),
        to("match_list.send_http", &["http-server-profiles"]),
    ])
    .by_listed_folder_name(),
    collection("config-match-list", "/config/network/v1/config-match-list")
        .refs(LOG_MATCH_REFS)
        .by_listed_folder_name(),
    collection(
        "globalprotect-match-list",
        "/config/network/v1/globalprotect-match-list",
    )
    .refs(LOG_MATCH_REFS)
    .by_listed_folder_name(),
    collection(
        "hipmatch-match-list",
        "/config/network/v1/hipmatch-match-list",
    )
    .refs(LOG_MATCH_REFS)
    .by_listed_folder_name(),
    collection("iptag-match-list", "/config/network/v1/iptag-match-list")
        .refs(LOG_MATCH_REFS)
        .by_listed_folder_name(),
    collection("system-match-list", "/config/network/v1/system-match-list")
        .refs(LOG_MATCH_REFS)
        .by_listed_folder_name(),
    collection("userid-match-list", "/config/network/v1/userid-match-list")
        .refs(LOG_MATCH_REFS)
        .by_listed_folder_name(),
    collection("ocsp-responders", "/config/identity/v1/ocsp-responders"),
    collection("scep-profiles", "/config/identity/v1/scep-profiles")
        .secrets(&["scep_challenge.fixed", "scep_challenge.dynamic.password"]),
    collection(
        "tls-service-profiles",
        "/config/identity/v1/tls-service-profiles",
    )
    .refs(&[to("certificate", &["certificates"])]),
    collection(
        "kerberos-server-profiles",
        "/config/identity/v1/kerberos-server-profiles",
    ),
    collection(
        "ldap-server-profiles",
        "/config/identity/v1/ldap-server-profiles",
    )
    .secrets(&["bind_password"]),
    collection(
        "radius-server-profiles",
        "/config/identity/v1/radius-server-profiles",
    )
    .secrets(&["server.secret"]),
    collection(
        "saml-server-profiles",
        "/config/identity/v1/saml-server-profiles",
    )
    .refs(&[to("certificate", &["certificates"])]),
    collection(
        "tacacs-server-profiles",
        "/config/identity/v1/tacacs-server-profiles",
    )
    .secrets(&["server.secret"]),
    collection("mfa-servers", "/config/identity/v1/mfa-servers")
        .secrets(&[
            "mfa_vendor_type.duo_security_v2.duo_integration_key",
            "mfa_vendor_type.duo_security_v2.duo_secret_key",
            "mfa_vendor_type.okta_adaptive_v1.okta_token",
            "mfa_vendor_type.ping_identity_v1.ping_token",
            "mfa_vendor_type.ping_identity_v1.ping_use_base64_key",
            "mfa_vendor_type.rsa_securid_access_v1.rsa_accesskey",
        ])
        .refs(&[to("mfa_cert_profile", &["certificate-profiles"])]),
    collection("local-users", "/config/identity/v1/local-users")
        .secrets(&["password"])
        .secrets_by_id(&["password"])
        .new_secret("password"),
    collection("local-user-groups", "/config/identity/v1/local-user-groups")
        .refs(&[to("user", &["local-users"])]),
    collection(
        "authentication-profiles",
        "/config/identity/v1/authentication-profiles",
    )
    .secrets(&["single_sign_on.kerberos_keytab"])
    .refs(AUTH_PROFILE_REFS),
    collection(
        "authentication-sequences",
        "/config/identity/v1/authentication-sequences",
    )
    .refs(&[to("authentication_profiles", &["authentication-profiles"])]),
    collection(
        "interface-management-profiles",
        "/config/network/v1/interface-management-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "zone-protection-profiles",
        "/config/network/v1/zone-protection-profiles",
    ),
    collection("lldp-profiles", "/config/network/v1/lldp-profiles").by_listed_folder_name(),
    collection("link-tags", "/config/network/v1/link-tags").by_listed_folder_name(),
    collection(
        "ethernet-interfaces",
        "/config/network/v1/ethernet-interfaces",
    )
    .secrets(&[
        "layer3.pppoe.password",
        "layer3.ddns_config.ddns_vendor_config",
    ])
    .listed_secrets(&["layer3.ddns_config.ddns_vendor_config"])
    .refs(&[
        to(
            "layer3.interface_management_profile",
            &["interface-management-profiles"],
        ),
        // Seen live on 2026-12-16: the create of a member port is refused
        // while the aggregate interface it names does not exist. The
        // aggregate interfaces rank after this collection, and the import
        // planner orders the two writes by the reference.
        to("aggregate_group", &["aggregate-interfaces"]),
    ])
    .unique_in_line(PORT)
    .by_listed_folder_name(),
    collection(
        "aggregate-interfaces",
        "/config/network/v1/aggregate-interfaces",
    )
    .secrets(&["layer3.ddns_config.ddns_vendor_config"])
    .listed_secrets(&["layer3.ddns_config.ddns_vendor_config"])
    .unique_in_line(PORT)
    .by_listed_folder_name(),
    collection(
        "layer2-subinterfaces",
        "/config/network/v1/layer2-subinterfaces",
    )
    .refs(&[to("parent_interface", PARENT_INTERFACES)])
    .by_listed_folder_name(),
    collection(
        "layer3-subinterfaces",
        "/config/network/v1/layer3-subinterfaces",
    )
    .secrets(&["ddns_config.ddns_vendor_config"])
    .listed_secrets(&["ddns_config.ddns_vendor_config"])
    .refs(&[to("parent_interface", PARENT_INTERFACES)])
    .by_listed_folder_name(),
    collection("vlan-interfaces", "/config/network/v1/vlan-interfaces")
        .secrets(&["ddns_config.ddns_vendor_config"])
        .listed_secrets(&["ddns_config.ddns_vendor_config"])
        .unique_in_line(PORT)
        .by_listed_folder_name(),
    collection(
        "loopback-interfaces",
        "/config/network/v1/loopback-interfaces",
    )
    .unique_in_line(PORT)
    .by_listed_folder_name(),
    collection("tunnel-interfaces", "/config/network/v1/tunnel-interfaces")
        .unique_in_line(PORT)
        .by_listed_folder_name(),
    collection("dhcp-interfaces", "/config/network/v1/dhcp-interfaces")
        .refs(&[to("name", ANY_INTERFACE)])
        .by_listed_folder_name(),
    collection("zones", "/config/network/v1/zones")
        .refs(&[
            to(
                "network.zone_protection_profile",
                &["zone-protection-profiles"],
            ),
            to("network.log_setting", &["log-forwarding-profiles"]),
            to("network.layer3", ANY_INTERFACE),
            to("network.layer2", ANY_INTERFACE),
            to("network.virtual_wire", ANY_INTERFACE),
            to("network.tap", ANY_INTERFACE),
        ])
        .by_listed_folder_name(),
    collection(
        "ike-crypto-profiles",
        "/config/network/v1/ike-crypto-profiles",
    ),
    collection(
        "ipsec-crypto-profiles",
        "/config/network/v1/ipsec-crypto-profiles",
    ),
    collection("ike-gateways", "/config/network/v1/ike-gateways")
        .secrets(&[
            "authentication.pre_shared_key.key",
            "protocol.ikev2.pq_ppk.keys.key",
        ])
        .refs(&[
            to(
                "protocol.ikev1.ike_crypto_profile",
                &["ike-crypto-profiles"],
            ),
            to(
                "protocol.ikev2.ike_crypto_profile",
                &["ike-crypto-profiles"],
            ),
            to(
                "authentication.certificate.certificate_profile",
                &["certificate-profiles"],
            ),
            to(
                "authentication.certificate.local_certificate.local_certificate_name",
                &["certificates"],
            ),
            to("local_address.interface", ANY_INTERFACE),
        ])
        .unsent_when_false(&["ipv6"])
        .unsent_defaults(&[("protocol.version", "ikev2-preferred")]),
    collection("ipsec-tunnels", "/config/network/v1/ipsec-tunnels")
        .refs(&[
            to("auto_key.ike_gateway.name", &["ike-gateways"]),
            to("auto_key.ipsec_crypto_profile", &["ipsec-crypto-profiles"]),
            to("tunnel_interface", &["tunnel-interfaces"]),
        ])
        .unsent_when_false(&["ipv6"]),
    collection("gre-tunnels", "/config/network/v1/gre-tunnels")
        .refs(&[
            to("tunnel_interface", &["tunnel-interfaces"]),
            to("local_address.interface", ANY_INTERFACE),
        ])
        .by_listed_folder_name(),
    collection("dns-proxies", "/config/network/v1/dns-proxies")
        .refs(&[to("interface", ANY_INTERFACE)])
        .by_listed_folder_name(),
    collection("qos-profiles", "/config/network/v1/qos-profiles"),
    collection(
        "network_packet_broker_profiles",
        "/config/network/v1/network_packet_broker_profiles",
    )
    .by_listed_folder_name(),
    collection("bgp-auth-profiles", "/config/network/v1/bgp-auth-profiles")
        .secrets(&["secret"])
        .by_listed_folder_name(),
    collection(
        "bgp-address-family-profiles",
        "/config/network/v1/bgp-address-family-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "route-community-lists",
        "/config/network/v1/route-community-lists",
    )
    .by_listed_folder_name(),
    collection(
        "route-path-access-lists",
        "/config/network/v1/route-path-access-lists",
    )
    .by_listed_folder_name(),
    collection("bgp-route-maps", "/config/network/v1/bgp-route-maps").by_listed_folder_name(),
    collection(
        "bgp-route-map-redistributions",
        "/config/network/v1/bgp-route-map-redistributions",
    )
    .by_listed_folder_name(),
    collection(
        "bgp-filtering-profiles",
        "/config/network/v1/bgp-filtering-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "bgp-redistribution-profiles",
        "/config/network/v1/bgp-redistribution-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "ospf-auth-profiles",
        "/config/network/v1/ospf-auth-profiles",
    )
    .secrets(&["password", "md5.key"])
    .by_listed_folder_name(),
    collection("logical-routers", "/config/network/v1/logical-routers")
        .secrets(OSPFV3_KEYS)
        .refs(&[
            later(
                "vrf.routing_table.ip.static_route.nexthop.next_lr",
                &["logical-routers"],
            ),
            later(
                "vrf.routing_table.ipv6.static_route.nexthop.next_lr",
                &["logical-routers"],
            ),
            later(
                "vrf.routing_table.ip.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            later(
                "vrf.routing_table.ipv6.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            to("vrf.interface", ANY_INTERFACE),
            to("vrf.routing_table.ip.static_route.interface", ANY_INTERFACE),
            to(
                "vrf.routing_table.ipv6.static_route.interface",
                ANY_INTERFACE,
            ),
            to("vrf.ospf.area.interface.name", ANY_INTERFACE),
            to("vrf.rip.interface.name", ANY_INTERFACE),
            to(
                "vrf.bgp.peer_group.peer.local_address.interface",
                ANY_INTERFACE,
            ),
            to(
                "vrf.ecmp.algorithm.weighted_round_robin.interface.name",
                ANY_INTERFACE,
            ),
            to("vrf.multicast.static_route.interface", ANY_INTERFACE),
        ])
        .by_listed_folder_name(),
    collection("virtual-routers", "/config/network/v1/virtual-routers")
        .secrets(VIRTUAL_ROUTER_SECRETS)
        .refs(&[
            later(
                "routing_table.ip.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            later(
                "routing_table.ipv6.static_route.nexthop.next_vr",
                &["virtual-routers"],
            ),
            to("interface", ANY_INTERFACE),
            to("routing_table.ip.static_route.interface", ANY_INTERFACE),
            to("routing_table.ipv6.static_route.interface", ANY_INTERFACE),
            to("protocol.ospf.area.interface.name", ANY_INTERFACE),
            to("protocol.ospfv3.area.interface.name", ANY_INTERFACE),
            to("protocol.rip.interface.name", ANY_INTERFACE),
            to(
                "protocol.bgp.peer_group.peer.local_address.interface",
                ANY_INTERFACE,
            ),
            to(
                "ecmp.algorithm.weighted_round_robin.interface.name",
                ANY_INTERFACE,
            ),
            to("multicast.interface_group.interface", ANY_INTERFACE),
        ])
        .by_listed_folder_name(),
    collection(
        "sdwan-path-quality-profiles",
        "/config/network/v1/sdwan-path-quality-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "sdwan-saas-quality-profiles",
        "/config/network/v1/sdwan-saas-quality-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "sdwan-error-correction-profiles",
        "/config/network/v1/sdwan-error-correction-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "sdwan-traffic-distribution-profiles",
        "/config/network/v1/sdwan-traffic-distribution-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "anti-spyware-profiles",
        "/config/security/v1/anti-spyware-profiles",
    ),
    collection(
        "vulnerability-protection-profiles",
        "/config/security/v1/vulnerability-protection-profiles",
    ),
    collection(
        "wildfire-anti-virus-profiles",
        "/config/security/v1/wildfire-anti-virus-profiles",
    ),
    collection(
        "dns-security-profiles",
        "/config/security/v1/dns-security-profiles",
    ),
    collection(
        "file-blocking-profiles",
        "/config/security/v1/file-blocking-profiles",
    ),
    collection(
        "url-access-profiles",
        "/config/security/v1/url-access-profiles",
    )
    .refs(URL_ACCESS_REFS),
    collection("data-objects", "/config/security/v1/data-objects").by_listed_folder_name(),
    collection(
        "data-filtering-profiles",
        "/config/security/v1/data-filtering-profiles",
    )
    .by_listed_folder_name(),
    collection(
        "decryption-profiles",
        "/config/security/v1/decryption-profiles",
    ),
    collection(
        "dos-protection-profiles",
        "/config/security/v1/dos-protection-profiles",
    ),
    collection(
        "http-header-profiles",
        "/config/security/v1/http-header-profiles",
    ),
    collection(
        "decryption-exclusions",
        "/config/security/v1/decryption-exclusions",
    ),
    collection("profile-groups", "/config/security/v1/profile-groups").refs(PROFILE_GROUP_REFS),
    // Item 19: three more collections of the standard shape.
    collection(
        "advanced-device-objects",
        "/config/objects/v1/advanced-device-objects",
    )
    .by_listed_folder_name(),
    collection("application-tags", "/config/objects/v1/application-tags")
        .by_listed_folder_name()
        .refs(&[to("tags", &["tags"])]),
    collection(
        "saas-tenant-restrictions",
        "/config/security/v1/saas-tenant-restrictions",
    )
    .by_listed_folder_name()
    .refs(&[to("saas_edl", &["external-dynamic-lists"])])
    // Seen live on 2026-12-24: `POST` with the folder in the body creates
    // one (201 with its id), `PUT <path>` with the folder and the name in
    // the body replaces the one of that name (a key left out is gone; 404
    // without the folder or for a name the folder lacks), `PUT <path>/<id>`
    // answers 404, `DELETE <path>/<id>` deletes it, and a delete by name
    // answers 404.
    .by_name()
    .folder_in(FolderIn::Body)
    .deleted_by_id(),
    // Item 20. A variable is named like `$name`, and any string value of
    // another object can be that name (`import.rs` follows it). `used_in`
    // is computed by the server (and stays empty for a variable an address
    // uses, seen live); the spec marks `overridden` read-only.
    collection("variables", "/config/setup/v1/variables").strip(&["used_in", "overridden"]),
    rules("security-rules", PRE),
    rules("security-rules-post", POST),
    // The other rulebases (item 18). The first four have a working
    // `:move`; the rest keep the order their rules were created in.
    rulebase("decryption-rules", DECRYPTION_RULES, PRE)
        .content("action")
        .refs(DECRYPTION_RULE_REFS)
        .movable(),
    rulebase("decryption-rules-post", DECRYPTION_RULES, POST)
        .content("action")
        .refs(DECRYPTION_RULE_REFS)
        .movable(),
    rulebase("authentication-rules", AUTHENTICATION_RULES, PRE)
        .content("source")
        .refs(AUTHENTICATION_RULE_REFS)
        .movable(),
    rulebase("authentication-rules-post", AUTHENTICATION_RULES, POST)
        .content("source")
        .refs(AUTHENTICATION_RULE_REFS)
        .movable(),
    rulebase("app-override-rules", APP_OVERRIDE_RULES, PRE)
        .refs(APP_OVERRIDE_RULE_REFS)
        .movable(),
    rulebase("app-override-rules-post", APP_OVERRIDE_RULES, POST)
        .refs(APP_OVERRIDE_RULE_REFS)
        .movable(),
    rulebase("qos-policy-rules", QOS_RULES, PRE)
        .content("action")
        .refs(QOS_RULE_REFS)
        .movable(),
    rulebase("qos-policy-rules-post", QOS_RULES, POST)
        .content("action")
        .refs(QOS_RULE_REFS)
        .movable(),
    rulebase("nat-rules", NAT_RULES, PRE)
        .content("service")
        .refs(NAT_RULE_REFS)
        .by_listed_folder_name(),
    rulebase("nat-rules-post", NAT_RULES, POST)
        .content("service")
        .refs(NAT_RULE_REFS)
        .by_listed_folder_name(),
    rulebase("pbf-rules", PBF_RULES, PRE).refs(PBF_RULE_REFS),
    rulebase("pbf-rules-post", PBF_RULES, POST).refs(PBF_RULE_REFS),
    rulebase("dos-protection-rules", DOS_RULES, PRE)
        .content("protection")
        .refs(DOS_RULE_REFS),
    rulebase("dos-protection-rules-post", DOS_RULES, POST)
        .content("protection")
        .refs(DOS_RULE_REFS),
    rulebase("sdwan-rules", SDWAN_RULES, PRE)
        .content("action")
        .refs(SDWAN_RULE_REFS)
        .by_listed_folder_name(),
    rulebase("sdwan-rules-post", SDWAN_RULES, POST)
        .content("action")
        .refs(SDWAN_RULE_REFS)
        .by_listed_folder_name(),
    rulebase("network_packet_broker_rules", PACKET_BROKER_RULES, PRE)
        .refs(PACKET_BROKER_RULE_REFS)
        .by_listed_folder_name(),
    rulebase(
        "network_packet_broker_rules-post",
        PACKET_BROKER_RULES,
        POST,
    )
    .refs(PACKET_BROKER_RULE_REFS)
    .by_listed_folder_name(),
];

/// The collections whose shape differs from the one `EXPORT_PATHS` holds
/// (roadmap item 19), read by default like those. Each differs in what its
/// entry says: the answer is a bare array or one object (`answer`), the
/// objects have no `name` (`identity`), a write names its object in
/// another way (`address`, `folder_in`), or only some folders have the
/// collection (`bound_to`). They rank after `EXPORT_PATHS`, and among
/// themselves in dependency order.
pub const SHAPED_PATHS: &[Collection] = &[
    collection(
        "route-access-lists",
        "/config/network/v1/route-access-lists",
    )
    .bare()
    .by_listed_folder_name(),
    collection(
        "route-prefix-lists",
        "/config/network/v1/route-prefix-lists",
    )
    .bare()
    .by_listed_folder_name(),
    collection(
        "authentication-portals",
        "/config/identity/v1/authentication-portals",
    )
    .single()
    .refs(&[
        to(
            "authentication_profile",
            &["authentication-profiles", "authentication-sequences"],
        ),
        to("certificate_profile", &["certificate-profiles"]),
        to("tls_service_profile", &["tls-service-profiles"]),
    ]),
    collection(
        "anti-spyware-signatures",
        "/config/security/v1/anti-spyware-signatures",
    )
    .keyed_by("threat_id"),
    collection(
        "ssl-decryption-settings",
        "/config/security/v1/ssl-decryption-settings",
    )
    .single()
    .by_listed_folder_name()
    // The listing repeats here the decryption exclusions the folder lists
    // (seen live on 2026-12-28: the same names in five folders), which
    // are a collection of their own. A request does not store the list
    // (item 72), and a create that carried it made the tenant list
    // exclusions in that folder that no later plan settles (item 70).
    .strip(&["ssl_decrypt.ssl_exclude_cert"])
    .unsent_empty_objects(&[
        "ssl_decrypt.forward_trust_certificate",
        "ssl_decrypt.forward_untrust_certificate",
    ])
    .refs(&[
        to(
            "ssl_decrypt.forward_trust_certificate.rsa",
            &["certificates"],
        ),
        to(
            "ssl_decrypt.forward_trust_certificate.ecdsa",
            &["certificates"],
        ),
        to(
            "ssl_decrypt.forward_untrust_certificate.rsa",
            &["certificates"],
        ),
        to(
            "ssl_decrypt.forward_untrust_certificate.ecdsa",
            &["certificates"],
        ),
    ])
    .by_folder(),
    collection(
        "url-admin-override",
        "/config/security/v1/url-admin-override",
    )
    .single()
    .by_listed_folder_name()
    .secrets(&["password"])
    .refs(&[to("ssl_tls_service_profile", &["tls-service-profiles"])])
    // Seen live on 2026-12-24: `POST` with the folder, a password, and a
    // mode creates the settings (201; the password comes back in the
    // stored form, with an id), a second `POST` answers "Object already
    // exists", `PUT <path>` and `PUT <path>/<id>` answer 403, and `DELETE
    // <path>/<id>` deletes them.
    .recreated(),
    device_setting(
        "authentication-settings",
        "/config/device/v1/authentication-settings",
    )
    .refs(&[
        to(
            "authentication.authentication_profile",
            &["authentication-profiles", "authentication-sequences"],
        ),
        to(
            "authentication.certificate_profile",
            &["certificate-profiles"],
        ),
    ]),
    device_setting("autoscale", "/config/device/v1/autoscale")
        .secrets(&["azure_advanced_metrics.instrumentation_key"])
        .by_folder(),
    device_setting(
        "content-id-settings",
        "/config/device/v1/content-id-settings",
    ),
    device_setting(
        "device-redistribution-collector",
        "/config/device/v1/device-redistribution-collector",
    ),
    device_setting("general-settings", "/config/device/v1/general-settings").refs(&[to(
        "general.ssl_tls_service_profile",
        &["tls-service-profiles"],
    )]),
    device_setting(
        "management-interface",
        "/config/device/v1/management-interface",
    ),
    device_setting(
        "motd-banner-settings",
        "/config/device/v1/motd-banner-settings",
    ),
    device_setting("service-route", "/config/device/v1/service-route").refs(&[
        to("route.service.source.interface", ANY_INTERFACE),
        to("route.service.source_v6.interface", ANY_INTERFACE),
        to("route.destination.source.interface", ANY_INTERFACE),
    ]),
    device_setting("service-settings", "/config/device/v1/service-settings").secrets(NTP_KEYS),
    device_setting("session-settings", "/config/device/v1/session-settings"),
    device_setting("session-timeouts", "/config/device/v1/session-timeouts"),
    device_setting("tcp-settings", "/config/device/v1/tcp-settings"),
    device_setting("update-schedule", "/config/device/v1/update-schedule"),
    device_setting("vpn-settings", "/config/device/v1/vpn-settings"),
    collection(
        "device-context-segments",
        "/config/objects/v1/device-context-segments",
    )
    .by_listed_folder_name()
    // Listed by folder with inheritance (seen live); `location` is the
    // folder again and `type` says that it is one.
    .strip(FOLDER_ECHO_KEYS)
    .everywhere_since((0, 4)),
    collection(
        "device-context-segment-association",
        "/config/device/v1/device-context-segment-association",
    )
    .by_listed_folder_name()
    // Listed by folder with inheritance (seen live); `location` is the
    // folder again and `type` says that it is one.
    .strip(FOLDER_ECHO_KEYS)
    .everywhere_since((0, 4)),
    collection("auto-vpn-clusters", "/config/network/v1/auto-vpn-clusters")
        .bound_to(ROOT)
        .folder_in(FolderIn::Nowhere)
        .refs(&[
            to("branches.logical_router", &["logical-routers"]),
            to("gateways.logical_router", &["logical-routers"]),
            to(
                "branches.bgp_redistribution_profile",
                &["bgp-redistribution-profiles"],
            ),
            to(
                "gateways.bgp_redistribution_profile",
                &["bgp-redistribution-profiles"],
            ),
        ]),
    collection("auto-vpn-settings", "/config/network/v1/auto-vpn-settings")
        .object()
        .bound_to(ROOT),
    collection(
        "shared-infrastructure-settings",
        "/config/deployment/v1/shared-infrastructure-settings",
    )
    .object()
    .bound_to(PRISMA_ACCESS)
    .secrets(&["api_key", "egress_ip_notification_url"])
    .only_sends(INFRASTRUCTURE_SENDS),
    collection(
        "internal-dns-servers",
        "/config/deployment/v1/internal-dns-servers",
    )
    .bound_to(PRISMA_ACCESS)
    .folder_in(FolderIn::Nowhere),
    collection(
        "bandwidth-allocations",
        "/config/deployment/v1/bandwidth-allocations",
    )
    .bound_to(REMOTE_NETWORKS)
    .refs(&[to("qos.profile", &["qos-profiles"])])
    .by_name()
    .folder_in(FolderIn::Nowhere)
    // Seen live on 2026-12-24: an update without `spn_name_list` answers
    // HTTP 400 (`spn_name_list is required when update by region`). The
    // names are the server's, so an update sends the tenant's list.
    // A delete names them too (seen live on 2026-12-25).
    .server_kept(&["spn_name_list"])
    .takes_capacity(),
    collection("remote-networks", "/config/deployment/v1/remote-networks")
        .bound_to(REMOTE_NETWORKS)
        .strip(&["details"])
        .secrets(&[
            "protocol.bgp.secret",
            "protocol.bgp_peer.secret",
            "ecmp_tunnels.protocol.bgp.secret",
        ])
        .refs(&[
            to("ipsec_tunnel", &["ipsec-tunnels"]),
            to("secondary_ipsec_tunnel", &["ipsec-tunnels"]),
            to("ecmp_tunnels.ipsec_tunnel", &["ipsec-tunnels"]),
        ]),
    collection("sites", "/config/deployment/v1/sites")
        .bound_to(REMOTE_NETWORKS)
        .strip(&["members.id"])
        .folder_in(FolderIn::Nowhere)
        .refs(&[
            to("members.remote_network", &["remote-networks"]),
            to("qos.profile", &["qos-profiles"]),
        ]),
    collection(
        "service-connections",
        "/config/deployment/v1/service-connections",
    )
    .bound_to(SERVICE_CONNECTIONS)
    .folder_in(FolderIn::Nowhere)
    .secrets(&["bgp_peer.secret", "protocol.bgp.secret"])
    .refs(&[
        to("ipsec_tunnel", &["ipsec-tunnels"]),
        to("secondary_ipsec_tunnel", &["ipsec-tunnels"]),
        to("qos.qos_profile", &["qos-profiles"]),
        peer("backup_SC", &["service-connections"]),
    ]),
    collection(
        "service-connection-groups",
        "/config/deployment/v1/service-connection-groups",
    )
    .bound_to(SERVICE_CONNECTIONS)
    .folder_in(FolderIn::Nowhere)
    .refs(&[to("target", &["service-connections"])]),
    collection(
        "traffic-steering-rules",
        "/config/deployment/v1/traffic-steering-rules",
    )
    .bound_to(SERVICE_CONNECTIONS)
    .folder_in(FolderIn::Query)
    .in_order()
    .refs(&[
        to("source", ADDRESS_KINDS),
        to("destination", ADDRESS_KINDS),
        to("service", SERVICE_KINDS),
        to("category", CATEGORY_KINDS),
        to("action.forward.target", &["service-connection-groups"]),
    ]),
    collection("bgp-routing", "/config/deployment/v1/bgp-routing")
        .object()
        .bound_to(SERVICE_CONNECTIONS)
        .unsent_when_empty(&["outbound_routes_for_services"]),
    mobile_agent(
        "mobile-agent-infrastructure-settings",
        "/config/mobile-agent/v1/infrastructure-settings",
    )
    .bare()
    .refs(&[to(
        "portal_hostname.custom_domain.ssl_tls_service_profile",
        &["tls-service-profiles"],
    )])
    .by_name()
    // The name is the tenant's portal host name, so the entries of two
    // tenants are one, and an update leaves the tenant's portal as it is.
    .one_entry()
    .server_kept(&["portal_hostname"])
    .no_create(ONE_PER_TENANT)
    .no_delete(ONE_PER_TENANT),
    mobile_agent(
        "mobile-agent-locations",
        "/config/mobile-agent/v1/locations",
    )
    .object()
    // Seen live on 2026-12-25: a tenant whose mobile users are not set up
    // answers HTTP 500 `An internal server error occurred` here, while its
    // other mobile-agent listings answer.
    .unset_answers(&[500])
    .folder_in(FolderIn::Query),
    mobile_agent(
        "mobile-agent-global-settings",
        "/config/mobile-agent/v1/global-settings",
    )
    .object(),
    mobile_agent(
        "mobile-agent-authentication-settings",
        "/config/mobile-agent/v1/authentication-settings",
    )
    .by_name()
    .in_order()
    .named_by_server()
    .refs(&[to(
        "authentication_profile",
        &["authentication-profiles", "authentication-sequences"],
    )]),
    mobile_agent("agent-profiles", "/config/mobile-agent/v1/agent-profiles")
        .unsent_words(&[("os", "any")])
        .sent_entries(SentEntries {
            path: "gp_app_config.config",
            names: &["connect-method", "tunnel-mtu"],
            noun: "app settings",
        })
        .no_update(AGENT_PROFILE_NO_UPDATE)
        .by_name()
        .in_order()
        .secrets(&[
            "agent_ui.passcode",
            "agent_ui.uninstall_password",
            APP_SETTINGS,
        ])
        .listed_secrets(&[APP_SETTINGS])
        .refs(COOKIE_CERT_REFS),
    mobile_agent("tunnel-profiles", "/config/mobile-agent/v1/tunnel-profiles")
        .by_name()
        .in_order()
        .refs(COOKIE_CERT_REFS),
    mobile_agent(
        "forwarding-profile-destinations",
        "/config/mobile-agent/v1/forwarding-profile-destinations",
    ),
    mobile_agent(
        "forwarding-profile-source-applications",
        "/config/mobile-agent/v1/forwarding-profile-source-applications",
    ),
    mobile_agent(
        "forwarding-profile-user-locations",
        "/config/mobile-agent/v1/forwarding-profile-user-locations",
    ),
    mobile_agent(
        "forwarding-profile-regional-and-custom-proxies",
        "/config/mobile-agent/v1/forwarding-profile-regional-and-custom-proxies",
    ),
    mobile_agent(
        "forwarding-profiles",
        "/config/mobile-agent/v1/forwarding-profiles",
    )
    .refs(FORWARDING_PROFILE_REFS),
    // High availability of firewalls and the steering rules of a
    // VM-Series firewall (`device-settings.yaml` as of 2026-12-22; the
    // lab tenant listed the group and monitoring profiles and the
    // templates as empty paged lists on 2026-12-28 and answered the other
    // two paths with HTTP 404). They have the standard shape and sit here
    // so that no older rank changes. `ha-pairs` is not read: a pair names
    // its two firewalls.
    collection(
        "ha-interface-profiles",
        "/config/device/v1/ha-interface-profiles",
    )
    .by_listed_folder_name()
    .strip(FOLDER_ECHO_KEYS)
    .may_be_unserved(),
    collection("ha-group-profiles", "/config/device/v1/ha-group-profiles")
        .by_listed_folder_name()
        .strip(FOLDER_ECHO_KEYS),
    collection(
        "ha-monitoring-profiles",
        "/config/device/v1/ha-monitoring-profiles",
    )
    .by_listed_folder_name()
    .strip(FOLDER_ECHO_KEYS)
    .refs(HA_MONITORING_REFS),
    collection("ha-templates", "/config/device/v1/ha-templates")
        .by_listed_folder_name()
        .strip(FOLDER_ECHO_KEYS)
        .refs(HA_TEMPLATE_REFS),
    collection("steering-rules", "/config/device/v1/steering-rules")
        .by_listed_folder_name()
        .strip(FOLDER_ECHO_KEYS)
        .may_be_unserved(),
];

/// Collections that are read only when `--collection` names them, because
/// listing one takes minutes. They rank after `SHAPED_PATHS`; the import
/// planner still writes an object before the objects that refer to it.
///
/// `applications`: every folder lists the predefined catalog (11,218
/// entries on the lab tenant, each name twice, about 15 s per page), so the
/// predefined entries are left out and only custom applications are kept.
///
/// `vulnerability-protection-signatures`: every folder lists 25,491
/// predefined entries (26 pages, about two minutes per folder on the lab
/// tenant), which are left out. A custom one is identified by `threat_id`.
/// Why an agent profile is never updated. Seen live on 2026-12-25: the
/// `PUT` refuses the `os: [any]` and the app settings the listing holds,
/// takes a body without them, and then stores the server's defaults for
/// every app setting but the two it was given.
const AGENT_PROFILE_NO_UPDATE: &str = "the API takes back only two of the app settings it lists \
     (connect-method and tunnel-mtu) and resets the others to its defaults, so an update would \
     change settings the snapshot cannot carry; change the profile in the tenant by hand";

pub const ON_REQUEST_PATHS: &[Collection] = &[
    collection("applications", "/config/objects/v1/applications")
        .without_predefined()
        .page_size(1000)
        .folders_only()
        .after_catalog("predefined-snippet"),
    collection(
        "vulnerability-protection-signatures",
        "/config/security/v1/vulnerability-protection-signatures",
    )
    .without_predefined()
    .page_size(1000)
    .keyed_by("threat_id")
    .folders_only(),
];

/// The collections a run without `--collection` reads, in rank order.
pub fn default_collections() -> impl Iterator<Item = &'static Collection> {
    EXPORT_PATHS
        .iter()
        .chain(SHAPED_PATHS)
        .chain(ON_REQUEST_PATHS.iter().filter(|c| c.list.catalog.is_some()))
}

/// Every collection the tool knows, in rank order.
pub fn all_collections() -> impl Iterator<Item = &'static Collection> {
    EXPORT_PATHS
        .iter()
        .chain(SHAPED_PATHS)
        .chain(ON_REQUEST_PATHS)
}

/// The collection named `name` and its dependency rank.
pub fn collection_named(name: &str) -> Option<(usize, &'static Collection)> {
    by_name().get(name).copied()
}

/// Every collection with its rank by its name, built at the first lookup.
/// Of two entries with one name the first counts, as in a scan of
/// `all_collections`.
fn by_name() -> &'static HashMap<&'static str, (usize, &'static Collection)> {
    static BY_NAME: OnceLock<HashMap<&'static str, (usize, &'static Collection)>> = OnceLock::new();
    BY_NAME.get_or_init(|| {
        let mut named = HashMap::new();
        for (rank, c) in all_collections().enumerate() {
            named.entry(c.name).or_insert((rank, c));
        }
        named
    })
}

/// True when `collections` holds every collection of `EXPORT_PATHS`. Such
/// a selection counts as a whole one: tenant-level config is read with it.
/// A snapshot from before item 19 holds exactly these, so the shaped
/// collections are not asked for here.
pub fn covers_default(collections: &[&Collection]) -> bool {
    EXPORT_PATHS
        .iter()
        .all(|e| collections.iter().any(|c| c.name == e.name))
}

/// The collections of the default set whose objects can name an object of
/// one of `targets`: the ones with a reference to it, and every collection
/// when `tags` or `variables` is a target, because any object can carry a
/// tag and any value can be the name of a variable. The import
/// reads them so that a delete is checked against every possible referrer.
pub fn referrers_of(targets: &[&Collection]) -> Vec<&'static Collection> {
    let named = |name: &str| targets.iter().any(|t| t.name == name);
    default_collections()
        .filter(|c| {
            named("tags")
                || named("variables")
                || c.refs
                    .iter()
                    .any(|r| r.to.iter().any(|target| named(target)))
        })
        .collect()
}

/// The word that stands for every collection of the default set
/// (`EXPORT_PATHS` and `SHAPED_PATHS`) in a `--collection` list.
pub const DEFAULT_SET: &str = "default";

/// Looks up the collections `names` gives, in rank order. `default` stands
/// for every collection of the default set, so `default` plus the names of
/// `ON_REQUEST_PATHS` selects everything. An empty list selects the default
/// set. An unknown name is an error that shows the name escaped.
pub fn select_collections(names: &[String]) -> Result<Vec<&'static Collection>, String> {
    if names.is_empty() {
        return Ok(default_collections().collect());
    }
    let mut wanted = vec![false; all_collections().count()];
    for name in names {
        if name == DEFAULT_SET {
            for c in default_collections() {
                if let Some((i, _)) = collection_named(c.name) {
                    wanted[i] = true;
                }
            }
            continue;
        }
        match collection_named(name) {
            Some((i, _)) => wanted[i] = true,
            None => {
                return Err(format!(
                    "`{}` is not a collection. `{DEFAULT_SET}` stands for these: {}. Read \
                     only when named: {}",
                    crate::text::printable(name),
                    default_collections()
                        .map(|c| c.name)
                        .collect::<Vec<_>>()
                        .join(", "),
                    ON_REQUEST_PATHS
                        .iter()
                        .filter(|c| c.list.catalog.is_none())
                        .map(|c| c.name)
                        .collect::<Vec<_>>()
                        .join(", "),
                ));
            }
        }
    }
    Ok(all_collections()
        .zip(wanted)
        .filter_map(|(c, w)| w.then_some(c))
        .collect())
}

/// The collections a snippet is listed and stored as when a pull reads
/// `collections`: every selected collection that exists in a snippet
/// (`Collection::in_snippets`), and the pre rulebase of every rulebase path
/// among them, in rank order. Each is listed with `snippet=<name>`, and a
/// rulebase file keeps the server's order.
pub fn snippet_collections(collections: &[&Collection]) -> Vec<&'static Collection> {
    all_collections()
        .filter(|c| c.in_snippets())
        .filter(|c| match c.rulebase() {
            Some(_) => collections
                .iter()
                .any(|w| w.is_ordered() && w.path == c.path),
            None => collections.iter().any(|w| w.name == c.name),
        })
        .collect()
}

/// The collection a snippet's objects are stored as under `name`, if any.
pub fn snippet_collection_named(name: &str) -> Option<&'static Collection> {
    let (_, c) = collection_named(name)?;
    c.in_snippets().then_some(c)
}

/// The snippet rules a snapshot from before item 18 holds.
pub const SNIPPET_SECURITY_RULES: &str = "security-rules";

/// Rulebase of a security rule, as the `position` query value and the
/// `rulebase` field of a move request spell it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rulebase {
    Pre,
    Post,
}

#[cfg(test)]
mod by_name_tests {
    use super::*;

    #[test]
    fn a_collection_is_found_by_name_as_a_scan_of_the_registry_finds_it() {
        let scan = |name: &str| all_collections().enumerate().find(|(_, c)| c.name == name);
        let same = |name: &str| {
            let (found, scanned) = (collection_named(name), scan(name));
            assert_eq!(found.map(|(rank, _)| rank), scanned.map(|(rank, _)| rank));
            match (found, scanned) {
                (Some((_, a)), Some((_, b))) => assert!(std::ptr::eq(a, b), "{name}"),
                (None, None) => {}
                _ => panic!("{name}"),
            }
        };
        for c in all_collections() {
            same(c.name);
        }
        for name in [
            "",
            "nothing",
            "Addresses",
            "addresses ",
            "security-rules-pre",
        ] {
            same(name);
            assert!(collection_named(name).is_none());
        }
        // One entry per name, and the same map at every lookup.
        assert_eq!(by_name().len(), all_collections().count());
        assert!(std::ptr::eq(by_name(), by_name()));
    }
}
