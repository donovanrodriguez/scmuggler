//! `convert`: turns a Panorama running or candidate config (XML) into an
//! ordinary snapshot directory that `diff` and `import` read like an export.
//! It never talks to a tenant.
//!
//! `shared` becomes one folder (`--shared-folder`), and each device group a
//! folder of its own name (or the name `--map-device-group` gives it) under
//! the folder of its parent device group, or under the shared folder when it
//! has none. The objects, profiles, and rules of each container are
//! translated by `MAPPINGS`: one entry per Panorama element, naming the
//! registry collection it becomes and the shape of its items (see `Field`).
//! An element without an entry, a field the shape does not name, and an
//! attribute are left out and counted in the `Report`, never dropped
//! without a line. Template and template-stack variables become
//! `variables` of the folders whose device groups reference the stack.
//!
//! The manifest records `converted_from: panorama`. `diff` and `import`
//! then do not compare what only the tenant holds (`diff::compare_scoped`),
//! and `import` plans no update of a tenant-level object, so an import
//! creates and updates the converted objects and never deletes anything.

use crate::client::{self, Collection};
use crate::error::{bail, Context, Result};
use crate::folders;
use crate::json::{self, Value};
use crate::scope;
use crate::snapshot::{self, FolderEntry, Manifest, TenantEntry};
use crate::text::printable;
use crate::xml::{self, Element};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// What `converted_from` says in a converted snapshot's manifest.
pub const SOURCE: &str = "panorama";

/// The `tsg_id` of a converted snapshot. An export refuses to replace a
/// snapshot of another `tsg_id`, so a converted snapshot and an export never
/// overwrite each other.
pub const TSG_ID: &str = "panorama";

/// The folder `shared` goes to unless `--shared-folder` names another: the
/// container above the firewall folders on the lab tenant.
pub const DEFAULT_SHARED_FOLDER: &str = "ngfw-shared";

/// The longest container name the SCM specs allow (`folder`, `maxLength`).
const MAX_FOLDER_NAME: usize = 64;

/// Panorama allows four levels of device groups below Shared (Panorama
/// admin guide, "Device Group Hierarchy"); a deeper tree is refused.
const MAX_DEVICE_GROUP_LEVELS: usize = 4;

/// The largest config file `convert` reads, in bytes (128 MiB). The parser
/// holds four bytes per character.
pub const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// One Panorama element that becomes a registry collection: its path below
/// a container (`shared` or a device group entry) and the shape of each of
/// its `entry` children, written as described at `parse_fields`.
struct Mapping {
    path: &'static [&'static str],
    collection: &'static str,
    shape: &'static str,
}

macro_rules! threat_action {
    () => {
        "allow:e alert:e drop:e reset_client:e reset_server:e reset_both:e \
         block_ip:{track_by:s duration:i}"
    };
}

macro_rules! edl_source {
    () => {
        "exception_list:[s] description:s url:s certificate_profile:s \
         auth:{username:s password:p} recurring:{five_minute:e hourly:e daily:{at:s} \
         weekly:{day_of_week:s at:s} monthly:{day_of_month:i at:s}}"
    };
}

macro_rules! rule_match {
    () => {
        "from:[s] to:[s] source:[s] destination:[s] source_user:[s] service:[s] \
         negate_source:b negate_destination:b description:s tag:[s] disabled:b"
    };
}

macro_rules! nat_rule {
    () => {
        "description:s tag:[s] disabled:b nat_type:s from:[s] to:[s] source:[s] \
         destination:[s] service:s to_interface:s active_active_device_binding:s \
         source_translation:{dynamic_ip_and_port:{translated_address:[s] \
         interface_address:{interface:s ip:s floating_ip:s}} \
         dynamic_ip:{translated_address:[s] fallback:{translated_address:[s] \
         interface_address:{interface:s ip:s floating_ip:s}}} \
         static_ip:{translated_address:s bi_directional:s}} \
         destination_translation:{translated_address:s translated_port:i \
         dns_rewrite:{direction:s}} \
         dynamic_destination_translation:{translated_address:s translated_port:i distribution:s}"
    };
}

macro_rules! security_rule {
    () => {
        concat!(
            rule_match!(),
            " category:[s] application:[s] source_hip:[s] destination_hip:[s] action:s rule_type:! \
             schedule:s log_setting:s log_start:b log_end:b profile_setting:{group:[s]}"
        )
    };
}

macro_rules! decryption_rule {
    () => {
        concat!(
            rule_match!(),
            " category:[s] source_hip:[s] destination_hip:[s] action:s profile:s \
             log_setting:s log_fail:b log_success:b \
             log_fail=log-failed-tls-handshakes:b log_success=log-successful-tls-handshakes:b \
             type:{ssl_forward_proxy:e ssl_inbound_inspection:{certificates:[s]}}"
        )
    };
}

macro_rules! pbf_rule {
    () => {
        "description:s tag:[s] disabled:b schedule:s from:{zone:[s] interface:[s]} \
         source:[s] source_user:[s] destination:[s] service:[s] application:[s] \
         action:{forward:{egress_interface:s nexthop:{ip_address:s fqdn:s} \
         monitor:{profile:s disable_if_unreachable:b ip_address:s}} discard:e no_pbf:e} \
         enforce_symmetric_return:{enabled:b nexthop_address_list:[{}]}"
    };
}

/// Shapes follow the request schemas of the SCM specs under
/// `openapi-specs/scm/config/ngfw/` and the listings in
/// `tests/fixtures/api/`; "Item 24 facts" in CLAUDE.md has the table.
const MAPPINGS: &[Mapping] = &[
    Mapping {
        path: &["tag"],
        collection: "tags",
        shape: "color:@color comments:s",
    },
    Mapping {
        path: &["address"],
        collection: "addresses",
        shape: "ip_netmask:s ip_range:s ip_wildcard:s fqdn:s description:s tag:[s]",
    },
    Mapping {
        path: &["address-group"],
        collection: "address-groups",
        shape: "static:[s] dynamic:{filter:s} description:s tag:[s]",
    },
    Mapping {
        path: &["service"],
        collection: "services",
        shape: "description:s tag:[s] protocol:{tcp:{port:s source_port:s override:@override} \
                udp:{port:s source_port:s override:@override}}",
    },
    Mapping {
        path: &["service-group"],
        collection: "service-groups",
        shape: "members:[s] tag:[s]",
    },
    Mapping {
        path: &["schedule"],
        collection: "schedules",
        shape: "schedule_type:{recurring:{weekly:{sunday:[s] monday:[s] tuesday:[s] \
                wednesday:[s] thursday:[s] friday:[s] saturday:[s]} daily:[s]} \
                non_recurring:[s]}",
    },
    Mapping {
        path: &["application-filter"],
        collection: "application-filters",
        shape: "category:[s] subcategory:[s] technology:[s] evasive:b \
                excessive_bandwidth_use:b used_by_malware:b transfers_files:b \
                has_known_vulnerabilities:b tunnels_other_apps:b prone_to_misuse:b \
                pervasive:b is_saas:b new_appid:b risk:[i] saas_certifications:[s] \
                saas_risk:[s] tagging:{no_tag:b tag:[s]} exclude:[s]",
    },
    Mapping {
        path: &["application-group"],
        collection: "application-groups",
        shape: "members:[s]",
    },
    Mapping {
        path: &["external-list"],
        collection: "external-dynamic-lists",
        shape: concat!(
            "type:{predefined_ip:{exception_list:[s] description:s url:s} \
             predefined_url:{exception_list:[s] description:s url:s} ip:{",
            edl_source!(),
            "} domain:{",
            edl_source!(),
            " expand_domain:b} url:{",
            edl_source!(),
            "} imsi:{",
            edl_source!(),
            "} imei:{",
            edl_source!(),
            "}}"
        ),
    },
    Mapping {
        path: &["profiles", "custom-url-category"],
        collection: "url-categories",
        shape: "description:s list:[s] type:s",
    },
    Mapping {
        path: &["profiles", "spyware"],
        collection: "anti-spyware-profiles",
        shape: concat!(
            "description:s cloud_inline_analysis:b inline_exception_edl_url:[s] \
             inline_exception_ip_address:[s] mica_engine_spyware_enabled:[{inline_policy_action:s}] \
             rules:[{action:{",
            threat_action!(),
            "} packet_capture:s severity:[s] category:s threat_name:s}] \
             threat_exception:[{action:{default:e ",
            threat_action!(),
            "} packet_capture:s exempt_ip:[{}] notes:s}]"
        ),
    },
    Mapping {
        path: &["profiles", "vulnerability"],
        collection: "vulnerability-protection-profiles",
        shape: concat!(
            "description:s rules:[{action:{",
            threat_action!(),
            "} packet_capture:s severity:[s] category:s cve:[s] host:s vendor_id:[s] \
             threat_name:s}] threat_exception:[{action:{default:e ",
            threat_action!(),
            "} packet_capture:s exempt_ip:[{}] time_attribute:{interval:i threshold:i \
             track_by:s} notes:s}]"
        ),
    },
    Mapping {
        path: &["profiles", "file-blocking"],
        collection: "file-blocking-profiles",
        shape: "description:s rules:[{action:s application:[s] direction:s file_type:[s]}]",
    },
    Mapping {
        path: &["profiles", "wildfire-analysis"],
        collection: "wildfire-anti-virus-profiles",
        shape: "description:s packet_capture:b rules:[{analysis:s application:[s] \
                direction:s file_type:[s]}] mlav_exception:[{description:s filename:s}] \
                threat_exception:[{notes:s}]",
    },
    Mapping {
        path: &["profiles", "url-filtering"],
        collection: "url-access-profiles",
        shape: "description:s alert:[s] allow:[s] block:[s] continue:[s] redirect:[s] \
                cloud_inline_cat:b local_inline_cat:b log_container_page_only:b \
                log_http_hdr_referer:b log_http_hdr_user_agent:b log_http_hdr_xff:b \
                safe_search_enforcement:b mlav_category_exception:[s] \
                credential_enforcement:{alert:[s] allow:[s] block:[s] continue:[s] \
                log_severity:s mode:{disabled:e domain_credentials:e ip_user:e group_mapping:s}}",
    },
    Mapping {
        path: &["profiles", "decryption"],
        collection: "decryption-profiles",
        shape: "ssl_forward_proxy:{auto_include_altname:b block_client_cert:b \
                block_expired_certificate:b block_timeout_cert:b \
                block_tls13_downgrade_no_resource:b block_unknown_cert:b \
                block_unsupported_cipher:b block_unsupported_version:b \
                block_untrusted_issuer:b restrict_cert_exts:b strip_alpn:b} \
                ssl_inbound_proxy:{block_if_hsm_unavailable:b block_if_no_resource:b \
                block_unsupported_cipher:b block_unsupported_version:b} \
                ssl_no_proxy:{block_expired_certificate:b block_untrusted_issuer:b} \
                ssl_protocol_settings:{auth_algo_md5:b auth_algo_sha1:b auth_algo_sha256:b \
                auth_algo_sha384:b enc_algo_3des:b enc_algo_aes_128_cbc:b \
                enc_algo_aes_128_gcm:b enc_algo_aes_256_cbc:b enc_algo_aes_256_gcm:b \
                enc_algo_chacha20_poly1305:b enc_algo_rc4:b keyxchg_algo_dhe:b \
                keyxchg_algo_ecdhe:b keyxchg_algo_rsa:b max_version:s min_version:s}",
    },
    Mapping {
        path: &["profile-group"],
        collection: "profile-groups",
        shape: "spyware:[s] vulnerability:[s] url_filtering:[s] file_blocking:[s] \
                virus_and_wildfire_analysis=wildfire-analysis:[s] data_filtering:[s] \
                dns_security:[s]",
    },
    Mapping {
        path: &["log-settings", "profiles"],
        collection: "log-forwarding-profiles",
        shape: "description:s match_list:[{action_desc:s log_type:s filter:s send_http:[s] \
                send_syslog:[s] send_snmptrap:[s] send_email:[s]}]",
    },
    Mapping {
        path: &["application-tag"],
        collection: "application-tags",
        shape: "tags=tag:[s]",
    },
    Mapping {
        path: &["pre-rulebase", "security", "rules"],
        collection: "security-rules",
        shape: security_rule!(),
    },
    Mapping {
        path: &["post-rulebase", "security", "rules"],
        collection: "security-rules-post",
        shape: security_rule!(),
    },
    Mapping {
        path: &["pre-rulebase", "nat", "rules"],
        collection: "nat-rules",
        shape: nat_rule!(),
    },
    Mapping {
        path: &["post-rulebase", "nat", "rules"],
        collection: "nat-rules-post",
        shape: nat_rule!(),
    },
    Mapping {
        path: &["pre-rulebase", "decryption", "rules"],
        collection: "decryption-rules",
        shape: decryption_rule!(),
    },
    Mapping {
        path: &["post-rulebase", "decryption", "rules"],
        collection: "decryption-rules-post",
        shape: decryption_rule!(),
    },
    Mapping {
        path: &["pre-rulebase", "pbf", "rules"],
        collection: "pbf-rules",
        shape: pbf_rule!(),
    },
    Mapping {
        path: &["post-rulebase", "pbf", "rules"],
        collection: "pbf-rules-post",
        shape: pbf_rule!(),
    },
];

/// Elements of a container that are read for the folder itself and are no
/// collection: they are not reported as left out.
const FOLDER_ELEMENTS: &[&str] = &["description", "reference-templates"];

/// Elements that are known and not converted, with the reason the report
/// gives.
const NOT_CONVERTED: &[(&[&str], &str)] = &[
    (
        &["profiles", "virus"],
        "SCM has one WildFire and antivirus profile type, into which the WildFire \
         analysis profiles are converted; antivirus decoder actions have no field there",
    ),
    (
        &["pre-rulebase", "default-security-rules"],
        "SCM has no collection for the default intrazone and interzone rules",
    ),
    (
        &["post-rulebase", "default-security-rules"],
        "SCM has no collection for the default intrazone and interzone rules",
    ),
    (
        &["devices"],
        "device assignments are not config of a folder",
    ),
    (
        &["authorization-code"],
        "a license authorization code is not folder config",
    ),
];

/// Why a field is left out, for the fields where "SCM has no field for it"
/// says too little.
const LEFT_OUT_REASONS: &[(&str, &str)] = &[
    (
        "rules/action/default",
        "the API refuses a rule action `default` and lists one as `action: {}` (seen \
         live), so the rule keeps an empty action and a create of its profile fails",
    ),
    (
        "virus",
        "SCM has no antivirus profile of its own; the WildFire analysis member is kept",
    ),
    (
        "target",
        "SCM applies a rule to the firewalls of its folder and has no Panorama device target",
    ),
    ("group-tag", "SCM security and NAT rules have no group tag"),
    (
        "botnet-domains",
        "SCM keeps DNS policies in DNS security profiles, which are not converted",
    ),
    (
        "match-list/send-to-panorama",
        "SCM has no Panorama to forward to",
    ),
];

/// Fields of converted rules that name a zone or an interface, which a
/// template defines: the collection, the kind, and the path of the field.
const TEMPLATE_REFS: &[(&str, &str, &str)] = &[
    ("security-rules", "zones", "from"),
    ("security-rules", "zones", "to"),
    ("security-rules-post", "zones", "from"),
    ("security-rules-post", "zones", "to"),
    ("decryption-rules", "zones", "from"),
    ("decryption-rules", "zones", "to"),
    ("decryption-rules-post", "zones", "from"),
    ("decryption-rules-post", "zones", "to"),
    ("nat-rules", "zones", "from"),
    ("nat-rules", "zones", "to"),
    ("nat-rules-post", "zones", "from"),
    ("nat-rules-post", "zones", "to"),
    ("nat-rules", "interfaces", "to_interface"),
    ("nat-rules-post", "interfaces", "to_interface"),
    (
        "nat-rules",
        "interfaces",
        "source_translation.dynamic_ip_and_port.interface_address.interface",
    ),
    (
        "nat-rules-post",
        "interfaces",
        "source_translation.dynamic_ip_and_port.interface_address.interface",
    ),
    (
        "nat-rules",
        "interfaces",
        "source_translation.dynamic_ip.fallback.interface_address.interface",
    ),
    (
        "nat-rules-post",
        "interfaces",
        "source_translation.dynamic_ip.fallback.interface_address.interface",
    ),
    ("pbf-rules", "zones", "from.zone"),
    ("pbf-rules-post", "zones", "from.zone"),
    ("pbf-rules", "interfaces", "from.interface"),
    ("pbf-rules-post", "interfaces", "from.interface"),
    ("pbf-rules", "interfaces", "action.forward.egress_interface"),
    (
        "pbf-rules-post",
        "interfaces",
        "action.forward.egress_interface",
    ),
];

/// Records the zones and interfaces that `items` of `collection` name.
/// `any` names no zone, and a value that starts with `$` is a variable.
fn note_template_names(collection: &'static str, items: &[Value], report: &mut Report) {
    for (c, kind, path) in TEMPLATE_REFS.iter().filter(|(c, _, _)| *c == collection) {
        for item in items {
            let mut at = item;
            for part in path.split('.') {
                at = &at[part];
            }
            let names: Vec<&str> = match at {
                Value::String(n) => vec![n.as_str()],
                Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };
            for name in names
                .into_iter()
                .filter(|n| *n != "any" && !n.starts_with('$'))
            {
                report
                    .template_names
                    .entry((c, kind))
                    .or_default()
                    .insert(name.to_string());
            }
        }
    }
}

/// The variable types of the SCM spec (`variables`, `type`).
const VARIABLE_TYPES: &[&str] = &[
    "percent",
    "count",
    "ip-netmask",
    "zone",
    "ip-range",
    "ip-wildcard",
    "device-priority",
    "device-id",
    "egress-max",
    "as-number",
    "fqdn",
    "port",
    "link-tag",
    "group-id",
    "rate",
    "router-id",
    "qos-profile",
    "timer",
];

/// PAN-OS tag colors by code. There is no `color18` (pan-os-python's
/// `Tag.color_code`), and the names are the `color` enum of the SCM spec.
const COLORS: &[(&str, &str)] = &[
    ("color1", "Red"),
    ("color2", "Green"),
    ("color3", "Blue"),
    ("color4", "Yellow"),
    ("color5", "Copper"),
    ("color6", "Orange"),
    ("color7", "Purple"),
    ("color8", "Gray"),
    ("color9", "Light Green"),
    ("color10", "Cyan"),
    ("color11", "Light Gray"),
    ("color12", "Blue Gray"),
    ("color13", "Lime"),
    ("color14", "Black"),
    ("color15", "Gold"),
    ("color16", "Brown"),
    ("color17", "Olive"),
    ("color19", "Maroon"),
    ("color20", "Red-Orange"),
    ("color21", "Yellow-Orange"),
    ("color22", "Forest Green"),
    ("color23", "Turquoise Blue"),
    ("color24", "Azure Blue"),
    ("color25", "Cerulean Blue"),
    ("color26", "Midnight Blue"),
    ("color27", "Medium Blue"),
    ("color28", "Cobalt Blue"),
    ("color29", "Violet Blue"),
    ("color30", "Blue Violet"),
    ("color31", "Medium Violet"),
    ("color32", "Medium Rose"),
    ("color33", "Lavender"),
    ("color34", "Orchid"),
    ("color35", "Thistle"),
    ("color36", "Peach"),
    ("color37", "Salmon"),
    ("color38", "Magenta"),
    ("color39", "Red Violet"),
    ("color40", "Mahogany"),
    ("color41", "Burnt Sienna"),
    ("color42", "Chestnut"),
];

/// The type of one field of a shape.
#[derive(Debug, Clone, PartialEq)]
enum Ty {
    /// `s`: the element's text.
    Str,
    /// `p`: a secret; the snapshot holds `snapshot::SECRET_PLACEHOLDER`.
    Secret,
    /// `b`: `yes` or `no`, as a boolean.
    Bool,
    /// `i`: a non-negative integer.
    Int,
    /// `e`: the element's presence, as an empty object (`<allow/>`).
    Empty,
    /// `[s]`: the text of each `member` child.
    Strings,
    /// `[i]`: each `member` child as an integer.
    Ints,
    /// `{...}`: an object with these fields.
    Object(Vec<Field>),
    /// `[{...}]`: each `entry` child as an object with its `name`.
    Entries(Vec<Field>),
    /// `@color`: a tag color code (`color13`) as its SCM name (`Lime`).
    Color,
    /// `@override`: a service timeout override; `no` leaves the field out.
    Override,
    /// `!`: an element `refusal` checks; it is not written and not reported.
    Checked,
}

#[derive(Debug, Clone, PartialEq)]
struct Field {
    /// The SCM key.
    key: String,
    /// The Panorama element name.
    xml: String,
    ty: Ty,
}

/// Parses a shape: fields separated by whitespace, each `key:type` or
/// `key=xml-name:type`. Without `=xml-name` the element name is the key with
/// `_` written as `-`. Types are `s`, `p`, `b`, `i`, `e`, `[s]`, `[i]`,
/// `{fields}`, `[{fields}]`, `@color`, `@override`, and `!` (see `Ty`). Panics
/// on a malformed shape; a test parses every one of `MAPPINGS`.
fn parse_fields(shape: &str) -> Vec<Field> {
    let chars: Vec<char> = shape.chars().collect();
    let mut at = 0;
    let fields = fields_at(&chars, &mut at);
    assert!(at == chars.len(), "unbalanced `}}` in a shape at {at}");
    fields
}

fn fields_at(chars: &[char], at: &mut usize) -> Vec<Field> {
    let mut fields = Vec::new();
    loop {
        while chars.get(*at).is_some_and(|c| c.is_whitespace()) {
            *at += 1;
        }
        match chars.get(*at) {
            None | Some('}') => return fields,
            _ => {}
        }
        let start = *at;
        while chars.get(*at).is_some_and(|c| *c != ':') {
            *at += 1;
        }
        let name: String = chars[start..*at].iter().collect();
        *at += 1;
        let (key, xml) = match name.split_once('=') {
            Some((key, xml)) => (key.to_string(), xml.to_string()),
            None => (name.clone(), name.replace('_', "-")),
        };
        let ty = ty_at(chars, at);
        assert!(
            !fields.iter().any(|f: &Field| f.xml == xml),
            "element {xml} twice in one shape"
        );
        fields.push(Field { key, xml, ty });
    }
}

fn ty_at(chars: &[char], at: &mut usize) -> Ty {
    let rest: String = chars[*at..].iter().take(9).collect();
    let simple = [
        ("[s]", Ty::Strings),
        ("[i]", Ty::Ints),
        ("@color", Ty::Color),
        ("@override", Ty::Override),
        ("s", Ty::Str),
        ("p", Ty::Secret),
        ("b", Ty::Bool),
        ("i", Ty::Int),
        ("e", Ty::Empty),
        ("!", Ty::Checked),
    ];
    for (token, ty) in simple {
        if rest.starts_with(token) {
            *at += token.chars().count();
            return ty;
        }
    }
    let (open, entries) = match () {
        _ if rest.starts_with("[{") => (2, true),
        _ if rest.starts_with('{') => (1, false),
        _ => panic!("unknown type in a shape at {}", *at),
    };
    *at += open;
    let fields = fields_at(chars, at);
    assert!(chars.get(*at) == Some(&'}'), "unclosed `{{` in a shape");
    *at += 1;
    if entries {
        assert!(chars.get(*at) == Some(&']'), "`[{{` closed without `]`");
        *at += 1;
        Ty::Entries(fields)
    } else {
        Ty::Object(fields)
    }
}

/// How `convert` names the folders.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The folder `shared` goes to.
    pub shared_folder: String,
    /// When set, the snapshot also defines the shared folder below this
    /// one, so an import creates it when the tenant lacks it.
    pub shared_parent: Option<String>,
    /// Device group name to folder name.
    pub device_groups: Vec<(String, String)>,
    /// Put in front of the folder name of every device group that
    /// `device_groups` does not name.
    pub prefix: String,
}

/// What a conversion found that is worth a line, besides the snapshot.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Report {
    /// The converted folders, parents first, with the container each came
    /// from.
    pub folders: Vec<(String, String)>,
    /// Items per folder and collection.
    pub counts: BTreeMap<(String, &'static str), usize>,
    /// Fields left out, by collection and Panorama path, with a count.
    pub left_out: BTreeMap<(&'static str, String), usize>,
    /// Values the shape could not read (a `b` that is not `yes` or `no`),
    /// by collection and path.
    pub bad_values: BTreeMap<(&'static str, String), usize>,
    /// Attribute names left out, with a count.
    pub attributes: BTreeMap<String, usize>,
    /// One line per element, entry, or template area not converted.
    pub not_converted: Vec<String>,
    /// Names of zones and interfaces that converted rules name, by
    /// collection and kind. Templates define them, and templates are not
    /// converted.
    pub template_names: BTreeMap<(&'static str, &'static str), BTreeSet<String>>,
}

impl Report {
    /// The text `convert` prints to stderr. Every name goes through
    /// `printable`.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("folders:\n");
        for (folder, from) in &self.folders {
            out.push_str(&format!(
                "  {} (from {})\n",
                printable(folder),
                printable(from)
            ));
        }
        out.push_str("converted:\n");
        let mut by_folder: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for ((folder, collection), n) in self.counts.iter().filter(|(_, n)| **n > 0) {
            by_folder
                .entry(folder)
                .or_default()
                .push(format!("{collection} {n}"));
        }
        for (folder, _) in &self.folders {
            let line = match by_folder.get(folder.as_str()) {
                Some(parts) => parts.join(", "),
                None => "nothing".to_string(),
            };
            out.push_str(&format!("  {}: {line}\n", printable(folder)));
        }
        for line in &self.not_converted {
            out.push_str(&format!("not converted: {line}\n"));
        }
        for ((collection, path), n) in &self.left_out {
            let why = LEFT_OUT_REASONS
                .iter()
                .find(|(p, _)| p == path)
                .map_or("SCM has no field for it", |(_, why)| why);
            out.push_str(&format!(
                "left out: {collection}: field `{}` ({n}), because {why}\n",
                printable(path)
            ));
        }
        for ((collection, path), n) in &self.bad_values {
            out.push_str(&format!(
                "left out: {collection}: field `{}` ({n}), whose value has an unexpected form\n",
                printable(path)
            ));
        }
        for ((collection, kind), names) in &self.template_names {
            let names: Vec<String> = names
                .iter()
                .map(|n| format!("`{}`", printable(n)))
                .collect();
            out.push_str(&format!(
                "needed: {collection} name the {kind} {}, which templates define and convert \
                 does not convert; the tenant must have them in the folder of each rule or \
                 above it\n",
                names.join(", ")
            ));
        }
        if !self.attributes.is_empty() {
            let parts: Vec<String> = self
                .attributes
                .iter()
                .map(|(name, n)| format!("`{}` ({n})", printable(name)))
                .collect();
            out.push_str(&format!(
                "left out: the XML attributes {}\n",
                parts.join(", ")
            ));
        }
        out
    }
}

/// A converted config: the snapshot as `export` would hold it in memory,
/// and the report.
pub struct Converted {
    pub manifest: Manifest,
    pub files: Vec<(String, &'static str, Vec<Value>)>,
    pub report: Report,
}

/// One container of the config and the folder it becomes.
struct Container<'a> {
    element: Option<&'a Element>,
    /// `shared` or `device group <name>`.
    from: String,
    folder: String,
    parent: Option<String>,
    description: Option<String>,
}

/// The collections a converted snapshot holds, in rank order: every target
/// of `MAPPINGS` and `variables`.
fn held_collections() -> Vec<&'static Collection> {
    let mut names: BTreeSet<&str> = MAPPINGS.iter().map(|m| m.collection).collect();
    names.insert("variables");
    client::all_collections()
        .filter(|c| names.contains(c.name))
        .collect()
}

/// True when `name` is usable as an SCM container name: the pattern
/// `^[a-zA-Z\d\-_\. ]+$` and at most 64 characters (the objects spec).
pub fn is_folder_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_FOLDER_NAME
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
}

/// Converts the parsed config.
pub fn convert(root: &Element, opts: &Options) -> Result<Converted> {
    if root.name != "config" {
        bail!("the root element is not `config`, so this is no PAN-OS config");
    }
    if root.at(&["devices", "entry", "device-group"]).is_none() && root.child("shared").is_none() {
        bail!("the config has neither `shared` nor device groups, so this is no Panorama config");
    }
    let mut report = Report::default();
    let containers = containers(root, opts, &mut report)?;
    let held = held_collections();
    let mut files: Vec<(String, &'static str, Vec<Value>)> = Vec::new();
    let dirs = folders::dir_names(containers.iter().map(|c| c.folder.as_str()))?;
    let variables = variables(root, &containers, &mut report);
    let variables = without_inherited(&containers, variables, &mut report);
    // Each folder's own items, by collection.
    let mut own: Vec<BTreeMap<&'static str, Vec<Value>>> = Vec::new();
    for container in &containers {
        let mut items: BTreeMap<&'static str, Vec<Value>> = BTreeMap::new();
        if let Some(element) = container.element {
            walk(element, &[], container, &mut items, &mut report);
        }
        if let Some(found) = variables.get(&container.folder) {
            items.insert("variables", found.clone());
        }
        for c in &held {
            let found = items.get(c.name).map(Vec::as_slice).unwrap_or_default();
            report
                .counts
                .insert((container.folder.clone(), c.name), found.len());
            note_template_names(c.name, found, &mut report);
        }
        own.push(items);
    }
    // As in a tenant's listing, a folder's file also holds the copies of
    // what the folders above it define, the folder nearest the root first
    // and before the folder's own rules. A post rulebase gets no copies,
    // because the order of a post listing with inherited rules was never
    // seen.
    for (at, dir) in dirs.iter().enumerate() {
        let line = lineage(&containers, at);
        for c in &held {
            let inherits = c.rulebase() != Some(client::Rulebase::Post);
            let mut raw: Vec<Value> = Vec::new();
            for &i in line.iter().filter(|&&i| inherits || i == at) {
                raw.extend(own[i].get(c.name).into_iter().flatten().cloned());
            }
            files.push((dir.clone(), c.name, snapshot::canonicalize(raw, c)));
        }
    }
    let definitions = folder_definitions(&containers, opts);
    let setup = scope::SETUP
        .collection(scope::SETUP_FOLDERS)
        .expect("the setup API has folders");
    files.push((
        snapshot::tenant_dir(scope::SETUP.name),
        setup.name,
        setup.canonicalize(definitions),
    ));
    report.folders = containers
        .iter()
        .map(|c| (c.folder.clone(), c.from.clone()))
        .collect();
    let names = |ordered: bool| -> Vec<String> {
        let held = held.iter().filter(|c| c.ordered || !ordered);
        held.map(|c| c.name.to_string()).collect()
    };
    let manifest = Manifest {
        tsg_id: TSG_ID.to_string(),
        exported_at: crate::export::now_rfc3339(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        folders: containers
            .iter()
            .zip(&dirs)
            .map(|(c, dir)| FolderEntry {
                name: c.folder.clone(),
                dir: dir.clone(),
                listed_as: None,
                unavailable: Vec::new(),
            })
            .collect(),
        skipped_folders: Vec::new(),
        filter: containers.iter().map(|c| c.folder.clone()).collect(),
        ordered_collections: names(true),
        collections: names(false),
        before_discovery: false,
        snippets: None,
        tenant: Some(vec![TenantEntry {
            api: scope::SETUP.name.to_string(),
            collections: vec![setup.name.to_string()],
            unavailable: Vec::new(),
        }]),
        converted_from: Some(SOURCE.to_string()),
    };
    not_converted_outside(root, &mut report);
    Ok(Converted {
        manifest,
        files,
        report,
    })
}

/// The variables of each folder without the ones a folder above it already
/// defines with the same type and value: the folder lists those as copies.
/// One that a folder above defines differently is kept and reported, because
/// whether SCM accepts a variable that a folder above defines is unverified.
/// `containers` is in tree order, so a folder's own list is final before
/// its children are looked at.
fn without_inherited(
    containers: &[Container],
    mut vars: BTreeMap<String, Vec<Value>>,
    report: &mut Report,
) -> BTreeMap<String, Vec<Value>> {
    for at in 0..containers.len() {
        let folder = &containers[at].folder;
        let Some(mine) = vars.get(folder).cloned() else {
            continue;
        };
        let line = lineage(containers, at);
        let above: Vec<Value> = line[..line.len() - 1]
            .iter()
            .flat_map(|&i| vars.get(&containers[i].folder).cloned().unwrap_or_default())
            .collect();
        let mut kept = Vec::new();
        for v in mine {
            let same_name = above.iter().rev().find(|a| a["name"] == v["name"]);
            match same_name {
                None => kept.push(v),
                Some(a) if a["type"] == v["type"] && a["value"] == v["value"] => {}
                Some(a) => {
                    report.not_converted.push(format!(
                        "variable `{}` of folder `{}`: the folder `{}` above it defines it with \
                         another type or value; the value of `{}` is kept, and whether SCM \
                         accepts a variable that a folder above defines is unverified",
                        printable(v["name"].as_str().unwrap_or_default()),
                        printable(folder),
                        printable(a["folder"].as_str().unwrap_or_default()),
                        printable(folder)
                    ));
                    kept.push(v);
                }
            }
        }
        match kept.is_empty() {
            true => vars.remove(folder),
            false => vars.insert(folder.clone(), kept),
        };
    }
    vars
}

/// The indexes of the container at `at` and of the converted folders above
/// it, the one nearest the root first.
fn lineage(containers: &[Container], at: usize) -> Vec<usize> {
    let index: BTreeMap<&str, usize> = containers
        .iter()
        .enumerate()
        .map(|(i, c)| (c.folder.as_str(), i))
        .collect();
    let mut line = vec![at];
    let mut current = at;
    while let Some(parent) = containers[current].parent.as_deref() {
        match index.get(parent).copied() {
            Some(i) if !line.contains(&i) => {
                line.push(i);
                current = i;
            }
            _ => break,
        }
    }
    line.reverse();
    line
}

/// The definitions in `tenant/setup/folders.yaml`: every device group
/// folder, and the shared folder when `--shared-parent` names its parent.
fn folder_definitions(containers: &[Container], opts: &Options) -> Vec<Value> {
    let mut out = Vec::new();
    for c in containers {
        let Some(parent) = c.parent.as_deref().or(opts.shared_parent.as_deref()) else {
            continue;
        };
        let mut m = json::Map::new();
        m.insert("name".into(), c.folder.as_str().into());
        m.insert("parent".into(), parent.into());
        m.insert("type".into(), "container".into());
        if let Some(d) = &c.description {
            m.insert("description".into(), d.as_str().into());
        }
        out.push(Value::Object(m));
    }
    out
}

/// The shared folder and one folder per device group, parents first.
fn containers<'a>(
    root: &'a Element,
    opts: &Options,
    report: &mut Report,
) -> Result<Vec<Container<'a>>> {
    let groups = root.entries(&["devices", "entry", "device-group"]);
    let parents: BTreeMap<&str, &str> = root
        .entries(&["readonly", "devices", "entry", "device-group"])
        .into_iter()
        .filter_map(|e| {
            let parent = e.child("parent-dg")?.text.trim();
            Some((e.attr("name")?, parent))
        })
        .filter(|(_, p)| !p.is_empty())
        .collect();
    let known: BTreeSet<&str> = groups.iter().filter_map(|g| g.attr("name")).collect();
    for (from, _) in &opts.device_groups {
        if !known.contains(from.as_str()) {
            bail!(
                "--map-device-group names `{}`, which is no device group of this config",
                printable(from)
            );
        }
    }
    let folder_of = |dg: &str| -> String {
        match opts.device_groups.iter().find(|(from, _)| from == dg) {
            Some((_, to)) => to.clone(),
            None => format!("{}{dg}", opts.prefix),
        }
    };
    let mut out = vec![Container {
        element: root.child("shared"),
        from: "shared".to_string(),
        folder: opts.shared_folder.clone(),
        parent: None,
        description: None,
    }];
    // Parents first: a device group comes after the one above it.
    let depth = |dg: &str| -> Result<usize> {
        let (mut at, mut depth) = (dg, 0);
        while let Some(p) = parents.get(at).filter(|p| known.contains(**p)) {
            at = p;
            depth += 1;
            if depth > known.len() {
                bail!("the device groups' parents form a loop");
            }
        }
        Ok(depth)
    };
    let mut ordered: Vec<(usize, &str, &Element)> = Vec::new();
    for g in &groups {
        let Some(name) = g.attr("name") else {
            report
                .not_converted
                .push("a device group without a name".to_string());
            continue;
        };
        ordered.push((depth(name)?, name, g));
    }
    if let Some((_, name, _)) = ordered
        .iter()
        .find(|(d, _, _)| *d >= MAX_DEVICE_GROUP_LEVELS)
    {
        bail!(
            "device group `{}` sits below more than {MAX_DEVICE_GROUP_LEVELS} levels of device \
             groups, and Panorama allows {MAX_DEVICE_GROUP_LEVELS}, so this is no Panorama config",
            printable(name)
        );
    }
    ordered.sort_by_key(|(depth, name, _)| (*depth, *name));
    for (_, name, g) in ordered {
        let parent = match parents.get(name) {
            Some(p) if known.contains(*p) => folder_of(p),
            Some(p) => {
                report.not_converted.push(format!(
                    "the parent `{}` of device group `{}` is no device group of this config, \
                     so its folder is placed below the shared folder",
                    printable(p),
                    printable(name)
                ));
                opts.shared_folder.clone()
            }
            None => opts.shared_folder.clone(),
        };
        let description = g
            .child("description")
            .map(|d| d.text.clone())
            .filter(|d| !d.is_empty());
        out.push(Container {
            element: Some(g),
            from: format!("device group {name}"),
            folder: folder_of(name),
            parent: Some(parent),
            description,
        });
    }
    let bad: Vec<String> = out
        .iter()
        .filter(|c| !is_folder_name(&c.folder))
        .map(|c| format!("`{}` (from {})", printable(&c.folder), printable(&c.from)))
        .collect();
    if !bad.is_empty() {
        bail!(
            "these folder names do not match the SCM pattern ^[a-zA-Z\\d\\-_\\. ]+$ or are longer \
             than {MAX_FOLDER_NAME} characters: {}; give each another name with \
             --map-device-group or --shared-folder",
            bad.join(", ")
        );
    }
    if let Some(parent) = &opts.shared_parent {
        if !is_folder_name(parent) {
            bail!(
                "--shared-parent `{}` does not match the SCM pattern ^[a-zA-Z\\d\\-_\\. ]+$ or is \
                 longer than {MAX_FOLDER_NAME} characters",
                printable(parent)
            );
        }
        if *parent == opts.shared_folder {
            bail!(
                "--shared-parent `{}` is the shared folder itself",
                printable(parent)
            );
        }
        if out.iter().any(|c| c.folder == *parent) {
            bail!(
                "--shared-parent `{}` is a folder this conversion defines below the shared \
                 folder, so the folders would form a loop",
                printable(parent)
            );
        }
    }
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for c in &out {
        if let Some(other) = seen.insert(&c.folder, &c.from) {
            bail!(
                "{} and {} would both become the folder `{}`; give one another name with \
                 --map-device-group",
                printable(other),
                printable(&c.from),
                printable(&c.folder)
            );
        }
    }
    Ok(out)
}

/// Walks a container's elements: an element that starts the path of a
/// mapping is followed, a mapped element is converted, and every other
/// element is reported.
fn walk(
    element: &Element,
    path: &[&str],
    container: &Container,
    items: &mut BTreeMap<&'static str, Vec<Value>>,
    report: &mut Report,
) {
    for child in &element.children {
        let mut at: Vec<&str> = path.to_vec();
        at.push(child.name.as_str());
        count_attributes(child, report);
        if let Some(m) = MAPPINGS.iter().find(|m| m.path == at.as_slice()) {
            let converted = convert_entries(child, m, &container.folder, report);
            items.entry(m.collection).or_default().extend(converted);
            continue;
        }
        if at.len() == 1 && FOLDER_ELEMENTS.contains(&at[0]) {
            continue;
        }
        if MAPPINGS.iter().any(|m| m.path.starts_with(&at)) {
            walk(child, &at, container, items, report);
            continue;
        }
        // An empty element holds nothing that could be lost.
        let held = match (child.children.len(), child.text.trim().is_empty()) {
            (0, true) => continue,
            (0, false) => "a value".to_string(),
            (n, _) => format!("{n} item(s)"),
        };
        let why = match NOT_CONVERTED.iter().find(|(p, _)| *p == at.as_slice()) {
            Some((_, why)) => format!("because {why}"),
            None => "scmuggler has no conversion for this element".to_string(),
        };
        report.not_converted.push(format!(
            "{} {}: {held}, {why}",
            printable(&container.from),
            printable(&at.join("/"))
        ));
    }
}

fn count_attributes(e: &Element, report: &mut Report) {
    for (name, _) in &e.attrs {
        if !(e.name == "entry" && name == "name") {
            *report.attributes.entry(name.clone()).or_default() += 1;
        }
    }
}

/// The items of one mapped element: one per `entry` with a name.
fn convert_entries(list: &Element, m: &Mapping, folder: &str, report: &mut Report) -> Vec<Value> {
    let fields = parse_fields(m.shape);
    let mut out: Vec<Value> = Vec::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for entry in &list.children {
        count_attributes(entry, report);
        let name = entry.attr("name").filter(|n| !n.is_empty());
        let Some(name) = name.filter(|_| entry.name == "entry") else {
            *report
                .left_out
                .entry((m.collection, format!("{} (not a named entry)", entry.name)))
                .or_default() += 1;
            continue;
        };
        if let Some(why) = refusal(m.collection, entry) {
            report.not_converted.push(format!(
                "{} `{}` in folder `{}`: {why}",
                m.collection,
                printable(name),
                printable(folder)
            ));
            continue;
        }
        if !names.insert(name.to_string()) {
            report.not_converted.push(format!(
                "{} `{}` in folder `{}`: a second entry of this name",
                m.collection,
                printable(name),
                printable(folder)
            ));
            continue;
        }
        let mut ctx = Ctx {
            collection: m.collection,
            report,
        };
        let mut object = ctx.object(entry, &fields, "");
        object.insert("name".into(), name.into());
        object.insert("folder".into(), folder.into());
        out.push(Value::Object(object));
    }
    out
}

/// Why an entry is not converted at all, when converting it would give a
/// rule that matches more traffic or enforces less than the Panorama rule.
fn refusal(collection: &str, entry: &Element) -> Option<String> {
    if collection == "external-dynamic-lists" {
        let kinds = entry.child("type").map(|t| t.children.as_slice());
        let urls = kinds
            .unwrap_or_default()
            .iter()
            .filter_map(|k| k.child("url"));
        if urls.into_iter().any(|u| url_has_userinfo(&u.text)) {
            return Some(
                "its URL holds a user name or password, which a snapshot never holds (give \
                 them in the list's authentication)"
                    .to_string(),
            );
        }
        return None;
    }
    let security = matches!(collection, "security-rules" | "security-rules-post");
    if !security {
        return None;
    }
    if let Some(kind) = entry.child("rule-type").map(|t| t.text.trim()) {
        if kind != "universal" {
            return Some(format!(
                "its rule type is `{}`, and an SCM security rule has no rule type, so it would \
                 match as a universal rule",
                printable(kind)
            ));
        }
    }
    if entry.at(&["profile-setting", "profiles"]).is_some() {
        return Some(
            "it names single security profiles, and an SCM rule names only a profile group, so \
             it would lose its profiles (put them into a profile group in Panorama)"
                .to_string(),
        );
    }
    None
}

/// True when a URL has user info (`user:password@`) in its authority.
fn url_has_userinfo(url: &str) -> bool {
    let rest = url.trim().split_once("://").map_or(url.trim(), |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.contains('@')
}

struct Ctx<'r> {
    collection: &'static str,
    report: &'r mut Report,
}

impl Ctx<'_> {
    fn left_out(&mut self, path: String) {
        *self
            .report
            .left_out
            .entry((self.collection, path))
            .or_default() += 1;
    }

    fn bad(&mut self, path: String) {
        *self
            .report
            .bad_values
            .entry((self.collection, path))
            .or_default() += 1;
    }

    fn object(&mut self, e: &Element, fields: &[Field], path: &str) -> json::Map {
        let mut out = json::Map::new();
        if !e.text.trim().is_empty() {
            self.left_out(join(path, "(text)"));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for child in &e.children {
            count_attributes(child, self.report);
            let at = join(path, &child.name);
            let Some(field) = fields.iter().find(|f| f.xml == child.name) else {
                self.left_out(at);
                continue;
            };
            if !seen.insert(&child.name) {
                self.bad(at);
                continue;
            }
            if let Some(v) = self.value(child, &field.ty, &at) {
                out.insert(field.key.clone(), v);
            }
        }
        out
    }

    fn value(&mut self, e: &Element, ty: &Ty, path: &str) -> Option<Value> {
        let text = e.text.as_str();
        let plain = e.children.is_empty();
        let v = match ty {
            Ty::Checked => return None,
            Ty::Str if plain => Some(Value::from(text)),
            Ty::Secret if plain => Some(Value::from(snapshot::SECRET_PLACEHOLDER)),
            Ty::Bool if plain => match text.trim() {
                "yes" => Some(Value::Bool(true)),
                "no" => Some(Value::Bool(false)),
                _ => None,
            },
            Ty::Int if plain => integer(text),
            Ty::Color if plain => COLORS
                .iter()
                .find(|(code, _)| *code == text.trim())
                .map(|(_, name)| Value::from(*name)),
            Ty::Empty => {
                for child in &e.children {
                    self.left_out(join(path, &child.name));
                }
                Some(Value::Object(json::Map::new()))
            }
            Ty::Strings | Ty::Ints => {
                if !text.trim().is_empty() {
                    self.bad(path.to_string());
                    return None;
                }
                let mut list = Vec::new();
                for m in &e.children {
                    count_attributes(m, self.report);
                    let item = match (m.name.as_str(), ty) {
                        ("member", Ty::Strings) if m.children.is_empty() => {
                            Some(Value::from(m.text.as_str()))
                        }
                        ("member", Ty::Ints) if m.children.is_empty() => integer(&m.text),
                        _ => None,
                    };
                    match item {
                        Some(v) => list.push(v),
                        None => self.bad(join(path, &m.name)),
                    }
                }
                Some(Value::Array(list))
            }
            Ty::Object(fields) => Some(Value::Object(self.object(e, fields, path))),
            Ty::Entries(fields) => {
                let mut list = Vec::new();
                for entry in &e.children {
                    count_attributes(entry, self.report);
                    match entry.attr("name").filter(|_| entry.name == "entry") {
                        Some(name) => {
                            let mut o = self.object(entry, fields, path);
                            o.insert("name".into(), name.into());
                            list.push(Value::Object(o));
                        }
                        None => self.bad(join(path, &entry.name)),
                    }
                }
                Some(Value::Array(list))
            }
            Ty::Override => {
                let choice: Vec<&Element> = e.children.iter().collect();
                match choice.as_slice() {
                    [one] if one.name == "no" && one.children.is_empty() => return None,
                    [one] if one.name == "yes" => {
                        let fields =
                            parse_fields("timeout:i halfclose_timeout:i timewait_timeout:i");
                        Some(Value::Object(self.object(one, &fields, path)))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if v.is_none() {
            self.bad(path.to_string());
        }
        v
    }
}

fn integer(text: &str) -> Option<Value> {
    text.trim().parse::<u64>().ok().map(Value::from)
}

fn join(path: &str, name: &str) -> String {
    match path.is_empty() {
        true => name.to_string(),
        false => format!("{path}/{name}"),
    }
}

/// The variables of each folder: those of the template stacks (and
/// templates) its device group references, the stack's own first, then
/// those of its templates in stack order, the first definition of a name
/// winning as in Panorama. A name that two references of one device group
/// define differently is reported and left out, and so is every variable
/// of a stack or template no converted device group references, or of a
/// type SCM does not have.
fn variables(
    root: &Element,
    containers: &[Container],
    report: &mut Report,
) -> BTreeMap<String, Vec<Value>> {
    let stacks = root.entries(&["devices", "entry", "template-stack"]);
    let templates = root.entries(&["devices", "entry", "template"]);
    let named = |list: &[&'_ Element], name: &str| -> Option<usize> {
        list.iter().position(|e| e.attr("name") == Some(name))
    };
    // Each variable is (name, type, value, description).
    let vars_of = |e: &Element| -> Vec<(String, String, String, Option<String>)> {
        e.entries(&["variable"])
            .into_iter()
            .filter_map(|v| {
                let ty = v.child("type")?.children.first()?;
                let description = v.child("description").map(|d| d.text.clone());
                Some((
                    v.attr("name")?.to_string(),
                    ty.name.clone(),
                    ty.text.clone(),
                    description,
                ))
            })
            .collect()
    };
    let mut used_stacks: BTreeSet<usize> = BTreeSet::new();
    let mut used_templates: BTreeSet<usize> = BTreeSet::new();
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for c in containers {
        let Some(element) = c.element.filter(|_| c.parent.is_some()) else {
            continue;
        };
        let refs = element.child("reference-templates").map(Element::members);
        let mut found: BTreeMap<String, (String, String, Option<String>)> = BTreeMap::new();
        let mut conflicts: BTreeSet<String> = BTreeSet::new();
        for reference in refs.unwrap_or_default() {
            let mut chain: Vec<(String, String, String, Option<String>)> = Vec::new();
            let mut defined: BTreeSet<String> = BTreeSet::new();
            let mut add = |vars: Vec<(String, String, String, Option<String>)>| {
                for v in vars {
                    if defined.insert(v.0.clone()) {
                        chain.push(v);
                    }
                }
            };
            if let Some(i) = named(&stacks, reference) {
                used_stacks.insert(i);
                add(vars_of(stacks[i]));
                for t in stacks[i]
                    .child("templates")
                    .map(Element::members)
                    .unwrap_or_default()
                {
                    if let Some(j) = named(&templates, t) {
                        used_templates.insert(j);
                        add(vars_of(templates[j]));
                    }
                }
            } else if let Some(j) = named(&templates, reference) {
                used_templates.insert(j);
                add(vars_of(templates[j]));
            }
            for (name, ty, value, description) in chain {
                match found.get(&name) {
                    Some(prev) if (prev.0 != ty || prev.1 != value) => {
                        conflicts.insert(name);
                    }
                    Some(_) => {}
                    None => {
                        found.insert(name, (ty, value, description));
                    }
                }
            }
        }
        for name in &conflicts {
            found.remove(name);
            report.not_converted.push(format!(
                "variable `{}` of folder `{}`: the template stacks of {} give it different \
                 values",
                printable(name),
                printable(&c.folder),
                printable(&c.from)
            ));
        }
        let mut items = Vec::new();
        for (name, (ty, value, description)) in found {
            if !VARIABLE_TYPES.contains(&ty.as_str()) {
                report.not_converted.push(format!(
                    "variable `{}` of folder `{}`: its type `{}` is no SCM variable type",
                    printable(&name),
                    printable(&c.folder),
                    printable(&ty)
                ));
                continue;
            }
            let mut m = json::Map::new();
            m.insert("name".into(), name.as_str().into());
            m.insert("type".into(), ty.as_str().into());
            m.insert("value".into(), value.as_str().into());
            if let Some(d) = description {
                m.insert("description".into(), d.as_str().into());
            }
            m.insert("folder".into(), c.folder.as_str().into());
            items.push(Value::Object(m));
        }
        if !items.is_empty() {
            out.insert(c.folder.clone(), items);
        }
    }
    for (i, s) in stacks.iter().enumerate() {
        let n = vars_of(s).len();
        if n > 0 && !used_stacks.contains(&i) {
            report.not_converted.push(format!(
                "template stack `{}`: {n} variable(s), because no device group references it",
                printable(s.attr("name").unwrap_or_default())
            ));
        }
    }
    for (j, t) in templates.iter().enumerate() {
        let n = vars_of(t).len();
        if n > 0 && !used_templates.contains(&j) {
            report.not_converted.push(format!(
                "template `{}`: {n} variable(s), because no device group references a stack \
                 that holds it",
                printable(t.attr("name").unwrap_or_default())
            ));
        }
    }
    out
}

/// The number of `entry` elements below `e`.
fn entries_below(e: &Element) -> usize {
    fn count(e: &Element) -> usize {
        usize::from(e.name == "entry") + e.children.iter().map(count).sum::<usize>()
    }
    e.children.iter().map(count).sum()
}

/// What an element holds, for a report line.
fn held(e: &Element) -> String {
    match entries_below(e) {
        0 => "settings".to_string(),
        n => format!("{n} entries"),
    }
}

/// The children of a Panorama's `devices/entry` that are read or reported
/// elsewhere, and the ones that are known and not converted.
const DEVICE_PARTS: &[(&str, Option<&str>)] = &[
    ("device-group", None),
    ("template", None),
    ("template-stack", None),
    ("deviceconfig", Some("Panorama's device settings")),
    ("log-collector", Some("log collectors")),
    ("log-collector-group", Some("log collector groups")),
    ("plugins", Some("Panorama plugins")),
];

/// The children of `config` that are read or reported elsewhere, and the
/// ones that are known and not converted.
const ROOT_PARTS: &[(&str, Option<&str>)] = &[
    ("shared", None),
    ("devices", None),
    ("readonly", None),
    (
        "mgt-config",
        Some("Panorama administrators and their password hashes"),
    ),
    ("panorama", Some("Panorama's own settings")),
];

/// One line for each part of the config outside `shared` and the device
/// groups that holds something: every child of each template's and template
/// stack's `config` (phase 2; the areas of `config/devices/entry` in one
/// line with their entry counts), every other child of `devices/entry`, and
/// every other child of the root. Names go through `printable`.
fn not_converted_outside(root: &Element, report: &mut Report) {
    for (kind, list) in [
        ("template", "template"),
        ("template stack", "template-stack"),
    ] {
        for t in root.entries(&["devices", "entry", list]) {
            let name = printable(t.attr("name").unwrap_or_default());
            let Some(config) = t.child("config") else {
                continue;
            };
            for part in config.children.iter().filter(|p| !p.children.is_empty()) {
                if part.name == "devices" {
                    let areas: Vec<String> = part
                        .children
                        .iter()
                        .filter(|e| e.name == "entry")
                        .flat_map(|e| &e.children)
                        .filter(|area| !area.children.is_empty())
                        .map(|area| format!("{} ({})", printable(&area.name), held(area)))
                        .collect();
                    if !areas.is_empty() {
                        report.not_converted.push(format!(
                            "{kind} `{name}`: {} (template conversion is not done yet)",
                            areas.join(", ")
                        ));
                    }
                    continue;
                }
                report.not_converted.push(format!(
                    "{kind} `{name}`: config/{} ({}) (template conversion is not done yet)",
                    printable(&part.name),
                    held(part)
                ));
            }
        }
    }
    let device = root.at(&["devices", "entry"]);
    let parts = [
        (device, "devices/entry/", DEVICE_PARTS),
        (Some(root), "", ROOT_PARTS),
    ];
    for (element, prefix, known) in parts {
        let Some(element) = element else { continue };
        for child in &element.children {
            if child.children.is_empty() && child.text.trim().is_empty() {
                continue;
            }
            let path = format!("{prefix}{}", printable(&child.name));
            match known.iter().find(|(n, _)| *n == child.name) {
                Some((_, None)) => {}
                Some((_, Some(what))) => report.not_converted.push(format!("{path} ({what})")),
                None => report.not_converted.push(format!(
                    "{path} ({}); scmuggler has no conversion for it",
                    held(child)
                )),
            }
        }
    }
}

/// The `convert` command.
pub fn run(from: &str, out: &str, opts: &Options) -> Result<()> {
    let bytes = read_capped(Path::new(from), MAX_FILE_BYTES)?;
    let root = xml::parse_bytes(&bytes).with_context(|| format!("parse {}", printable(from)))?;
    let converted = convert(&root, opts)?;
    crate::export::write_built(Path::new(out), &converted.manifest, &converted.files)?;
    let version = root.attr("detail-version").or(root.attr("version"));
    eprintln!(
        "converted {} (PAN-OS {}) into {}",
        printable(from),
        printable(version.unwrap_or("unknown")),
        printable(out)
    );
    eprint!("{}", converted.report.render());
    Ok(())
}

/// Reads a file of at most `cap` bytes; a larger one is refused without
/// being read to the end.
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let shown = || printable(&path.to_string_lossy());
    let file = std::fs::File::open(path).with_context(|| format!("read {}", shown()))?;
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", shown()))?;
    if bytes.len() as u64 > cap {
        bail!(
            "{} is larger than {cap} bytes, which convert does not read",
            shown()
        );
    }
    Ok(bytes)
}

/// Parses `FROM=TO` values of `--map-device-group`.
pub fn parse_maps(values: &[String]) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    for v in values {
        let Some((from, to)) = v
            .split_once('=')
            .filter(|(f, t)| !f.is_empty() && !t.is_empty())
        else {
            bail!(
                "--map-device-group takes FROM=TO with two names, not `{}`",
                printable(v)
            );
        };
        if out.iter().any(|(f, _)| f == from) {
            bail!("--map-device-group names `{}` twice", printable(from));
        }
        out.push((from.to_string(), to.to_string()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{self, Item, Snapshot};
    use crate::export::Pulled;
    use crate::import::{self, Consent, Limits, Mode, Op};
    use crate::json::json;
    use crate::scratch::Scratch;
    use crate::sim::{Home, Sim};
    use crate::snapshot::{IdMap, SnippetEntry, Snippets};

    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/panorama/panorama.xml"
    );

    fn fixture() -> Element {
        xml::parse_bytes(&std::fs::read(FIXTURE).unwrap()).unwrap()
    }

    fn options() -> Options {
        Options {
            shared_folder: DEFAULT_SHARED_FOLDER.to_string(),
            ..Options::default()
        }
    }

    fn converted() -> Converted {
        convert(&fixture(), &options()).unwrap()
    }

    /// The items of one file of a conversion.
    fn file<'c>(c: &'c Converted, dir: &str, collection: &str) -> &'c [Value] {
        let found = c
            .files
            .iter()
            .find(|(d, n, _)| d == dir && *n == collection);
        &found
            .unwrap_or_else(|| panic!("no file {dir}/{collection}"))
            .2
    }

    fn named<'v>(items: &'v [Value], name: &str) -> &'v Value {
        let found = items.iter().find(|v| v["name"].as_str() == Some(name));
        found.unwrap_or_else(|| panic!("no item {name}"))
    }

    #[test]
    fn every_mapping_has_a_shape_that_parses_and_a_folder_collection() {
        for m in MAPPINGS {
            assert!(!parse_fields(m.shape).is_empty(), "{}", m.collection);
            let (_, c) = client::collection_named(m.collection)
                .unwrap_or_else(|| panic!("{} is no registry collection", m.collection));
            assert!(c.bound_to.is_empty(), "{} is bound to folders", c.name);
            assert!(
                c.writes == client::Writes::Allowed,
                "{} is never written",
                c.name
            );
        }
        let paths: BTreeSet<_> = MAPPINGS.iter().map(|m| m.path).collect();
        assert_eq!(paths.len(), MAPPINGS.len(), "two mappings share a path");
    }

    #[test]
    fn a_shape_parses_renames_nested_objects_and_entries() {
        let fields = parse_fields("a_b:s c=d-e:[s] f:{g:b} h:[{i:i}] j:@color");
        let keys: Vec<(&str, &str)> = fields
            .iter()
            .map(|f| (f.key.as_str(), f.xml.as_str()))
            .collect();
        assert_eq!(
            keys,
            [
                ("a_b", "a-b"),
                ("c", "d-e"),
                ("f", "f"),
                ("h", "h"),
                ("j", "j")
            ]
        );
        assert_eq!(fields[0].ty, Ty::Str);
        assert_eq!(fields[1].ty, Ty::Strings);
        assert!(matches!(&fields[2].ty, Ty::Object(inner) if inner[0].ty == Ty::Bool));
        assert!(matches!(&fields[3].ty, Ty::Entries(inner) if inner[0].ty == Ty::Int));
        assert_eq!(fields[4].ty, Ty::Color);
    }

    #[test]
    fn shared_and_each_device_group_become_folders_of_the_tree() {
        let c = converted();
        let folders: Vec<(&str, &str)> = c
            .report
            .folders
            .iter()
            .map(|(f, from)| (f.as_str(), from.as_str()))
            .collect();
        assert_eq!(
            folders,
            [
                ("ngfw-shared", "shared"),
                ("DG-BRANCH", "device group DG-BRANCH"),
                ("DG-STORE", "device group DG-STORE"),
            ]
        );
        let definitions = file(&c, "tenant/setup", "folders");
        assert_eq!(
            definitions,
            [
                json!({"description": "branch firewalls", "name": "DG-BRANCH",
                       "parent": "ngfw-shared", "type": "container"}),
                json!({"name": "DG-STORE", "parent": "DG-BRANCH", "type": "container"}),
            ]
        );
        let m = &c.manifest;
        assert_eq!(m.converted_from.as_deref(), Some("panorama"));
        assert_eq!(m.tsg_id, TSG_ID);
        assert_eq!(m.filter, ["ngfw-shared", "DG-BRANCH", "DG-STORE"]);
        assert!(m.snippets.is_none());
        let tenant = m.tenant.as_ref().unwrap();
        assert_eq!(tenant.len(), 1);
        assert_eq!(
            (tenant[0].api.as_str(), &tenant[0].collections[..]),
            ("setup", &["folders".to_string()][..])
        );
        assert!(m.collections.iter().any(|c| c == "variables"));
        assert!(m.ordered_collections.iter().all(|o| o.contains("rules")));
    }

    #[test]
    fn the_shared_folder_is_defined_only_with_a_parent() {
        let opts = Options {
            shared_parent: Some("All".to_string()),
            ..options()
        };
        let c = convert(&fixture(), &opts).unwrap();
        let definitions = file(&c, "tenant/setup", "folders");
        assert!(definitions
            .contains(&json!({"name": "ngfw-shared", "parent": "All", "type": "container"})));
    }

    #[test]
    fn objects_get_the_shapes_of_the_scm_spec() {
        let c = converted();
        let shared = "ngfw-shared";
        assert_eq!(
            named(file(&c, shared, "addresses"), "H-192.0.2.10"),
            &json!({"description": "web server", "folder": "ngfw-shared",
                    "ip_netmask": "192.0.2.10", "name": "H-192.0.2.10", "tag": ["WEB"]})
        );
        assert_eq!(
            named(file(&c, shared, "tags"), "BLOCK"),
            &json!({"color": "Red", "comments": "blocked traffic", "folder": "ngfw-shared",
                    "name": "BLOCK"})
        );
        assert_eq!(
            named(file(&c, shared, "tags"), "ODD"),
            &json!({"folder": "ngfw-shared", "name": "ODD"})
        );
        assert_eq!(
            named(file(&c, shared, "services"), "TCP-8443"),
            &json!({"folder": "ngfw-shared", "name": "TCP-8443",
                    "protocol": {"tcp": {"port": "8443"}}, "tag": ["WEB"]})
        );
        assert_eq!(
            named(file(&c, shared, "services"), "UDP-5000")["protocol"],
            json!({"udp": {"override": {"timeout": 60}, "port": "5000"}})
        );
        assert_eq!(
            named(file(&c, shared, "address-groups"), "G-DYNAMIC"),
            &json!({"dynamic": {"filter": "'WEB'"}, "folder": "ngfw-shared",
                    "name": "G-DYNAMIC", "tag": ["WEB"]})
        );
        assert_eq!(
            named(file(&c, shared, "application-filters"), "AF-RISKY"),
            &json!({"category": ["networking"], "evasive": true, "folder": "ngfw-shared",
                    "name": "AF-RISKY", "risk": [4, 5]})
        );
        assert_eq!(
            named(file(&c, shared, "schedules"), "WORK-HOURS")["schedule_type"],
            json!({"recurring": {"weekly": {"monday": ["08:00-17:00"]}}})
        );
        assert_eq!(
            named(file(&c, shared, "profile-groups"), "Outbound"),
            &json!({"file_blocking": ["Outbound-FB"], "folder": "ngfw-shared",
                    "name": "Outbound", "spyware": ["Outbound-AS"],
                    "url_filtering": ["Outbound-URL"],
                    "virus_and_wildfire_analysis": ["Outbound-WF"],
                    "vulnerability": ["Outbound-VP"]})
        );
        let spyware = named(file(&c, shared, "anti-spyware-profiles"), "Outbound-AS");
        assert_eq!(spyware["cloud_inline_analysis"], json!(true));
        assert_eq!(
            spyware["rules"],
            json!([
                {"action": {"reset_both": {}}, "category": "any", "name": "Block-Critical",
                 "packet_capture": "single-packet", "severity": ["critical", "high"],
                 "threat_name": "any"},
                {"action": {}, "category": "any", "name": "Default-Low",
                 "packet_capture": "disable", "severity": ["low"], "threat_name": "any"}
            ])
        );
        assert_eq!(
            spyware["mica_engine_spyware_enabled"],
            json!([{"inline_policy_action": "alert", "name": "HTTP Command and Control detector"}])
        );
        assert_eq!(
            named(file(&c, shared, "url-access-profiles"), "Outbound-URL")
                ["credential_enforcement"],
            json!({"block": ["malware"], "log_severity": "high", "mode": {"ip_user": {}}})
        );
        assert_eq!(
            named(file(&c, shared, "log-forwarding-profiles"), "default")["match_list"],
            json!([{"filter": "All Logs", "log_type": "traffic", "name": "traffic"}])
        );
        assert_eq!(
            named(file(&c, shared, "decryption-profiles"), "Decrypt-Default"),
            &json!({"folder": "ngfw-shared", "name": "Decrypt-Default",
                    "ssl_forward_proxy": {"block_expired_certificate": true},
                    "ssl_protocol_settings": {"enc_algo_rc4": false, "min_version": "tls1-2"}})
        );
    }

    #[test]
    fn rules_get_the_shapes_of_the_scm_spec_and_keep_their_order() {
        let c = converted();
        let rules = file(&c, "DG-BRANCH", "security-rules");
        let names: Vec<&str> = rules.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["DENY-BAD", "ALLOW-WEB", "ALLOW-DNS"]);
        assert_eq!(
            rules[1],
            json!({"action": "allow", "application": ["AG-WEB"], "category": ["Allow"],
                   "destination": ["G-STATIC"], "folder": "DG-BRANCH", "from": ["TRUST"],
                   "name": "ALLOW-WEB", "negate_destination": true,
                   "profile_setting": {"group": ["Outbound"]}, "schedule": "WORK-HOURS",
                   "service": ["SG-WEB"], "source": ["N-BRANCH"], "source_user": ["any"],
                   "to": ["UNTRUST"]})
        );
        // `every_fixture_item_that_no_other_test_reads_converts_in_full` pins
        // `DENY-BAD` and `LOG-ALL` whole; here the post files hold exactly
        // the folder's own post rules.
        let post = |dir: &str| -> Vec<String> {
            let rules = file(&c, dir, "security-rules-post");
            rules
                .iter()
                .map(|r| r["name"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(post("ngfw-shared"), ["LOG-ALL"]);
        assert!(post("DG-BRANCH").is_empty() && post("DG-STORE").is_empty());
        let nat = file(&c, "DG-BRANCH", "nat-rules");
        assert_eq!(nat[0]["name"], json!("SNAT-OUT"));
        assert_eq!(
            nat[0]["source_translation"],
            json!({"dynamic_ip_and_port": {"interface_address": {"interface": "ethernet1/1"}}})
        );
        assert_eq!(
            nat[1]["destination_translation"],
            json!({"translated_address": "H-192.0.2.10", "translated_port": 443})
        );
        assert_eq!(nat[1]["service"], json!("TCP-8443"));
        let decryption = &file(&c, "DG-BRANCH", "decryption-rules")[0];
        assert_eq!(decryption["type"], json!({"ssl_forward_proxy": {}}));
        assert_eq!(decryption["profile"], json!("Decrypt-Default"));
        assert_eq!(decryption["log_success"], json!(true));
        assert_eq!(decryption["log_fail"], json!(false));
        let pbf = &file(&c, "DG-BRANCH", "pbf-rules")[0];
        assert_eq!(pbf["from"], json!({"zone": ["TRUST"]}));
        assert_eq!(
            pbf["action"],
            json!({"forward": {"egress_interface": "ethernet1/2",
                               "nexthop": {"ip_address": "192.0.2.1"}}})
        );
    }

    #[test]
    fn a_folder_file_holds_the_copies_of_what_the_folders_above_define() {
        let c = converted();
        let addresses = file(&c, "DG-STORE", "addresses");
        let keys: Vec<(&str, &str)> = addresses
            .iter()
            .map(|a| (a["name"].as_str().unwrap(), a["folder"].as_str().unwrap()))
            .collect();
        assert_eq!(
            keys,
            [
                ("FQDN-EXAMPLE", "ngfw-shared"),
                ("H-192.0.2.10", "ngfw-shared"),
                ("N-BRANCH", "DG-BRANCH"),
                ("RANGE-DOC", "ngfw-shared"),
                ("WILDCARD-DOC", "ngfw-shared"),
            ]
        );
        let rules = file(&c, "DG-STORE", "security-rules");
        let order: Vec<&str> = rules.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(order, ["DENY-BAD", "ALLOW-WEB", "ALLOW-DNS", "STORE-WEB"]);
        assert!(file(&c, "DG-BRANCH", "security-rules-post").is_empty());
        assert_eq!(c.report.counts[&("DG-STORE".to_string(), "addresses")], 0);
        assert_eq!(
            c.report.counts[&("DG-STORE".to_string(), "security-rules")],
            1
        );
    }

    #[test]
    fn variables_go_to_the_folders_of_the_device_groups_that_reference_their_stack() {
        let c = converted();
        assert_eq!(
            file(&c, "DG-BRANCH", "variables"),
            [
                json!({"folder": "DG-BRANCH", "name": "$DNS", "type": "fqdn",
                       "value": "dns.example.com"}),
                json!({"folder": "DG-BRANCH", "name": "$GW", "type": "ip-netmask",
                       "value": "192.0.2.1"}),
            ]
        );
        // `$GW` of DG-STORE comes from two stacks with two values, and its
        // `$DNS` is the one DG-BRANCH above it defines, so the file holds
        // only the copies of DG-BRANCH's variables.
        let own = file(&c, "DG-STORE", "variables")
            .iter()
            .filter(|v| v["folder"] == json!("DG-STORE"))
            .count();
        assert_eq!(own, 0);
        let lines = &c.report.not_converted;
        let has = |text: &str| lines.iter().any(|l| l.contains(text));
        assert!(
            has(
                "variable `$GW` of folder `DG-STORE`: the template stacks of device group \
                     DG-STORE give it different values"
            ),
            "{lines:#?}"
        );
        assert!(has(
            "variable `$WAN-IF` of folder `DG-BRANCH`: its type `interface` is no SCM \
                     variable type"
        ));
        assert!(has(
            "template `TPL-UNUSED`: 1 variable(s), because no device group references \
                     a stack that holds it"
        ));
    }

    #[test]
    fn what_is_not_converted_is_reported() {
        let c = converted();
        let text = c.report.render();
        for line in [
            "  ngfw-shared (from shared)\n",
            "  DG-BRANCH: addresses 1, application-tags 1, decryption-rules 2, nat-rules 5, \
             pbf-rules 2, security-rules 2, variables 2\n",
            "  DG-STORE: decryption-rules-post 1, nat-rules-post 1, pbf-rules-post 1, \
             security-rules 1, tags 1\n",
            "left out: security-rules: field `saas-user-list` (1), because",
            "left out: nat-rules: field `group-tag` (1), because",
            "not converted: shared log-settings/syslog: 1 item(s), scmuggler has no conversion \
             for this element\n",
            "not converted: shared profiles/virus: 1 item(s), because SCM has one WildFire",
            "not converted: shared post-rulebase/default-security-rules: 1 item(s), because",
            "not converted: device group DG-BRANCH devices: 1 item(s), because device \
             assignments are not config of a folder\n",
            "not converted: device group DG-BRANCH reports: 1 item(s), scmuggler has no",
            "not converted: template `TPL-BASE`: network (2 entries), deviceconfig (settings), \
             vsys (1 entries) (template conversion is not done yet)\n",
            "not converted: mgt-config (Panorama administrators and their password hashes)\n",
            "left out: anti-spyware-profiles: field `botnet-domains` (1), because",
            "left out: anti-spyware-profiles: field `rules/action/default` (1), because the API \
             refuses",
            "left out: decryption-profiles: field `ssh-proxy` (2), because SCM has no field",
            "left out: profile-groups: field `virus` (1), because",
            "left out: security-rules: field `group-tag` (1), because",
            "left out: security-rules: field `target` (1), because",
            "left out: nat-rules: field `target` (1), because",
            "left out: tags: field `color` (1), whose value has an unexpected form\n",
            "left out: the XML attributes `uuid` (2)\n",
            "needed: security-rules name the zones `TRUST`, `UNTRUST`, which templates define \
             and convert does not convert; the tenant must have them in the folder of each rule \
             or above it\n",
            "needed: nat-rules name the interfaces `ethernet1/1`, which templates define",
            "needed: pbf-rules name the interfaces `ethernet1/2`, which",
            "needed: pbf-rules name the zones `TRUST`, which",
        ] {
            assert!(text.contains(line), "missing {line:?} in\n{text}");
        }
        // No device name reaches the report.
        assert!(!text.contains("device-placeholder-1"), "{text}");
    }

    #[test]
    fn report_names_are_escaped() {
        let report = Report {
            folders: vec![("bad\u{1b}[31m".to_string(), "shared".to_string())],
            not_converted: Vec::new(),
            ..Report::default()
        };
        assert!(!report.render().contains('\u{1b}'));
    }

    #[test]
    fn no_secret_reaches_a_file() {
        let c = converted();
        let edl = named(
            file(&c, "ngfw-shared", "external-dynamic-lists"),
            "EDL-BLOCK",
        );
        assert_eq!(
            edl["type"]["ip"]["auth"],
            json!({"password": (snapshot::SECRET_PLACEHOLDER), "username": "edl-user"})
        );
        let all: String = c
            .files
            .iter()
            .map(|(_, _, items)| crate::yaml::emit(&Value::Array(items.clone())))
            .collect();
        for secret in [
            "inventedhashvalue",
            "inventedencryptedvalue",
            "-AQ==",
            "phash",
        ] {
            assert!(!all.contains(secret), "{secret}");
        }
    }

    #[test]
    fn two_conversions_are_identical_and_object_order_does_not_matter() {
        let first = converted();
        let again = converted();
        assert_eq!(first.files, again.files);
        let mut root = fixture();
        let shared = root
            .children
            .iter_mut()
            .find(|c| c.name == "shared")
            .unwrap();
        for list in shared
            .children
            .iter_mut()
            .filter(|c| c.name != "pre-rulebase")
        {
            list.children.reverse();
        }
        let reordered = convert(&root, &options()).unwrap();
        assert_eq!(first.files, reordered.files);
        assert_eq!(first.report, reordered.report);
    }

    #[test]
    fn folder_names_are_checked_mapped_and_prefixed() {
        let opts = Options {
            device_groups: vec![("DG-BRANCH".to_string(), "Branch Folder".to_string())],
            prefix: "test-".to_string(),
            ..options()
        };
        let c = convert(&fixture(), &opts).unwrap();
        let names: Vec<&str> = c.manifest.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["ngfw-shared", "Branch Folder", "test-DG-STORE"]);
        let store = named(file(&c, "tenant/setup", "folders"), "test-DG-STORE");
        assert_eq!(store["parent"], json!("Branch Folder"));
        let own = named(file(&c, "Branch Folder", "addresses"), "N-BRANCH");
        assert_eq!(own["folder"], json!("Branch Folder"));

        let bad = |opts: Options| match convert(&fixture(), &opts) {
            Ok(_) => panic!("the conversion must fail"),
            Err(e) => format!("{e:#}"),
        };
        let e = bad(Options {
            device_groups: vec![("DG-BRANCH".to_string(), "no/slash".to_string())],
            ..options()
        });
        assert!(
            e.contains("`no/slash` (from device group DG-BRANCH)"),
            "{e}"
        );
        let e = bad(Options {
            shared_folder: "x".repeat(65),
            ..options()
        });
        assert!(e.contains("longer than 64 characters"), "{e}");
        let e = bad(Options {
            device_groups: vec![("DG-STORE".to_string(), "ngfw-shared".to_string())],
            ..options()
        });
        assert!(
            e.contains("would both become the folder `ngfw-shared`"),
            "{e}"
        );
        let e = bad(Options {
            device_groups: vec![("NOPE".to_string(), "x".to_string())],
            ..options()
        });
        assert!(e.contains("`NOPE`, which is no device group"), "{e}");
        assert!(is_folder_name("a-b_c. d") && !is_folder_name("") && !is_folder_name("é"));
        assert!(parse_maps(&["a=b".to_string()]).unwrap() == [("a".into(), "b".into())]);
        assert!(parse_maps(&["a".to_string()]).is_err());
        assert!(parse_maps(&["a=b".to_string(), "a=c".to_string()]).is_err());
    }

    #[test]
    fn a_config_that_is_no_panorama_config_is_refused() {
        let e = convert(&xml::parse("<x/>").unwrap(), &options())
            .err()
            .unwrap();
        assert!(e.to_string().contains("no PAN-OS config"));
        let e = convert(&xml::parse("<config/>").unwrap(), &options())
            .err()
            .unwrap();
        assert!(e.to_string().contains("no Panorama config"));
    }

    /// Writes the fixture's conversion to `dir` as `convert` does.
    fn written(base: &Scratch, opts: &Options) -> std::path::PathBuf {
        let dir = base.join("converted");
        let c = convert(&fixture(), opts).unwrap();
        crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
        dir
    }

    #[test]
    fn the_written_snapshot_opens_and_replaces_only_a_converted_snapshot() {
        let base = Scratch::new("convert-written");
        let dir = written(&base, &options());
        let snap = Snapshot::open(&dir).unwrap();
        assert_eq!(snap.manifest().converted_from.as_deref(), Some("panorama"));
        let rules = snap
            .listing("DG-BRANCH", "security-rules")
            .unwrap()
            .unwrap();
        assert_eq!(rules.len(), 3);
        // A second conversion replaces the first and keeps a foreign entry.
        std::fs::write(dir.join("notes.txt"), "mine").unwrap();
        written(&base, &options());
        assert!(dir.join("notes.txt").is_file());
        // A snapshot of a tenant is never replaced.
        let mut m = snapshot::read_manifest(&dir).unwrap();
        m.tsg_id = "1234".to_string();
        snapshot::write_manifest(&dir, &m).unwrap();
        let c = converted();
        let e = crate::export::write_built(&dir, &c.manifest, &c.files).unwrap_err();
        assert!(format!("{e:#}").contains("another tenant"), "{e:#}");
        // A snapshot with the `tsg_id` of a conversion and without its
        // marker is no conversion either.
        m.tsg_id = TSG_ID.to_string();
        m.converted_from = None;
        snapshot::write_manifest(&dir, &m).unwrap();
        let e = crate::export::write_built(&dir, &c.manifest, &c.files).unwrap_err();
        assert!(
            format!("{e:#}").contains("is not a converted snapshot"),
            "{e:#}"
        );
    }

    /// Two converted snapshots are compared in full: an object only one of
    /// them holds is a difference again.
    #[test]
    fn two_conversions_are_compared_in_full() {
        let base = Scratch::new("convert-two");
        let first = Snapshot::open(&written(&base, &options())).unwrap();
        let mut root = fixture();
        let shared = root
            .children
            .iter_mut()
            .find(|c| c.name == "shared")
            .unwrap();
        let tags = shared
            .children
            .iter_mut()
            .find(|c| c.name == "tag")
            .unwrap();
        tags.children.retain(|t| t.attr("name") != Some("ODD"));
        let c = convert(&root, &options()).unwrap();
        let dir = base.join("second");
        crate::export::write_built(&dir, &c.manifest, &c.files).unwrap();
        let second = Snapshot::open(&dir).unwrap();
        let report = diff::compare(&first, &second, &[]).unwrap();
        let deleted: Vec<String> = report
            .items
            .iter()
            .filter_map(|i| match i {
                Item::Deleted { place, key, .. } => Some(format!(
                    "{}/{}/{:?}",
                    place.folder, place.collection, key.object.name
                )),
                _ => None,
            })
            .collect();
        assert_eq!(
            deleted,
            [
                "ngfw-shared/tags/Some(\"ODD\")",
                "DG-BRANCH/tags/Some(\"ODD\")",
                "DG-STORE/tags/Some(\"ODD\")"
            ]
        );
    }

    /// Only a converted snapshot makes a tenant side read the tenant level
    /// next to a `filter`; a crafted manifest with `filter` and `tenant`
    /// and without `converted_from` does not.
    #[test]
    fn only_a_converted_snapshot_gets_the_tenant_level_next_to_its_folders() {
        let base = Scratch::new("convert-limited");
        let dir = written(&base, &options());
        assert!(Snapshot::open(&dir).unwrap().limited_with_tenant());
        let c = converted();
        let mut m = c.manifest.clone();
        m.converted_from = None;
        m.tsg_id = "crafted".to_string();
        let other = base.join("crafted");
        crate::export::write_built(&other, &m, &c.files).unwrap();
        assert!(!Snapshot::open(&other).unwrap().limited_with_tenant());
    }

    /// A rulebase of the shared folder in the order of `names`.
    fn rules_config(names: &[&str]) -> Element {
        let rule = |n: &str| {
            format!(
                "<entry name='{n}'><from><member>any</member></from><to><member>any</member></to>\
                 <source><member>any</member></source><destination><member>any</member>\
                 </destination><source-user><member>any</member></source-user><category>\
                 <member>any</member></category><application><member>any</member></application>\
                 <service><member>application-default</member></service><action>allow</action>\
                 </entry>"
            )
        };
        let rules: String = names.iter().map(|n| rule(n)).collect();
        xml::parse(&format!(
            "<config><shared><pre-rulebase><security><rules>{rules}</rules></security>\
             </pre-rulebase></shared></config>"
        ))
        .unwrap()
    }

    /// A converted import moves only the rules it creates. A rule the tenant
    /// had before the plan stays where it is, and its place gets a note
    /// (security review, `converted_import_moves_existing_tenant_rules`).
    #[test]
    fn a_converted_import_moves_no_rule_the_tenant_already_has() {
        let base = Scratch::new("convert-moves");
        let tenant = convert(&rules_config(&["R2", "R1", "R3"]), &options()).unwrap();
        let mut m = tenant.manifest.clone();
        m.converted_from = None;
        m.tsg_id = "lab".to_string();
        let live_dir = base.join("tenant");
        crate::export::write_built(&live_dir, &m, &tenant.files).unwrap();
        let live = Snapshot::open(&live_dir).unwrap();
        let rules = client::collection_named("security-rules").unwrap().1;
        let mut items = live.listing("ngfw-shared", rules.name).unwrap().unwrap();
        for (n, item) in items.iter_mut().enumerate() {
            if let Value::Object(fields) = item {
                fields.insert("id".into(), id(n as u32 + 1).as_str().into());
            }
        }
        let mut ids = IdMap::default();
        ids.record(rules.name, "ngfw-shared", &items);
        let c = convert(&rules_config(&["R1", "R4", "R2"]), &options()).unwrap();
        let snap_dir = base.join("converted");
        crate::export::write_built(&snap_dir, &c.manifest, &c.files).unwrap();
        let snap = Snapshot::open(&snap_dir).unwrap();
        let tree = folders::Tree::from_pairs(&[("ngfw-shared", "All")]);
        let plan = import::plan(&live, &snap, &ids, &tree).unwrap();
        let text = import::render(&plan);
        for op in &plan.ops {
            assert!(!matches!(op, Op::Move { id: Some(_), .. }), "{text}");
        }
        assert!(
            text.contains("move   ngfw-shared/security-rules/R4: after R1\n"),
            "{text}"
        );
        let notes: Vec<&str> = text.lines().filter(|l| l.contains("the order")).collect();
        assert_eq!(notes.len(), 1, "{text}");
        assert!(
            notes[0].starts_with("? ngfw-shared/security-rules: 1 rule(s) the tenant already has"),
            "{text}"
        );
    }

    /// A device group mapped onto a folder the tenant has outside the
    /// shared folder: its objects could not see the shared folder's, so the
    /// plan fails and nothing is sent (bug review, bug 1).
    #[test]
    fn a_device_group_on_a_tenant_folder_outside_the_shared_folder_fails_the_plan() {
        let base = Scratch::new("convert-outside");
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Other", "All")]);
        let opts = Options {
            device_groups: vec![("DG-BRANCH".to_string(), "Other".to_string())],
            ..options()
        };
        let dir = written(&base, &opts);
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
        };
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        let result = import::run_for(
            "lab",
            dir.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::Yes),
            &mut connect,
            &mut out,
            &mut notices,
        );
        let e = format!("{:#}", result.unwrap_err());
        assert!(
            e.contains("tenant setup/folders/Other: the tenant has this folder below `All`"),
            "{e}"
        );
        assert!(sim.written().is_empty());
    }

    /// A security rule in `shared`, with `extra` inside its entry.
    fn one_rule(extra: &str) -> Element {
        xml::parse(&format!(
            "<config><shared><pre-rulebase><security><rules><entry name='r1'><from><member>any\
             </member></from><to><member>any</member></to><source><member>any</member></source>\
             <destination><member>any</member></destination><category><member>any</member>\
             </category><application><member>any</member></application><service><member>any\
             </member></service>{extra}</entry></rules></security></pre-rulebase></shared>\
             </config>"
        ))
        .unwrap()
    }

    /// An intrazone or interzone rule would become a universal rule, which
    /// matches more traffic; it is not converted (bug review, bug 3).
    #[test]
    fn an_intrazone_or_interzone_rule_is_not_converted() {
        for kind in ["intrazone", "interzone"] {
            let c = convert(
                &one_rule(&format!("<rule-type>{kind}</rule-type>")),
                &options(),
            )
            .unwrap();
            assert!(file(&c, "ngfw-shared", "security-rules").is_empty());
            let text = c.report.render();
            assert!(
                text.contains(&format!(
                    "not converted: security-rules `r1` in folder `ngfw-shared`: its rule type is \
                     `{kind}`, and an SCM security rule has no rule type, so it would match as a \
                     universal rule\n"
                )),
                "{text}"
            );
        }
        let c = convert(&one_rule("<rule-type>universal</rule-type>"), &options()).unwrap();
        assert_eq!(file(&c, "ngfw-shared", "security-rules").len(), 1);
        assert!(
            !c.report.render().contains("rule-type"),
            "{}",
            c.report.render()
        );
    }

    /// SCM rules name a profile group only. A rule with single profiles
    /// would lose its security profiles, so it is not converted.
    #[test]
    fn a_rule_with_single_security_profiles_is_not_converted() {
        let c = convert(
            &one_rule(
                "<profile-setting><profiles><virus><member>AV</member></virus></profiles>\
                 </profile-setting>",
            ),
            &options(),
        )
        .unwrap();
        assert!(file(&c, "ngfw-shared", "security-rules").is_empty());
        let text = c.report.render();
        assert!(
            text.contains(
                "not converted: security-rules `r1` in folder `ngfw-shared`: it names single \
                 security profiles, and an SCM rule names only a profile group, so it would lose \
                 its profiles (put them into a profile group in Panorama)\n"
            ),
            "{text}"
        );
    }

    /// `drop` and the `reset-*` actions are in the SCM enum for security
    /// rules of the Security policy type, so they convert as they are.
    #[test]
    fn drop_and_reset_actions_convert() {
        for action in ["drop", "reset-client", "reset-server", "reset-both"] {
            let c = convert(&one_rule(&format!("<action>{action}</action>")), &options()).unwrap();
            assert_eq!(
                file(&c, "ngfw-shared", "security-rules")[0]["action"],
                json!(action)
            );
        }
    }

    /// The bug reviewer's config: a template with `config/shared` and
    /// `config/mgt-config`, a device group with an intrazone rule and a
    /// child that references the same stack, and an unknown element.
    const REVIEW_DOC: &str = r#"<config version="11.2.0">
  <shared><address><entry name="a"><ip-netmask>10.0.0.1</ip-netmask></entry></address></shared>
  <devices><entry name="localhost.localdomain">
    <device-group><entry name="DG">
      <reference-templates><member>STK</member></reference-templates>
    </entry>
    <entry name="CHILD"><reference-templates><member>STK</member></reference-templates></entry>
    </device-group>
    <template><entry name="T">
      <config>
        <devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"/></vsys></entry></devices>
        <shared><log-settings><syslog><entry name="SYSLOG-1"/></syslog></log-settings>
          <certificate><entry name="CERT-1"><private-key>-AQ==secret</private-key></entry></certificate></shared>
        <mgt-config><users><entry name="admin2"><phash>xyz</phash></entry></users></mgt-config>
      </config>
    </entry></template>
    <template-stack><entry name="STK"><templates><member>T</member></templates>
      <variable><entry name="$gw"><type><ip-netmask>10.1.1.1</ip-netmask></type></entry></variable>
    </entry></template-stack>
    <wildfire-appliance><entry name="w1"/></wildfire-appliance>
  </entry></devices>
  <readonly><devices><entry name="localhost.localdomain"><device-group>
    <entry name="DG"><id>1</id></entry>
    <entry name="CHILD"><id>2</id><parent-dg>DG</parent-dg></entry>
  </device-group></entry></devices></readonly>
</config>"#;

    #[test]
    fn every_part_of_a_template_and_of_the_panorama_device_is_reported() {
        let c = convert(&xml::parse(REVIEW_DOC).unwrap(), &options()).unwrap();
        let text = c.report.render();
        for line in [
            "not converted: template `T`: vsys (1 entries) (template conversion is not done yet)\n",
            "not converted: template `T`: config/shared (2 entries) (template conversion is not \
             done yet)\n",
            "not converted: template `T`: config/mgt-config (1 entries) (template conversion is \
             not done yet)\n",
            "not converted: devices/entry/wildfire-appliance (1 entries); scmuggler has no \
             conversion for it\n",
        ] {
            assert!(text.contains(line), "missing {line:?} in\n{text}");
        }
        assert!(!text.contains("-AQ==") && !text.contains("xyz"), "{text}");
    }

    /// A child device group that references the stack of its parent gets
    /// the parent's variables as copies and does not define them again; one
    /// with another value is kept and reported (bug review).
    #[test]
    fn a_variable_a_folder_above_defines_is_not_defined_again() {
        let c = convert(&xml::parse(REVIEW_DOC).unwrap(), &options()).unwrap();
        let vars = file(&c, "CHILD", "variables");
        assert_eq!(
            vars,
            [json!({"folder": "DG", "name": "$gw", "type": "ip-netmask", "value": "10.1.1.1"})]
        );
        assert_eq!(c.report.counts[&("CHILD".to_string(), "variables")], 0);
        let changed = REVIEW_DOC.replace(
            "<entry name=\"CHILD\"><reference-templates><member>STK</member></reference-templates></entry>",
            "<entry name=\"CHILD\"><reference-templates><member>STK2</member></reference-templates></entry>",
        )
        .replace(
            "</template-stack>",
            "<entry name=\"STK2\"><variable><entry name=\"$gw\"><type><ip-netmask>10.9.9.9\
             </ip-netmask></type></entry></variable></entry></template-stack>",
        );
        let c = convert(&xml::parse(&changed).unwrap(), &options()).unwrap();
        let own: Vec<&Value> = file(&c, "CHILD", "variables")
            .iter()
            .filter(|v| v["folder"] == json!("CHILD"))
            .collect();
        assert_eq!(own.len(), 1);
        assert!(
            c.report.render().contains(
                "not converted: variable `$gw` of folder `CHILD`: the folder `DG` above it defines \
                 it with another type or value; the value of `CHILD` is kept"
            ),
            "{}",
            c.report.render()
        );
    }

    /// The tenant side of a converted snapshot reads the tenant level next
    /// to its folders; it still reads only the snippets of those folders,
    /// not every custom snippet of the tenant (bug review).
    #[test]
    fn a_folder_limited_pull_with_the_tenant_level_reads_no_other_snippet() {
        use crate::export::{self, Purpose, Wanted};
        let sim = Sim::new(&[("All", ""), ("ngfw-shared", "All"), ("Other", "All")]);
        sim.add_snippet("lonely");
        sim.attach("Other", "lonely");
        sim.seed("tags", Home::snippet("lonely"), &json!({"name": "T"}));
        let wanted = Wanted {
            collections: client::select_collections(&["tags".to_string()]).unwrap(),
            tenant_level: true,
            snippets: None,
            tenant_with_folders: true,
        };
        let only = vec!["ngfw-shared".to_string()];
        let pulled = export::pull(&mut sim.client(), "t", &only, &wanted, Purpose::Diff).unwrap();
        assert!(pulled.manifest.tenant.is_some());
        let read: Vec<String> = pulled
            .manifest
            .snippets
            .iter()
            .flat_map(|s| s.exported.iter().map(|e| e.name.clone()))
            .collect();
        assert!(
            read.is_empty(),
            "read snippets outside the folders: {read:?}"
        );
    }

    /// `log-success` and `log-fail` are the decryption rule elements in
    /// pan-os-codegen; the longer names one third-party fixture uses are
    /// read as the same fields (unverified).
    #[test]
    fn the_long_names_of_decryption_rule_logging_are_read_too() {
        let doc = "<config><shared><pre-rulebase><decryption><rules><entry name='d'>\
                   <action>decrypt</action><log-successful-tls-handshakes>yes\
                   </log-successful-tls-handshakes><log-failed-tls-handshakes>no\
                   </log-failed-tls-handshakes></entry></rules></decryption></pre-rulebase>\
                   </shared></config>";
        let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
        let rule = &file(&c, "ngfw-shared", "decryption-rules")[0];
        assert_eq!(rule["log_success"], json!(true));
        assert_eq!(rule["log_fail"], json!(false));
        assert!(
            !c.report.render().contains("tls-handshakes"),
            "{}",
            c.report.render()
        );
    }

    #[test]
    fn the_shared_parent_is_checked() {
        let bad = |parent: &str| {
            let opts = Options {
                shared_parent: Some(parent.to_string()),
                ..options()
            };
            match convert(&fixture(), &opts) {
                Ok(_) => panic!("{parent} must be refused"),
                Err(e) => format!("{e:#}"),
            }
        };
        assert!(bad("no/slash").contains("--shared-parent `no/slash` does not match"));
        assert!(bad("ngfw-shared").contains("is the shared folder itself"));
        assert!(bad("DG-STORE").contains("is a folder this conversion defines"));
    }

    #[test]
    fn the_fallback_interface_of_a_nat_rule_is_listed_as_needed() {
        let doc = "<config><shared><pre-rulebase><nat><rules><entry name='n'><from><member>any\
                   </member></from><to><member>any</member></to><source><member>any</member>\
                   </source><destination><member>any</member></destination><service>any\
                   </service><source-translation><dynamic-ip><translated-address><member>p\
                   </member></translated-address><fallback><interface-address><interface>\
                   ethernet1/7</interface></interface-address></fallback></dynamic-ip>\
                   </source-translation></entry></rules></nat></pre-rulebase></shared></config>";
        let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
        let text = c.report.render();
        assert!(
            text.contains("needed: nat-rules name the interfaces `ethernet1/7`"),
            "{text}"
        );
    }

    /// A config whose device groups form a chain of `n` levels.
    fn chain(n: usize) -> Element {
        let groups: String = (0..n).map(|i| format!("<entry name='G{i}'/>")).collect();
        let parents: String = (1..n)
            .map(|i| {
                format!(
                    "<entry name='G{i}'><parent-dg>G{}</parent-dg></entry>",
                    i - 1
                )
            })
            .collect();
        xml::parse(&format!(
            "<config><devices><entry name='p'><device-group>{groups}</device-group></entry>\
             </devices><readonly><devices><entry name='p'><device-group>{parents}\
             </device-group></entry></devices></readonly></config>"
        ))
        .unwrap()
    }

    /// Panorama allows four levels of device groups below Shared; a deeper
    /// tree is refused before anything is written.
    #[test]
    fn a_device_group_tree_deeper_than_panorama_allows_is_refused() {
        assert!(convert(&chain(MAX_DEVICE_GROUP_LEVELS), &options()).is_ok());
        let e = convert(&chain(MAX_DEVICE_GROUP_LEVELS + 1), &options())
            .err()
            .unwrap();
        assert!(
            e.to_string()
                .contains("more than 4 levels of device groups"),
            "{e}"
        );
    }

    /// A list whose URL carries a user name and password would put them
    /// into the snapshot, so it is not converted.
    #[test]
    fn a_list_whose_url_holds_credentials_is_not_converted() {
        let doc = "<config><shared><external-list><entry name='E'><type><url>\
                   <url>https://user:pw@lists.example.com/x.txt</url><recurring><hourly/>\
                   </recurring></url></type></entry><entry name='F'><type><ip><url>\
                   https://lists.example.com/a@b.txt</url></ip></type></entry></external-list>\
                   </shared></config>";
        let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
        let lists = file(&c, "ngfw-shared", "external-dynamic-lists");
        let names: Vec<&str> = lists.iter().map(|l| l["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["F"]);
        let text = c.report.render();
        assert!(
            text.contains(
                "not converted: external-dynamic-lists `E` in folder `ngfw-shared`: its URL holds \
                 a user name or password, which a snapshot never holds (give them in the list's \
                 authentication)\n"
            ),
            "{text}"
        );
        let all: String = c
            .files
            .iter()
            .map(|(_, _, i)| crate::yaml::emit(&Value::Array(i.clone())))
            .collect();
        assert!(!all.contains("user:pw"));
    }

    #[test]
    fn a_file_larger_than_the_cap_is_refused() {
        let base = Scratch::new("convert-cap");
        let path = base.join("big.xml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "<config>".repeat(10)).unwrap();
        assert!(read_capped(&path, 80).is_ok());
        let e = read_capped(&path, 79).unwrap_err();
        assert!(format!("{e:#}").contains("larger than 79 bytes"), "{e:#}");
    }

    /// Runs `import` of the snapshot in `dir` against `sim` and returns
    /// the printed plan (and the apply output for `Mode::Apply`).
    fn import_into(sim: &Sim, dir: &std::path::Path, mode: Mode) -> String {
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
        };
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        let result = import::run_for(
            "lab",
            dir.to_str().unwrap(),
            &limits,
            mode,
            &mut connect,
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        result.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
        out
    }

    fn branch_into_existing() -> Options {
        Options {
            device_groups: vec![("DG-BRANCH".to_string(), "Existing".to_string())],
            ..options()
        }
    }

    /// GAP 1, inverted by the decision of the fix pass (T1). A target
    /// folder that already holds an object under a converted name, with
    /// other content: a converted import only creates, so the tenant's
    /// object gets a note and stays as it is, also its `description`.
    #[test]
    fn a_tenant_object_under_a_converted_name_is_noted_and_left_as_it_is() {
        let base = Scratch::new("convert-collision");
        let sim = Sim::new(&[
            ("All", ""),
            ("ngfw-shared", "All"),
            ("Existing", "ngfw-shared"),
        ]);
        sim.seed(
            "addresses",
            Home::folder("Existing"),
            &json!({"name": "N-BRANCH", "ip_netmask": "198.51.100.0/24",
                    "description": "set in the tenant"}),
        );
        let dir = written(&base, &branch_into_existing());
        let plan = import_into(&sim, &dir, Mode::DryRun);
        assert!(!plan.contains("update "), "{plan}");
        assert!(!plan.contains("\ndelete "), "{plan}");
        let notes: Vec<&str> = plan
            .lines()
            .filter(|l| l.starts_with("? ") && l.contains("N-BRANCH"))
            .collect();
        assert_eq!(notes.len(), 1, "{plan}");
        assert!(
            notes[0].starts_with(
                "? Existing/addresses/N-BRANCH: the tenant has this object with other content \
                 than"
            ),
            "{plan}"
        );
        import_into(&sim, &dir, Mode::Apply(Consent::Yes));
        for w in sim.written() {
            assert!(
                !matches!(
                    w.method,
                    crate::http::Method::Put | crate::http::Method::Delete
                ),
                "{}",
                w.url
            );
        }
        let after = sim.objects();
        let kept = after.iter().find(|o| o.name() == "N-BRANCH").unwrap();
        assert_eq!(kept.value["description"], json!("set in the tenant"));
        assert_eq!(kept.value["ip_netmask"], json!("198.51.100.0/24"));
    }

    /// GAP 2, inverted (T1 and S2). Rules the tenant already holds under
    /// converted names, in another order: none of them is updated or moved;
    /// each gets a note, and only the rules the plan creates are moved.
    #[test]
    fn tenant_rules_under_converted_names_are_neither_updated_nor_moved() {
        let base = Scratch::new("convert-rule-order");
        let sim = Sim::new(&[
            ("All", ""),
            ("ngfw-shared", "All"),
            ("Existing", "ngfw-shared"),
        ]);
        let rule = |name: &str| {
            json!({"name": name, "action": "allow", "from": ["any"], "to": ["any"],
                   "source": ["any"], "destination": ["any"], "application": ["any"],
                   "category": ["any"], "service": ["any"], "source_user": ["any"]})
        };
        for name in ["ALLOW-DNS", "TENANT-ONLY", "ALLOW-WEB"] {
            sim.seed("security-rules", Home::folder("Existing"), &rule(name));
        }
        let before = sim.order("security-rules", &Home::folder("Existing"));
        let dir = written(&base, &branch_into_existing());
        let plan = import_into(&sim, &dir, Mode::DryRun);
        assert!(!plan.contains("update "), "{plan}");
        for name in ["ALLOW-DNS", "ALLOW-WEB", "TENANT-ONLY"] {
            assert!(
                !plan.contains(&format!("move   Existing/security-rules/{name}")),
                "{plan}"
            );
        }
        assert!(
            plan.contains("? Existing/security-rules/ALLOW-WEB: the tenant has this object"),
            "{plan}"
        );
        assert!(!plan.contains("\ndelete "), "{plan}");
        import_into(&sim, &dir, Mode::Apply(Consent::Yes));
        let after = sim.order("security-rules", &Home::folder("Existing"));
        let kept: Vec<&String> = after.iter().filter(|n| before.contains(n)).collect();
        let was: Vec<&String> = before.iter().collect();
        assert_eq!(kept, was, "{after:?}");
        for w in sim.written() {
            assert!(
                !matches!(
                    w.method,
                    crate::http::Method::Put | crate::http::Method::Delete
                ),
                "{}",
                w.url
            );
        }
    }

    /// GAP 3. `diff <converted> <tenant>` puts the converted side on the
    /// left, so the guard must drop `Added` items (the right side's extra
    /// objects). The other tests put the conversion on the right
    /// (`import::plan`) or check only `A` lines through `run_in`. This one
    /// checks the `?` lines with their counts on both sides, the tenant
    /// level included (`tenant setup/folders`), and that the counts do not
    /// depend on the side.
    /// Passes against the current code.
    #[test]
    fn a_comparison_with_a_conversion_on_either_side_turns_tenant_only_objects_into_counts() {
        let base = Scratch::new("convert-sides");
        let conv = Snapshot::open(&written(&base, &branch_into_existing())).unwrap();
        let (live, _) = tenant();
        let left = diff::compare(&conv, &live, &[]).unwrap();
        let right = diff::compare(&live, &conv, &[]).unwrap();
        for item in &left.items {
            assert!(!matches!(item, Item::Added { .. }), "{item:?}");
        }
        for item in &right.items {
            assert!(!matches!(item, Item::Deleted { .. }), "{item:?}");
        }
        let left_text = diff::render(&left);
        let right_text = diff::render(&right);
        for line in [
            "? ngfw-shared/addresses: 1 object(s) that tenant:lab holds and",
            "? ngfw-shared/security-rules: 2 object(s) that tenant:lab holds and",
            "? Existing/addresses: 2 object(s) that tenant:lab holds and",
            "? tenant setup/folders: 2 object(s) that tenant:lab holds and",
        ] {
            assert!(left_text.contains(line), "missing {line:?} in\n{left_text}");
            assert!(
                right_text.contains(line),
                "missing {line:?} in\n{right_text}"
            );
        }
    }

    /// GAP 4. The variables shape: the description of a template variable
    /// is carried, a stack variable without a description does not take
    /// the description of a template variable it overrides, and a template
    /// that a device group references directly (not through a stack) gives
    /// its variables. The fixture has no direct template reference and no
    /// description on a converted variable.
    /// Passes against the current code.
    #[test]
    fn variables_keep_their_description_and_a_direct_template_reference_counts() {
        let mut root = fixture();
        let groups = root
            .children
            .iter_mut()
            .find(|c| c.name == "devices")
            .and_then(|d| d.children.first_mut())
            .and_then(|e| e.children.iter_mut().find(|c| c.name == "device-group"))
            .unwrap();
        let store = groups
            .children
            .iter_mut()
            .find(|g| g.attr("name") == Some("DG-STORE"))
            .unwrap();
        let refs = store
            .children
            .iter_mut()
            .find(|c| c.name == "reference-templates")
            .unwrap();
        refs.children = vec![xml::Element {
            name: "member".to_string(),
            text: "TPL-BASE".to_string(),
            ..xml::Element::default()
        }];
        let c = convert(&root, &options()).unwrap();
        let own: Vec<&Value> = file(&c, "DG-STORE", "variables")
            .iter()
            .filter(|v| v["folder"] == json!("DG-STORE"))
            .collect();
        // `$DNS` is the one DG-BRANCH above defines, so DG-STORE lists a
        // copy of it (B2); its `$GW` differs and is its own.
        assert_eq!(
            own,
            [
                &json!({"description": "default gateway", "folder": "DG-STORE",
                     "name": "$GW", "type": "ip-netmask", "value": "192.0.2.254"})
            ]
        );
        let branch = named(file(&c, "DG-BRANCH", "variables"), "$GW");
        assert!(branch.get("description").is_none(), "{branch:?}");
    }

    /// GAP 5. Device groups whose tree order differs from their name order,
    /// and a parent that is no device group. The fixture's only child
    /// (DG-STORE below DG-BRANCH) sorts after its parent by name as well,
    /// so the depth sort is never tested, and the unknown-parent branch is
    /// never reached.
    /// Passes against the current code.
    #[test]
    fn a_child_device_group_that_sorts_first_by_name_still_comes_after_its_parent() {
        let doc = "<config><shared/><devices><entry name=\"localhost.localdomain\">\
                   <device-group><entry name=\"A-CHILD\"/><entry name=\"Z-PARENT\"/>\
                   <entry name=\"M-ORPHAN\"/></device-group></entry></devices>\
                   <readonly><devices><entry name=\"localhost.localdomain\"><device-group>\
                   <entry name=\"A-CHILD\"><parent-dg>Z-PARENT</parent-dg></entry>\
                   <entry name=\"Z-PARENT\"><parent-dg></parent-dg></entry>\
                   <entry name=\"M-ORPHAN\"><parent-dg>GONE</parent-dg></entry>\
                   </device-group></entry></devices></readonly></config>";
        let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
        let names: Vec<&str> = c.manifest.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["ngfw-shared", "M-ORPHAN", "Z-PARENT", "A-CHILD"]);
        let defs = file(&c, "tenant/setup", "folders");
        assert_eq!(named(defs, "A-CHILD")["parent"], json!("Z-PARENT"));
        assert_eq!(named(defs, "Z-PARENT")["parent"], json!("ngfw-shared"));
        assert_eq!(named(defs, "M-ORPHAN")["parent"], json!("ngfw-shared"));
        assert!(
            c.report
                .not_converted
                .iter()
                .any(|l| l.contains("the parent `GONE` of device group `M-ORPHAN`")),
            "{:#?}",
            c.report.not_converted
        );
        assert!(
            !c.report
                .not_converted
                .iter()
                .any(|l| l.contains("Z-PARENT")),
            "an empty parent-dg is no parent: {:#?}",
            c.report.not_converted
        );
        let loop_doc = doc.replace("<parent-dg></parent-dg>", "<parent-dg>A-CHILD</parent-dg>");
        let e = convert(&xml::parse(&loop_doc).unwrap(), &options())
            .err()
            .unwrap();
        assert!(e.to_string().contains("form a loop"), "{e}");
    }

    /// GAP 6. Shape overrides the fixture never exercises: an address
    /// wildcard, a service source port and a full timeout override, a
    /// static NAT, a dynamic IP NAT with fallback, a destination NAT
    /// without a port, `negate-source`, a post NAT rule, a daily and a
    /// non-recurring schedule, a URL category of type Category Match, a
    /// profile group with data filtering and DNS security, an application
    /// tag, and a threat exception with `default`.
    /// Passes against the current code.
    #[test]
    fn shapes_the_fixture_does_not_hold_convert_as_the_spec_names_them() {
        let doc = r#"<config><shared>
<address><entry name="W"><ip-wildcard>10.0.0.0/0.0.255.0</ip-wildcard></entry></address>
<service><entry name="S"><protocol><tcp><port>80</port><source-port>1024-65535</source-port>
<override><yes><timeout>10</timeout><halfclose-timeout>20</halfclose-timeout>
<timewait-timeout>30</timewait-timeout></yes></override></tcp></protocol>
<description>d</description></entry></service>
<schedule><entry name="D"><schedule-type><recurring><daily><member>01:00-02:00</member>
</daily></recurring></schedule-type></entry>
<entry name="N"><schedule-type><non-recurring><member>2026/01/01@00:00-2026/01/02@00:00</member>
</non-recurring></schedule-type></entry></schedule>
<profiles><custom-url-category><entry name="C"><list><member>news</member></list>
<type>Category Match</type></entry></custom-url-category>
<spyware><entry name="AS"><threat-exception><entry name="10001"><action><default/></action>
<packet-capture>disable</packet-capture></entry></threat-exception></entry></spyware>
</profiles>
<profile-group><entry name="G"><data-filtering><member>DF</member></data-filtering>
<dns-security><member>DNS</member></dns-security></entry></profile-group>
<application-tag><entry name="ssl"><tag><member>T</member></tag></entry></application-tag>
<pre-rulebase><nat><rules>
<entry name="STATIC"><source-translation><static-ip><translated-address>192.0.2.5</translated-address>
<bi-directional>yes</bi-directional></static-ip></source-translation>
<from><member>A</member></from><to><member>B</member></to><source><member>any</member></source>
<destination><member>any</member></destination><service>any</service><nat-type>ipv4</nat-type></entry>
<entry name="DIP"><source-translation><dynamic-ip><translated-address><member>P1</member>
</translated-address><fallback><translated-address><member>P2</member></translated-address>
</fallback></dynamic-ip></source-translation><service>any</service></entry>
<entry name="DNAT"><destination-translation><translated-address>H</translated-address>
</destination-translation><service>any</service></entry>
</rules></nat>
<security><rules><entry name="R"><negate-source>yes</negate-source><action>deny</action>
<description>x</description><log-setting>default</log-setting></entry></rules></security>
</pre-rulebase>
<post-rulebase><nat><rules><entry name="POST-NAT"><service>any</service>
<disabled>yes</disabled></entry></rules></nat></post-rulebase>
</shared></config>"#;
        let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
        let f =
            |collection: &str, name: &str| named(file(&c, "ngfw-shared", collection), name).clone();
        assert_eq!(
            f("addresses", "W")["ip_wildcard"],
            json!("10.0.0.0/0.0.255.0")
        );
        assert_eq!(
            f("services", "S"),
            json!({"description": "d", "folder": "ngfw-shared", "name": "S",
                   "protocol": {"tcp": {"port": "80", "source_port": "1024-65535",
                   "override": {"timeout": 10, "halfclose_timeout": 20,
                                "timewait_timeout": 30}}}})
        );
        assert_eq!(
            f("schedules", "D")["schedule_type"],
            json!({"recurring": {"daily": ["01:00-02:00"]}})
        );
        assert_eq!(
            f("schedules", "N")["schedule_type"],
            json!({"non_recurring": ["2026/01/01@00:00-2026/01/02@00:00"]})
        );
        assert_eq!(f("url-categories", "C")["type"], json!("Category Match"));
        assert_eq!(f("url-categories", "C")["list"], json!(["news"]));
        assert_eq!(
            f("anti-spyware-profiles", "AS")["threat_exception"],
            json!([{"action": {"default": {}}, "name": "10001", "packet_capture": "disable"}])
        );
        let g = f("profile-groups", "G");
        assert_eq!(g["data_filtering"], json!(["DF"]));
        assert_eq!(g["dns_security"], json!(["DNS"]));
        assert_eq!(f("application-tags", "ssl")["tags"], json!(["T"]));
        assert_eq!(
            f("nat-rules", "STATIC")["source_translation"],
            json!({"static_ip": {"translated_address": "192.0.2.5", "bi_directional": "yes"}})
        );
        assert_eq!(f("nat-rules", "STATIC")["nat_type"], json!("ipv4"));
        assert_eq!(
            f("nat-rules", "DIP")["source_translation"],
            json!({"dynamic_ip": {"translated_address": ["P1"],
                   "fallback": {"translated_address": ["P2"]}}})
        );
        assert_eq!(
            f("nat-rules", "DNAT")["destination_translation"],
            json!({"translated_address": "H"})
        );
        let r = f("security-rules", "R");
        assert_eq!(r["negate_source"], json!(true));
        assert_eq!(r["description"], json!("x"));
        assert_eq!(r["log_setting"], json!("default"));
        assert_eq!(f("nat-rules-post", "POST-NAT")["disabled"], json!(true));
        assert!(c.report.left_out.is_empty(), "{:#?}", c.report.left_out);
        assert!(c.report.bad_values.is_empty(), "{:#?}", c.report.bad_values);
    }

    /// GAP 7. A value of an unexpected form is left out and counted, never
    /// written: a boolean that is not yes or no, an integer that is no
    /// number, a member list with text, a color with no SCM name, and an
    /// override with two choices.
    /// Passes against the current code.
    #[test]
    fn a_value_of_an_unexpected_form_is_counted_and_not_written() {
        let doc = r#"<config><shared>
<tag><entry name="T"><color>color99</color></entry></tag>
<service><entry name="S"><protocol><udp><port>53</port>
<override><yes/><no/></override></udp></protocol></entry></service>
<application-filter><entry name="F"><evasive>maybe</evasive>
<risk><member>high</member></risk></entry></application-filter>
<address-group><entry name="G"><static>loose text<member>a</member></static></entry></address-group>
</shared></config>"#;
        let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
        let f =
            |collection: &str, name: &str| named(file(&c, "ngfw-shared", collection), name).clone();
        assert!(f("tags", "T").get("color").is_none());
        assert_eq!(
            f("services", "S")["protocol"],
            json!({"udp": {"port": "53"}})
        );
        assert!(f("application-filters", "F").get("evasive").is_none());
        assert_eq!(f("application-filters", "F")["risk"], json!([]));
        assert!(f("address-groups", "G").get("static").is_none());
        let bad: Vec<String> = c
            .report
            .bad_values
            .keys()
            .map(|(c, p)| format!("{c} {p}"))
            .collect();
        for expected in [
            "tags color",
            "services protocol/udp/override",
            "application-filters evasive",
            "application-filters risk/member",
            "address-groups static",
        ] {
            assert!(bad.contains(&expected.to_string()), "{expected}: {bad:#?}");
        }
    }

    /// GAP 8 (kills the surviving mutant `tenant_with_folders: false` in
    /// `diff::run_in`). `diff <converted> tenant:<name>` must read the
    /// tenant's folder definitions although the converted snapshot is
    /// limited to its folders, so a folder definition that differs is
    /// shown. Without the flag the tenant side has no `tenant` key and the
    /// line becomes `? tenant setup: not exported to tenant:lab`.
    /// Passes against the current code; fails with the mutant.
    #[test]
    fn a_diff_of_a_conversion_against_a_tenant_compares_the_folder_definitions() {
        let base = Scratch::new("convert-diff-defs");
        let sim = Sim::new(&[
            ("All", ""),
            ("ngfw-shared", "All"),
            ("Existing", "ngfw-shared"),
        ]);
        let dir = written(&base, &branch_into_existing());
        let mut out = Vec::new();
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        diff::run_in(
            dir.to_str().unwrap(),
            "tenant:lab",
            &[],
            &[],
            &mut connect,
            &mut out,
        )
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("M tenant setup/folders/Existing"), "{out}");
        assert!(out.contains("D tenant setup/folders/DG-STORE"), "{out}");
        assert!(!out.contains("? tenant setup: not exported"), "{out}");
    }

    /// GAP 9 (kills `if false && !names.insert(..)`). Two entries of one
    /// name in one container: the second is reported and not written, so
    /// the file never holds two objects with one key (which makes `diff`
    /// and `import` fail later).
    /// Passes against the current code.
    #[test]
    fn a_second_entry_of_a_name_is_reported_and_not_written() {
        let doc = "<config><shared><address>\
                   <entry name=\"A\"><fqdn>one.example.com</fqdn></entry>\
                   <entry name=\"A\"><fqdn>two.example.com</fqdn></entry>\
                   </address></shared></config>";
        let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
        let items = file(&c, "ngfw-shared", "addresses");
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(items[0]["fqdn"], json!("one.example.com"));
        assert!(c
            .report
            .not_converted
            .iter()
            .any(|l| l == "addresses `A` in folder `ngfw-shared`: a second entry of this name"));
    }

    /// GAP 10 (kills `Ty::Secret => Some(Value::from(text))`). The `p`
    /// type is a guard of its own: today every `p` field is also a registry
    /// secret path, so `snapshot::canonicalize` hides it a second time and
    /// no fixture test can see the first guard go. This drives a shape
    /// whose `p` field is no registry secret path.
    /// Passes against the current code.
    #[test]
    fn a_field_typed_as_a_secret_is_the_placeholder_whatever_the_registry_says() {
        let m = Mapping {
            path: &["tag"],
            collection: "tags",
            shape: "comments:p",
        };
        let list = xml::parse(
            "<tag><entry name=\"T\"><comments>-AQ==inventedencrypted</comments></entry></tag>",
        )
        .unwrap();
        let mut report = Report::default();
        let items = convert_entries(&list, &m, "ngfw-shared", &mut report);
        assert_eq!(items[0]["comments"], json!(snapshot::SECRET_PLACEHOLDER));
    }

    /// GAP 11 (kills dropping `!n.starts_with('$')`). A rule that names a
    /// zone or an interface through a variable gets no `needed:` line for
    /// it; the variable is converted, the zone behind it is not named.
    /// Passes against the current code.
    #[test]
    fn a_variable_is_no_zone_or_interface_a_template_must_define() {
        let doc = "<config><shared><pre-rulebase><nat><rules><entry name=\"N\">\
                   <from><member>$ZONE</member></from><to><member>Z</member></to>\
                   <to-interface>$IF</to-interface><service>any</service>\
                   </entry></rules></nat></pre-rulebase></shared></config>";
        let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
        let text = c.report.render();
        assert!(
            text.contains("needed: nat-rules name the zones `Z`, which"),
            "{text}"
        );
        assert!(!text.contains("$ZONE") && !text.contains("$IF"), "{text}");
        assert!(!text.contains("name the interfaces"), "{text}");
    }

    /// GAP 12 (kills `("color24", ...)`, `("color42", ...)` and every other
    /// entry of the table). The table follows pan-os-python; every code the
    /// fixture does not hold is pinned here, and `color18` has no name.
    /// Passes against the current code.
    #[test]
    fn every_tag_color_code_has_its_scm_name() {
        let expected = [
            "Red",
            "Green",
            "Blue",
            "Yellow",
            "Copper",
            "Orange",
            "Purple",
            "Gray",
            "Light Green",
            "Cyan",
            "Light Gray",
            "Blue Gray",
            "Lime",
            "Black",
            "Gold",
            "Brown",
            "Olive",
            "",
            "Maroon",
            "Red-Orange",
            "Yellow-Orange",
            "Forest Green",
            "Turquoise Blue",
            "Azure Blue",
            "Cerulean Blue",
            "Midnight Blue",
            "Medium Blue",
            "Cobalt Blue",
            "Violet Blue",
            "Blue Violet",
            "Medium Violet",
            "Medium Rose",
            "Lavender",
            "Orchid",
            "Thistle",
            "Peach",
            "Salmon",
            "Magenta",
            "Red Violet",
            "Mahogany",
            "Burnt Sienna",
            "Chestnut",
        ];
        let mut doc = String::from("<config><shared><tag>");
        for n in 1..=expected.len() {
            doc.push_str(&format!(
                "<entry name=\"T{n:02}\"><color>color{n}</color></entry>"
            ));
        }
        doc.push_str("</tag></shared></config>");
        let c = convert(&xml::parse(&doc).unwrap(), &options()).unwrap();
        let tags = file(&c, "ngfw-shared", "tags");
        for (i, name) in expected.iter().enumerate() {
            let tag = named(tags, &format!("T{:02}", i + 1));
            match *name {
                "" => assert!(tag.get("color").is_none(), "{tag:?}"),
                _ => assert_eq!(tag["color"], json!(*name), "color{}", i + 1),
            }
        }
    }

    /// GAP 13. Items the fixture holds whose fields no test reads (they
    /// let the mutants of `ip_range`, `fqdn`, `log_setting`,
    /// `destination_hip`, `list`, and the `color24` entry survive): whole
    /// items, so a renamed or retyped field fails.
    /// Passes against the current code.
    #[test]
    fn every_fixture_item_that_no_other_test_reads_converts_in_full() {
        let c = converted();
        let shared = "ngfw-shared";
        assert_eq!(
            named(file(&c, shared, "addresses"), "RANGE-DOC"),
            &json!({"folder": shared, "ip_range": "198.51.100.1-198.51.100.20",
                    "name": "RANGE-DOC"})
        );
        assert_eq!(
            named(file(&c, shared, "addresses"), "FQDN-EXAMPLE"),
            &json!({"folder": shared, "fqdn": "www.example.com", "name": "FQDN-EXAMPLE"})
        );
        assert_eq!(
            named(file(&c, "DG-STORE", "tags"), "STORE"),
            &json!({"color": "Azure Blue", "folder": "DG-STORE", "name": "STORE"})
        );
        assert_eq!(
            named(file(&c, shared, "url-categories"), "Allow"),
            &json!({"folder": shared, "list": ["www.example.com"], "name": "Allow",
                    "type": "URL List"})
        );
        assert_eq!(
            named(file(&c, shared, "service-groups"), "SG-WEB"),
            &json!({"folder": shared, "members": ["TCP-8443", "UDP-5000"], "name": "SG-WEB"})
        );
        assert_eq!(
            file(&c, shared, "security-rules")[0],
            json!({"action": "deny", "application": ["any"], "category": ["any"],
                   "destination": ["any"], "destination_hip": ["any"], "disabled": false,
                   "folder": shared, "from": ["any"], "log_end": true, "log_start": false,
                   "name": "DENY-BAD", "service": ["any"], "source": ["EDL-BLOCK"],
                   "source_hip": ["any"], "source_user": ["any"], "tag": ["BLOCK"],
                   "to": ["any"]})
        );
        assert_eq!(
            file(&c, shared, "security-rules-post")[0],
            json!({"action": "allow", "application": ["any"], "category": ["any"],
                   "destination": ["any"], "folder": shared, "from": ["any"],
                   "log_setting": "default", "name": "LOG-ALL",
                   "service": ["application-default"], "source": ["any"],
                   "source_user": ["any"], "to": ["any"]})
        );
    }

    /// GAP 14 (kills `definitions` without `setup.canonicalize`). The
    /// folder definitions are sorted by name, so their order does not
    /// follow the device-group tree; the fixture's tree order equals its
    /// name order, so no fixture test sees the sort go.
    /// Passes against the current code.
    #[test]
    fn folder_definitions_are_sorted_by_name_and_not_by_the_tree() {
        let doc = "<config><shared/><devices><entry name=\"localhost.localdomain\">\
                   <device-group><entry name=\"B-CHILD\"/><entry name=\"Y-PARENT\"/>\
                   </device-group></entry></devices><readonly><devices>\
                   <entry name=\"localhost.localdomain\"><device-group>\
                   <entry name=\"B-CHILD\"><parent-dg>Y-PARENT</parent-dg></entry>\
                   </device-group></entry></devices></readonly></config>";
        let c = convert(&xml::parse(doc).unwrap(), &options()).unwrap();
        let names: Vec<&str> = file(&c, "tenant/setup", "folders")
            .iter()
            .map(|d| d["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["B-CHILD", "Y-PARENT"]);
    }

    /// T4 of the test review: every mapped element the two lab configs use
    /// and every mapped path no other file exercises is in the fixture, and
    /// each converted field is read here.
    #[test]
    fn every_mapped_element_of_the_fixture_reaches_its_field() {
        let c = converted();
        let shared = "ngfw-shared";
        let f = |dir: &str, collection: &str, name: &str| {
            named(file(&c, dir, collection), name).clone()
        };
        assert_eq!(
            f(shared, "addresses", "WILDCARD-DOC")["ip_wildcard"],
            json!("10.0.0.0/0.0.255.0")
        );
        assert_eq!(
            f(shared, "services", "TCP-SSH-ALT"),
            json!({"description": "alternate ssh", "folder": shared, "name": "TCP-SSH-ALT",
                   "protocol": {"tcp": {"port": "2222", "source_port": "1024-65535",
                   "override": {"timeout": 600, "halfclose_timeout": 30,
                                "timewait_timeout": 10}}}})
        );
        assert_eq!(
            f(shared, "service-groups", "SG-TAGGED"),
            json!({"folder": shared, "members": ["TCP-SSH-ALT"], "name": "SG-TAGGED",
                   "tag": ["WEB"]})
        );
        assert_eq!(
            f(shared, "schedules", "NIGHTLY")["schedule_type"],
            json!({"recurring": {"daily": ["01:00-03:00"]}})
        );
        assert_eq!(
            f(shared, "schedules", "ONCE")["schedule_type"],
            json!({"non_recurring": ["2026/01/01@00:00-2026/01/02@00:00"]})
        );
        assert_eq!(
            f(shared, "anti-spyware-profiles", "Outbound-AS")["threat_exception"],
            json!([{"action": {"default": {}}, "name": "10001", "packet_capture": "disable"}])
        );
        assert_eq!(
            f(shared, "anti-spyware-profiles", "Alert-Only-AS")["rules"][0]["action"],
            json!({"alert": {}})
        );
        let vp = f(shared, "vulnerability-protection-profiles", "Mixed-VP");
        assert_eq!(vp["rules"][0]["action"], json!({"alert": {}}));
        assert_eq!(vp["rules"][0]["host"], json!("client"));
        assert_eq!(vp["rules"][1]["action"], json!({}));
        assert_eq!(
            vp["threat_exception"],
            json!([{"action": {"alert": {}}, "exempt_ip": [{"name": "192.0.2.50"}],
                    "name": "30001", "packet_capture": "disable"}])
        );
        assert_eq!(
            f(shared, "url-access-profiles", "Inline-URL"),
            json!({"alert": ["news"], "cloud_inline_cat": true, "folder": shared,
                   "credential_enforcement": {"alert": ["news"], "log_severity": "medium",
                                              "mode": {"disabled": {}}},
                   "local_inline_cat": true, "log_http_hdr_referer": true,
                   "log_http_hdr_user_agent": true, "name": "Inline-URL"})
        );
        assert_eq!(
            f(shared, "decryption-profiles", "Decrypt-Full"),
            json!({"folder": shared, "name": "Decrypt-Full",
                   "ssl_forward_proxy": {"block_expired_certificate": true,
                       "block_timeout_cert": true, "block_unknown_cert": true,
                       "block_unsupported_cipher": true, "block_unsupported_version": true,
                       "block_untrusted_issuer": true},
                   "ssl_inbound_proxy": {"block_unsupported_cipher": false,
                       "block_unsupported_version": false},
                   "ssl_no_proxy": {"block_expired_certificate": true,
                       "block_untrusted_issuer": true},
                   "ssl_protocol_settings": {"auth_algo_sha1": false, "enc_algo_3des": false,
                       "keyxchg_algo_rsa": false, "max_version": "max",
                       "min_version": "tls1-2"}})
        );
        assert_eq!(
            f(shared, "profile-groups", "Data-And-DNS"),
            json!({"data_filtering": ["DF-1"], "dns_security": ["DNS-1"], "folder": shared,
                   "name": "Data-And-DNS"})
        );
        let branch = "DG-BRANCH";
        assert_eq!(
            f(branch, "application-tags", "web-browsing"),
            json!({"folder": branch, "name": "web-browsing", "tags": ["WEB"]})
        );
        let dns = f(branch, "security-rules", "ALLOW-DNS");
        assert_eq!(dns["log_setting"], json!("default"));
        assert_eq!(dns["negate_source"], json!(true));
        assert_eq!(dns["description"], json!("dns out"));
        assert!(dns.get("saas_user_list").is_none() && dns.get("saas_tenant_list").is_none());
        let stat = f(branch, "nat-rules", "STATIC-NAT");
        assert_eq!(
            stat["source_translation"],
            json!({"static_ip": {"translated_address": "H-192.0.2.10", "bi_directional": "yes"}})
        );
        assert_eq!(stat["description"], json!("one to one"));
        assert_eq!(stat["disabled"], json!(true));
        assert_eq!(stat["tag"], json!(["WEB"]));
        assert!(stat.get("group_tag").is_none());
        assert_eq!(
            f(branch, "nat-rules", "POOL-NAT")["source_translation"],
            json!({"dynamic_ip": {"translated_address": ["RANGE-DOC"],
                   "fallback": {"translated_address": ["FQDN-EXAMPLE"]}}})
        );
        assert_eq!(
            f(branch, "nat-rules", "DIPP-ADDR")["source_translation"],
            json!({"dynamic_ip_and_port": {"translated_address": ["RANGE-DOC"]}})
        );
        assert_eq!(
            f(branch, "decryption-rules", "INBOUND-INSPECT")["type"],
            json!({"ssl_inbound_inspection": {"certificates": ["web-cert"]}})
        );
        assert_eq!(
            f(branch, "pbf-rules", "PBF-DROP")["action"],
            json!({"discard": {}})
        );
        let store = "DG-STORE";
        assert_eq!(
            f(store, "nat-rules-post", "POST-NAT")["service"],
            json!("any")
        );
        assert_eq!(
            f(store, "decryption-rules-post", "POST-DECRYPT")["action"],
            json!("no-decrypt")
        );
        assert_eq!(
            f(store, "pbf-rules-post", "POST-PBF")["action"],
            json!({"no_pbf": {}})
        );
        // A post rulebase holds no copies from above.
        assert_eq!(file(&c, store, "nat-rules-post").len(), 1);
    }

    /// T5 of the test review: an applied conversion into an existing folder
    /// that has a description, a label, and an attached snippet changes none
    /// of them, and the label stays defined. (The model tenant does not
    /// serve the AI Security API; the in-memory planning test above covers
    /// an AI Security topic.)
    #[test]
    fn an_applied_conversion_keeps_the_label_snippet_and_description_of_a_target_folder() {
        let base = Scratch::new("convert-definitions");
        let sim = Sim::new(&[
            ("All", ""),
            ("ngfw-shared", "All"),
            ("Existing", "ngfw-shared"),
        ]);
        sim.add_label("L1");
        sim.add_snippet("custom-snip");
        sim.attach("Existing", "custom-snip");
        sim.describe("Existing", "keep me", "L1");
        sim.seed(
            "tags",
            Home::snippet("custom-snip"),
            &json!({"name": "SNIP-TAG"}),
        );
        let before = (sim.definition("Existing"), sim.labels(), sim.objects());
        let dir = written(&base, &branch_into_existing());
        let out = import_into(&sim, &dir, Mode::Apply(Consent::Yes));
        assert!(out.contains("applied all"), "{out}");
        for w in sim.written() {
            assert!(
                !matches!(
                    w.method,
                    crate::http::Method::Put | crate::http::Method::Delete
                ),
                "{} {}",
                w.method.as_str(),
                w.url
            );
        }
        assert_eq!(sim.definition("Existing"), before.0);
        assert_eq!(sim.labels(), before.1);
        let after = sim.objects();
        for old in &before.2 {
            let kept = after.iter().find(|o| o.id == old.id);
            assert_eq!(kept.map(|o| &o.value), Some(&old.value), "{old:?}");
        }
    }

    const UUID: &str = "00000000-0000-4000-8000-0000000000";

    fn id(n: u32) -> String {
        format!("{UUID}{n:02}")
    }

    /// A tenant held in memory: the folders `All`, `ngfw-shared`, and
    /// `Existing` (which has a description, a label, and a snippet), objects
    /// and rules of its own in `ngfw-shared`, a custom snippet with a rule,
    /// a label, and an AI Security topic.
    fn tenant() -> (Snapshot, IdMap) {
        let folders = ["All", "ngfw-shared", "Existing"];
        let held: Vec<&'static Collection> = client::default_collections().collect();
        let names = |ordered: bool| -> Vec<String> {
            let held = held.iter().filter(|c| c.ordered || !ordered);
            held.map(|c| c.name.to_string()).collect()
        };
        let own: Vec<(&str, &str, Value)> = vec![
            (
                "ngfw-shared",
                "addresses",
                json!({"id": (id(1)), "name": "LIVE-ONLY",
                "folder": "ngfw-shared", "ip_netmask": "192.0.2.200"}),
            ),
            (
                "ngfw-shared",
                "tags",
                json!({"id": (id(2)), "name": "LIVE-TAG",
                "folder": "ngfw-shared"}),
            ),
            (
                "ngfw-shared",
                "security-rules",
                json!({"id": (id(3)), "name": "LIVE-RULE",
                "folder": "ngfw-shared", "action": "allow", "from": ["any"], "to": ["any"],
                "source": ["LIVE-ONLY"], "destination": ["any"], "application": ["any"],
                "category": ["any"], "service": ["any"], "source_user": ["any"]}),
            ),
            (
                "ngfw-shared",
                "security-rules",
                json!({"id": (id(4)), "name": "custom-snip",
                "folder": "ngfw-shared"}),
            ),
            (
                "Existing",
                "addresses",
                json!({"id": (id(5)), "name": "EXISTING-ADDR",
                "folder": "Existing", "fqdn": "a.example.com"}),
            ),
        ];
        let mut ids = IdMap::default();
        let mut files: Vec<(String, &'static str, Vec<Value>)> = Vec::new();
        let lineage: BTreeMap<&str, Vec<&str>> = BTreeMap::from([
            ("All", vec!["All"]),
            ("ngfw-shared", vec!["All", "ngfw-shared"]),
            ("Existing", vec!["All", "ngfw-shared", "Existing"]),
        ]);
        for folder in folders {
            for c in held.iter().filter(|c| c.serves(folder)) {
                let items: Vec<Value> = own
                    .iter()
                    .filter(|(f, n, _)| lineage[folder].contains(f) && *n == c.name)
                    .map(|(_, _, v)| v.clone())
                    .collect();
                ids.record(c.name, folder, &items);
                files.push((folder.to_string(), c.name, snapshot::canonicalize(items, c)));
            }
        }
        let snippet_rule = json!({"id": (id(6)), "name": "SNIP-RULE", "snippet": "custom-snip",
            "action": "allow"});
        let rules = client::collection_named("security-rules").unwrap().1;
        ids.record(rules.name, "", std::slice::from_ref(&snippet_rule));
        files.push((
            snapshot::snippet_dir("custom-snip"),
            rules.name,
            snapshot::canonicalize(vec![snippet_rule], rules),
        ));
        let tenant_files: Vec<(&scope::TenantApi, &str, Vec<Value>)> = vec![
            (
                &scope::AIRS,
                "topics",
                vec![json!({"topic_id": (id(7)), "topic_name": "TOPIC",
                "revision": 1, "description": "d", "examples": ["e"]})],
            ),
            (&scope::AIRS, "profiles", Vec::new()),
            (
                &scope::SETUP,
                "labels",
                vec![json!({"id": (id(8)), "name": "L1"})],
            ),
            (
                &scope::SETUP,
                "snippets",
                vec![json!({"id": (id(9)), "name": "custom-snip"})],
            ),
            (
                &scope::SETUP,
                "folders",
                vec![
                    json!({"id": (id(10)), "name": "All", "parent": "", "type": "container"}),
                    json!({"id": (id(11)), "name": "ngfw-shared", "parent": "All",
                       "type": "container"}),
                    json!({"id": (id(12)), "name": "Existing", "parent": "ngfw-shared",
                       "type": "container", "description": "keep me", "labels": ["L1"],
                       "snippets": ["custom-snip"]}),
                ],
            ),
        ];
        let mut entries: Vec<TenantEntry> = Vec::new();
        for (api, name, items) in tenant_files {
            let c = api.collection(name).unwrap();
            for item in &items {
                ids.record_tenant(api.name, c.name, c.listed(item).unwrap());
            }
            files.push((
                snapshot::tenant_dir(api.name),
                c.name,
                c.canonicalize(items),
            ));
            match entries.iter_mut().find(|e| e.api == api.name) {
                Some(e) => e.collections.push(name.to_string()),
                None => entries.push(TenantEntry {
                    api: api.name.to_string(),
                    collections: vec![name.to_string()],
                    unavailable: Vec::new(),
                }),
            }
        }
        let manifest = Manifest {
            tsg_id: "tsg-lab".to_string(),
            exported_at: "2026-12-14T00:00:00Z".to_string(),
            tool_version: "0.1.0".to_string(),
            folders: folders.iter().map(|f| FolderEntry::plain(f)).collect(),
            skipped_folders: Vec::new(),
            filter: Vec::new(),
            ordered_collections: names(true),
            collections: names(false),
            before_discovery: false,
            snippets: Some(Snippets {
                attached: BTreeMap::from([(
                    "ngfw-shared".to_string(),
                    vec!["custom-snip".to_string()],
                )]),
                exported: vec![SnippetEntry {
                    name: "custom-snip".to_string(),
                    dir: "custom-snip".to_string(),
                }],
                ..Snippets::default()
            }),
            tenant: Some(entries),
            converted_from: None,
        };
        let pulled = Pulled {
            manifest,
            files,
            ids: IdMap::default(),
            tree: folders::Tree::default(),
            warnings: Vec::new(),
            tenant_warnings: Vec::new(),
        };
        (Snapshot::pulled("tenant:lab", pulled), ids)
    }

    /// The safety property of a converted import: against a tenant that
    /// holds more than the conversion (objects, rules, folders, a snippet,
    /// a label, an AI Security topic), the plan holds creates of converted
    /// objects, folder creates, and moves of created rules, and nothing else.
    #[test]
    fn an_import_of_a_conversion_never_deletes_or_updates_what_it_did_not_convert() {
        let base = Scratch::new("convert-safety");
        let opts = Options {
            device_groups: vec![("DG-BRANCH".to_string(), "Existing".to_string())],
            ..options()
        };
        let dir = written(&base, &opts);
        let snap = Snapshot::open(&dir).unwrap();
        let (live, ids) = tenant();
        let report = diff::compare(&live, &snap, &[]).unwrap();
        for item in &report.items {
            assert!(!matches!(item, Item::Deleted { .. }), "{item:?}");
        }
        let tree =
            folders::Tree::from_pairs(&[("ngfw-shared", "All"), ("Existing", "ngfw-shared")]);
        let plan = import::plan(&live, &snap, &ids, &tree).unwrap();
        let mut creates = Vec::new();
        for op in &plan.ops {
            match op {
                Op::Create { at, .. } => {
                    if let Some(t) = &at.tenant {
                        assert_eq!((t.api, at.collection), ("setup", "folders"), "{op:?}");
                    }
                    creates.push(format!("{}/{}/{}", at.folder, at.collection, at.name));
                }
                Op::Move { id: None, .. } => {}
                other => panic!("an operation on what the tenant holds: {other:?}"),
            }
        }
        assert!(
            creates.contains(&"/folders/DG-STORE".to_string()),
            "{creates:#?}"
        );
        assert!(creates.contains(&"Existing/nat-rules/SNAT-OUT".to_string()));
        assert!(creates.contains(&"ngfw-shared/addresses/H-192.0.2.10".to_string()));
        let text = import::render(&plan);
        assert!(
            text.contains("? tenant setup/folders/Existing: differs from"),
            "{text}"
        );
        assert!(text.contains("? ngfw-shared/addresses: 1 object(s) that tenant:lab holds"));
        assert!(text.contains("? tenant airs: not exported to"));
        assert!(text.contains("? tenant setup/labels: not exported to"));
        assert!(
            !text.contains("\ndelete ") && !text.contains("\nupdate "),
            "{text}"
        );
    }

    /// The same, end to end: `import --apply --yes` of a conversion into a
    /// model tenant sends no PUT and no DELETE, leaves every object the
    /// tenant had as it was, and a later `diff` finds every converted object.
    #[test]
    fn an_applied_conversion_leaves_the_tenant_objects_as_they_were() {
        let base = Scratch::new("convert-apply");
        let sim = Sim::new(&[
            ("All", ""),
            ("ngfw-shared", "All"),
            ("Existing", "ngfw-shared"),
        ]);
        sim.add_snippet("custom-snip");
        sim.attach("ngfw-shared", "custom-snip");
        sim.seed(
            "addresses",
            Home::folder("ngfw-shared"),
            &json!({"name": "LIVE-ONLY", "ip_netmask": "192.0.2.200"}),
        );
        sim.seed(
            "security-rules",
            Home::folder("ngfw-shared"),
            &json!({"name": "LIVE-RULE", "action": "allow", "from": ["any"], "to": ["any"],
                    "source": ["any"], "destination": ["any"], "application": ["any"],
                    "category": ["any"], "service": ["any"], "source_user": ["any"]}),
        );
        sim.seed(
            "tags",
            Home::snippet("custom-snip"),
            &json!({"name": "SNIP-TAG"}),
        );
        let before = sim.objects();
        let opts = Options {
            device_groups: vec![("DG-BRANCH".to_string(), "Existing".to_string())],
            ..options()
        };
        let dir = written(&base, &opts);
        let (mut out, mut notices) = (Vec::new(), Vec::new());
        let limits = Limits {
            map_folders: &[],
            collections: &[],
        };
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        let result = import::run_for(
            "lab",
            dir.to_str().unwrap(),
            &limits,
            Mode::Apply(Consent::Yes),
            &mut connect,
            &mut out,
            &mut notices,
        );
        let out = String::from_utf8(out).unwrap();
        result.unwrap_or_else(|e| panic!("{e:?}\n{out}"));
        for w in sim.written() {
            assert!(
                !matches!(
                    w.method,
                    crate::http::Method::Put | crate::http::Method::Delete
                ),
                "{} {}\n{out}",
                w.method.as_str(),
                w.url
            );
        }
        let after = sim.objects();
        for old in &before {
            let kept = after.iter().find(|o| o.id == old.id);
            assert_eq!(kept.map(|o| &o.value), Some(&old.value), "{old:?}");
        }
        assert!(
            out.contains("create tenant setup/folders/DG-STORE\n"),
            "{out}"
        );
        assert!(out.contains("applied all"), "{out}");
        // Every converted object is now in the tenant.
        let mut diffed = Vec::new();
        let mut connect = |_: &str| Ok((sim.client(), "tsg-lab".to_string()));
        diff::run_in(
            dir.to_str().unwrap(),
            "tenant:lab",
            &[],
            &[],
            &mut connect,
            &mut diffed,
        )
        .unwrap();
        let diffed = String::from_utf8(diffed).unwrap();
        let changes: Vec<&str> = diffed
            .lines()
            .filter(|l| l.starts_with("A ") || l.starts_with("D ") || l.starts_with("M "))
            .collect();
        // The converted side is the left one: `D` is an object the import
        // did not create (only the list with a secret, which an import
        // never sends), and `A` an object only the tenant holds, which a
        // comparison with a conversion does not show.
        let missing = changes.iter().filter(|l| l.starts_with("D "));
        assert!(missing.clone().count() > 0, "{diffed}");
        assert!(
            missing
                .into_iter()
                .all(|l| l.contains("/external-dynamic-lists/EDL-BLOCK")),
            "{diffed}"
        );
        assert!(out.contains("EDL-BLOCK"), "{out}");
        assert!(changes.iter().all(|l| !l.starts_with("A ")), "{diffed}");
    }
}
