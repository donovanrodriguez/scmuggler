//! Second review of the secrets area: what the two forms of a plan show
//! of a tenant-level object. Tests named `rev2s_ok_*` are controls.
use super::*;
use crate::json::json;

/// The plan of one update of an AIRS red teaming target whose secret
/// fields (`connection_params.request_json` and `auth_config`, objects by
/// the registry) hold numbers and flags next to their texts. Both bodies
/// are in the form an import hands such objects out in when both sides
/// hold tenant-level secrets (`TenantCollection::with_listed_secrets`):
/// every text is in the plain form, and a number or a flag stays.
fn plan_of_a_target_update() -> Plan {
    let api = scope::api("airs-red-teaming").unwrap();
    let c = api.collection("targets").unwrap();
    let listed = |pin: u64, tokens: u64| {
        c.with_listed_secrets(json!({
            "name": "t", "description": "d",
            "connection_params": {"request_json": {"model": "invented-model",
                "max_tokens": tokens, "stream": false, "pin": pin}},
            "auth_config": {"api_key": "sk-invented-key-value", "tenant_pin": pin}}))
    };
    let at = Target {
        collection: "targets",
        folder: String::new(),
        name: "t".to_string(),
        tenant: Some(TenantAt {
            api: "airs-red-teaming",
            revision: None,
            within: None,
        }),
    };
    Plan {
        source: ("snap".to_string(), "1".to_string()),
        target: ("tenant:x".to_string(), "1".to_string()),
        ops: vec![Op::Update {
            at,
            id: "00000000-0000-4000-8000-000000000303".to_string(),
            before: listed(271_828, 1024),
            body: listed(314_159, 4096),
        }],
        notes: Vec::new(),
        warnings: Vec::new(),
        tenant_ids: TenantIds::new(),
        sent: Default::default(),
        info: Vec::new(),
        quiet: BTreeMap::new(),
    }
}

const INSIDE: [&str; 6] = [
    "271828",
    "314159",
    "max_tokens",
    "tenant_pin",
    "api_key",
    "invented",
];

/// Finding 4. The full plan (`-v`) prints a tenant-level body through
/// `covered`, which masks whatever sits at a secret path of the registry,
/// "a number or a flag included". The short plan, which is what `import`
/// prints without `-v` and what the user confirms, prints the diff of an
/// update through `shown_pair` alone, which masks texts by their form. So
/// it shows the key names, numbers, and flags inside a secret field
/// (a PIN, the layout of an authentication object) that the full plan
/// hides as `<secret>`.
#[test]
fn rev2s_the_short_plan_shows_nothing_from_inside_a_tenant_level_secret_field() {
    let brief = render_brief(&plan_of_a_target_update());
    assert!(brief.contains("update  targets/t"), "{brief}");
    let shown: Vec<&str> = INSIDE
        .iter()
        .copied()
        .filter(|inside| brief.contains(inside))
        .collect();
    assert!(
        shown.is_empty(),
        "the short plan shows {shown:?} from inside secret fields:\n{brief}"
    );
}

/// Control: the full plan hides both fields whole and still says that
/// they change.
#[test]
fn rev2s_ok_the_full_plan_hides_a_tenant_level_secret_field_whole() {
    let full = render(&plan_of_a_target_update());
    assert!(
        full.contains("update tenant airs-red-teaming/targets/t"),
        "{full}"
    );
    for inside in INSIDE {
        assert!(!full.contains(inside), "{inside}:\n{full}");
    }
    assert!(full.contains("+auth_config: <secret, changed>"), "{full}");
    assert!(full.contains("request_json: <secret, changed>"), "{full}");
}
