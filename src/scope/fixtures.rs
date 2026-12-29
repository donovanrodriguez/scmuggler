use crate::http::fake::FakeTransport;

/// The fixture of one collection of an API of item 27.
macro_rules! fx {
    ($api:literal, $collection:literal) => {
        (
            $api,
            $collection,
            include_str!(concat!(
                "../../tests/fixtures/api/",
                $api,
                "-",
                $collection,
                ".json"
            )),
        )
    };
}

pub const PRODUCTS: &[(&str, &str, &str)] = &[
    (
        "dlp",
        "data-patterns",
        include_str!("../../tests/fixtures/api/dlp-data-patterns.json"),
    ),
    (
        "dlp",
        "dictionaries",
        include_str!("../../tests/fixtures/api/dlp-dictionaries.json"),
    ),
    (
        "dlp",
        "document-types",
        include_str!("../../tests/fixtures/api/dlp-document-types.json"),
    ),
    (
        "dlp",
        "edm-datasets",
        include_str!("../../tests/fixtures/api/dlp-edm-datasets.json"),
    ),
    (
        "dlp",
        "data-profiles",
        include_str!("../../tests/fixtures/api/dlp-data-profiles.json"),
    ),
    (
        "dlp",
        "data-filtering-profiles",
        include_str!("../../tests/fixtures/api/dlp-data-filtering-profiles.json"),
    ),
    (
        "dlp",
        "peripherals",
        include_str!("../../tests/fixtures/api/dlp-peripherals.json"),
    ),
    (
        "dlp",
        "endpoint-policies",
        include_str!("../../tests/fixtures/api/dlp-endpoint-policies.json"),
    ),
    (
        "dlp",
        "ocr",
        include_str!("../../tests/fixtures/api/dlp-ocr.json"),
    ),
    (
        "iot",
        "groups",
        include_str!("../../tests/fixtures/api/iot-groups.json"),
    ),
    (
        "iot",
        "sites",
        include_str!("../../tests/fixtures/api/iot-sites.json"),
    ),
    (
        "iot",
        "network-segments",
        include_str!("../../tests/fixtures/api/iot-network-segments.json"),
    ),
    (
        "iot",
        "subnets",
        include_str!("../../tests/fixtures/api/iot-subnets.json"),
    ),
    (
        "iot",
        "filters",
        include_str!("../../tests/fixtures/api/iot-filters.json"),
    ),
    (
        "iot",
        "custom-attributes",
        include_str!("../../tests/fixtures/api/iot-custom-attributes.json"),
    ),
    (
        "log-forwarding",
        "syslog-profiles",
        include_str!("../../tests/fixtures/api/log-forwarding-syslog-profiles.json"),
    ),
    (
        "log-forwarding",
        "https-profiles",
        include_str!("../../tests/fixtures/api/log-forwarding-https-profiles.json"),
    ),
    (
        "log-forwarding",
        "email-profiles",
        include_str!("../../tests/fixtures/api/log-forwarding-email-profiles.json"),
    ),
    (
        "posture",
        "checks",
        include_str!("../../tests/fixtures/api/posture-checks.json"),
    ),
    (
        "iam",
        "custom-roles",
        include_str!("../../tests/fixtures/api/iam-custom-roles.json"),
    ),
    fx!("adns", "ca-certs"),
    fx!("adns", "edls"),
    fx!("adns", "custom-fqdns"),
    fx!("adns", "internal-domains"),
    fx!("adns", "misconfigured-domains"),
    fx!("adns", "categories"),
    fx!("adns", "profiles"),
    fx!("adns", "connection-sources"),
    fx!("adns", "connection-source-subnets"),
    fx!("adns", "security-policy-rules"),
    fx!("agentless-access", "application-profiles"),
    fx!("agentless-access", "applications"),
    fx!("agentless-access", "application-groups"),
    fx!("agentless-access", "application-policies"),
    fx!("compliance", "definitions"),
    fx!("ztna-connector", "connector-groups"),
    fx!("ztna-connector", "connectors"),
    fx!("ztna-connector", "applications"),
    fx!("ztna-connector", "subnets"),
    fx!("ztna-connector", "wildcards"),
    fx!("airs-model-security", "security-groups"),
    fx!("airs-model-security", "supply-chain-security-groups"),
    fx!("airs-model-security", "custom-rules"),
    fx!("airs-model-security", "custom-rule-assignments"),
    fx!("airs-model-security", "rule-instances"),
    fx!("airs-red-teaming", "adapters"),
    fx!("airs-red-teaming", "targets"),
    fx!("airs-red-teaming", "property-names"),
    fx!("airs-red-teaming", "property-values"),
    fx!("airs-red-teaming", "custom-prompt-sets"),
    fx!("airs-red-teaming", "custom-prompts"),
    fx!("browser", "user-groups"),
    fx!("browser", "users"),
    fx!("browser", "user-group-members"),
    fx!("browser", "tags"),
    fx!("browser", "applications"),
    fx!("browser", "catalog-applications"),
    fx!("browser", "application-groups"),
    fx!("browser", "device-groups"),
    fx!("browser", "cloud-storage"),
    fx!("browser", "sign-in-policy"),
    fx!("browser", "sign-in-policy-order"),
    fx!("browser", "security-policy"),
    fx!("browser", "security-policy-order"),
    fx!("browser", "access-and-data-policy"),
    fx!("browser", "access-and-data-policy-order"),
    fx!("browser", "customization-policy"),
    fx!("browser", "customization-policy-order"),
    fx!("tls-protect", "tags"),
    fx!("tls-protect", "issuer-policies"),
    fx!("tls-protect", "tag-values"),
    fx!("tls-protect", "issuing-templates"),
    fx!("tls-protect", "request-approval-rules"),
    fx!("tls-protect", "revocation-approval-rules"),
    fx!("tls-protect", "auto-renewal"),
    fx!("tls-protect", "expiration-notifications"),
    fx!("tls-protect", "updates-config"),
    fx!("sdwan", "networkcontexts"),
    fx!("sdwan", "securityzones"),
    fx!("sdwan", "natzones"),
    fx!("sdwan", "natpolicypools"),
    fx!("sdwan", "natglobalprefixes"),
    fx!("sdwan", "natlocalprefixes"),
    fx!("sdwan", "networkpolicyglobalprefixes"),
    fx!("sdwan", "networkpolicylocalprefixes"),
    fx!("sdwan", "prioritypolicyglobalprefixes"),
    fx!("sdwan", "prioritypolicylocalprefixes"),
    fx!("sdwan", "ngfwsecuritypolicyglobalprefixes"),
    fx!("sdwan", "ngfwsecuritypolicylocalprefixes"),
    fx!("sdwan", "globalprefixfilters"),
    fx!("sdwan", "localprefixfilters"),
    fx!("sdwan", "ipfixcollectorcontexts"),
    fx!("sdwan", "ipfixfiltercontexts"),
    fx!("sdwan", "ipfixglobalprefixes"),
    fx!("sdwan", "ipfixlocalprefixes"),
    fx!("sdwan", "ipfixtemplates"),
    fx!("sdwan", "ipfixprofiles"),
    fx!("sdwan", "dnsserviceroles"),
    fx!("sdwan", "dnsserviceprofiles"),
    fx!("sdwan", "elementsystemlimitprofiles"),
    fx!("sdwan", "pathgroups"),
    fx!("sdwan", "wannetworks"),
    fx!("sdwan", "wanoverlays"),
    fx!("sdwan", "vrfcontexts"),
    fx!("sdwan", "vrfcontextprofiles"),
    fx!("sdwan", "probeconfigs"),
    fx!("sdwan", "probeprofiles"),
    fx!("sdwan", "waninterfacelabels"),
    fx!("sdwan", "perfmgmtthresholdprofiles"),
    fx!("sdwan", "natpolicysets"),
    fx!("sdwan", "networkpolicysets"),
    fx!("sdwan", "prioritypolicysets"),
    fx!("sdwan", "ngfwsecuritypolicysets"),
    fx!("sdwan", "perfmgmtpolicysets"),
    fx!("sdwan", "natpolicysetstacks"),
    fx!("sdwan", "networkpolicysetstacks"),
    fx!("sdwan", "prioritypolicysetstacks"),
    fx!("sdwan", "ngfwsecuritypolicysetstacks"),
    fx!("sdwan", "perfmgmtpolicysetstacks"),
    fx!("sdwan", "securityprofilegroups"),
    fx!("sdwan", "syslogserverprofiles"),
    fx!("sdwan", "ntp-templates"),
    fx!("sdwan", "apnprofiles"),
    fx!("sdwan", "deviceidprofiles"),
    fx!("sdwan", "ipsecprofiles"),
    fx!("sdwan", "tacacs-plus-profiles"),
    fx!("sdwan", "servicelabels"),
    fx!("sdwan", "multicastpeergroups"),
    fx!("sdwan", "securitypolicysets"),
    fx!("sdwan", "policysets"),
    fx!("sdwan", "sites"),
    fx!("sdwan", "serviceendpoints"),
    fx!("sdwan", "servicebindingmaps"),
    fx!("sdwan", "sites-service-binding"),
    fx!("sdwan", "useridagents"),
    fx!("sdwan", "appdefs"),
    fx!("sdwan", "appdefs-custom"),
    fx!("sdwan", "networkpolicyrules"),
    fx!("sdwan", "prioritypolicyrules"),
    fx!("sdwan", "natpolicyrules"),
    fx!("sdwan", "ngfwsecuritypolicyrules"),
    fx!("sdwan", "perfmgmtpolicyrules"),
    fx!("sdwan", "natpolicyset-order"),
    fx!("sdwan", "ngfwsecuritypolicyset-order"),
    fx!("sdwan", "perfmgmtpolicyset-order"),
    fx!("sdwan", "securitypolicyrules"),
    fx!("sdwan", "securitypolicyset-order"),
    fx!("sdwan", "policyrules"),
    fx!("sdwan", "eventcorrelationpolicysets"),
    fx!("sdwan", "eventcorrelationpolicyrules"),
    fx!("sdwan", "eventcorrelationpolicyset-order"),
    fx!("sdwan", "enterpriseprefixset"),
    fx!("sdwan", "site-waninterfaces"),
    fx!("sdwan", "site-lannetworks"),
    fx!("sdwan", "site-dhcpservers"),
    fx!("sdwan", "site-hubclusters"),
    fx!("sdwan", "site-spokeclusters"),
    fx!("sdwan", "site-securityzones"),
    fx!("sdwan", "site-natlocalprefixes"),
    fx!("sdwan", "site-networkpolicylocalprefixes"),
    fx!("sdwan", "site-prioritypolicylocalprefixes"),
    fx!("sdwan", "site-ngfwsecuritypolicylocalprefixes"),
    fx!("sdwan", "site-ipfixlocalprefixes"),
    fx!("sdwan", "site-prefixfilters"),
    fx!("sdwan", "site-multicastsourcesiteconfigs"),
    fx!("sdwan", "site-demsiteconfigs"),
    fx!("sdwan", "site-deviceidconfigs"),
    fx!("sdwan", "site-extensions"),
    fx!("sdwan", "site-pathprefixdistributionfilters"),
    fx!("sdwan", "site-pathprefixdistributionfilterassociation"),
    fx!("sdwan", "site-prefixdistributionspokelists"),
    fx!("sdwan", "site-prismaaccess-configs"),
    fx!("sdwan", "site-ciphers"),
];

/// The answers by id of the collections that take details
/// (`TenantCollection::detail`): one answer per collection, which
/// stands for the answer of every object that is read by id.
pub const DETAILS: &[(&str, &str, &str)] = &[
    (
        "posture",
        "checks",
        include_str!("../../tests/fixtures/api/posture-checks-detail.json"),
    ),
    (
        "adns",
        "custom-fqdns",
        include_str!("../../tests/fixtures/api/adns-custom-fqdns-detail.json"),
    ),
    (
        "airs-model-security",
        "supply-chain-security-groups",
        include_str!(
            "../../tests/fixtures/api/airs-model-security-supply-chain-security-groups-detail.json"
        ),
    ),
    (
        "airs-red-teaming",
        "adapters",
        include_str!("../../tests/fixtures/api/airs-red-teaming-adapters-detail.json"),
    ),
    (
        "airs-red-teaming",
        "targets",
        include_str!("../../tests/fixtures/api/airs-red-teaming-targets-detail.json"),
    ),
    (
        "browser",
        "sign-in-policy",
        include_str!("../../tests/fixtures/api/browser-sign-in-policy-detail.json"),
    ),
    (
        "browser",
        "security-policy",
        include_str!("../../tests/fixtures/api/browser-security-policy-detail.json"),
    ),
    (
        "browser",
        "access-and-data-policy",
        include_str!("../../tests/fixtures/api/browser-access-and-data-policy-detail.json"),
    ),
    (
        "browser",
        "customization-policy",
        include_str!("../../tests/fixtures/api/browser-customization-policy-detail.json"),
    ),
];

/// The answer by id of an object of `collection`, when the collection
/// takes details.
pub fn detail(api: &str, collection: &str) -> Option<&'static str> {
    DETAILS
        .iter()
        .find(|(a, c, _)| *a == api && *c == collection)
        .map(|(_, _, body)| *body)
}

/// The text a download of a tenant-level object gives, when `url` asks
/// for one (`TenantCollection::download`).
pub fn download_at(method: &crate::http::Method, url: &str) -> Option<&'static str> {
    let asks = super::TENANT_APIS.iter().any(|a| {
        a.collections.iter().any(|c| {
            c.detail.download.is_some_and(|(segment, _)| {
                url.starts_with(&format!("{}{}/", a.base_url, c.list_path))
                    && url.ends_with(&format!("/{segment}"))
            })
        })
    });
    (asks && *method == crate::http::Method::Get)
        .then_some("-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----\n")
}

/// The detail fixture for a read by id at `path` (without the host) of
/// an object of `api`, by the collection whose detail path it is below.
pub fn detail_at(api: &str, path: &str) -> Option<&'static str> {
    let found = super::api(api)?.collections.iter().find(|c| {
        let below = match c.detail.path {
            "" => c.list_path,
            path => path,
        };
        !c.detail.keys.is_empty()
            && path
                .strip_prefix(below)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    })?;
    detail(api, found.name)
}

#[test]
fn every_collection_that_takes_details_has_a_detail_fixture() {
    for api in &super::TENANT_APIS[2..] {
        for c in api.collections.iter().filter(|c| !c.detail.keys.is_empty()) {
            assert!(
                detail(api.name, c.name).is_some(),
                "{}/{}",
                api.name,
                c.name
            );
        }
    }
    for (api, collection, body) in DETAILS {
        let c = super::api(api).and_then(|a| a.collection(collection));
        assert!(
            c.is_some_and(|c| !c.detail.keys.is_empty()),
            "{api}/{collection}"
        );
        crate::json::parse(body).unwrap();
    }
}

pub fn body(api: &str, collection: &str) -> &'static str {
    PRODUCTS
        .iter()
        .find(|(a, c, _)| *a == api && *c == collection)
        .map(|(_, _, body)| *body)
        .unwrap_or_else(|| panic!("no fixture for {api}/{collection}"))
}

/// True when a snapshot holds a file for the collection (see
/// `TenantCollection::lookup`).
pub fn has_file(api: &str, collection: &str) -> bool {
    let c = super::api(api).and_then(|a| a.collection(collection));
    c.is_some_and(|c| !c.list.lookup)
}

/// What a parent of a `within` collection answers that holds nothing.
static EMPTY: (&str, &str, &str) = (
    "browser",
    "user-group-members",
    r#"{"pageInfo": {"hasNextPage": false}, "data": []}"#,
);

/// The fixtures as a pull asks for them: none for a collection that
/// uses the listing of another, and an empty answer for the second
/// user group.
pub fn listings() -> Vec<&'static (&'static str, &'static str, &'static str)> {
    let mut all = Vec::new();
    for fixture in PRODUCTS {
        let c = super::api(fixture.0)
            .unwrap()
            .collection(fixture.1)
            .unwrap();
        if c.list.reuse.is_none() {
            all.push(fixture);
        }
        if fixture.1 == EMPTY.1 {
            all.push(&EMPTY);
        }
    }
    all
}

/// Queues the fixture listings of one product API.
pub fn queue(t: &FakeTransport, api: &'static str) {
    for (a, _, body) in listings().into_iter().filter(|f| f.0 == api) {
        t.respond_api(a, 200, body);
    }
}

/// Queues the fixture listings of every product API.
pub fn queue_all(t: &FakeTransport) {
    for api in &super::TENANT_APIS[2..] {
        queue(t, api.name);
    }
}

#[test]
fn there_is_a_fixture_for_every_collection_of_the_product_apis_in_pull_order() {
    let pulled: Vec<(&str, &str)> = super::TENANT_APIS[2..]
        .iter()
        .flat_map(|a| a.collections.iter().map(move |c| (a.name, c.name)))
        .collect();
    let held: Vec<(&str, &str)> = PRODUCTS.iter().map(|(a, c, _)| (*a, *c)).collect();
    assert_eq!(pulled, held);
}

#[test]
fn review_an_archived_pattern_does_not_stop_the_export_or_come_back() {
    use crate::json::json;
    let c = crate::scope::DLP.collection("data-patterns").unwrap();
    let archived = json!({"id": "1001", "name": "p", "type": "custom", "status": "deleted",
            "detection_config": {}});
    let active = json!({"id": "1002", "name": "p", "type": "custom", "status": "active",
            "detection_config": {}});
    let got = c.current(vec![archived.clone(), active]);
    assert!(
        got.is_ok(),
        "a pattern re-created after a soft delete fails the export: {got:?}"
    );
    let kept = c.canonicalize(vec![archived]);
    assert!(
        kept.is_empty(),
        "an archived pattern is a snapshot object: {kept:?}"
    );
}
