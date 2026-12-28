use crate::scope::*;

/// The `type` values of a browser application that a tenant can create;
/// every other application is shipped content.
const BROWSER_OWN_APPLICATIONS: &[&str] = browser::OWN_APPLICATIONS;

const BROWSER_USER_GROUPS: &str = "/seb-api/v1/user-groups";
const BROWSER_TAGS: &str = "/seb-api/v1/applications/tags";
const BROWSER_APP_GROUPS: &str = "/seb-api/v1/application-groups";
const BROWSER_DEVICE_GROUPS: &str = "/seb-api/v1/device-groups";

/// What a rule of a browser policy holds that can be or carry a secret
/// (item 28 review): the value of a custom HTTP header and of the extra
/// user agent component, by which a site tells the managed browser from any
/// other, and the free-form settings (the configuration of a forced
/// extension, the value of an enterprise browser policy, and the two
/// preference objects), which can carry a license key or a token. The
/// policies are never written, so hiding them loses nothing for an import.
const BROWSER_RULE_SECRETS: &[&str] = &[
    "controls.customHttpHeader.customHeaderValue",
    "dataControls.customHttpHeader.customHeaderValue",
    "controls.userAgent.additionalComponent",
    "dataControls.userAgent.additionalComponent",
    "controls.extensionForceInstall.extensions.customConfiguration",
    "controls.enterpriseBrowserPolicies.policies.value",
    "controls.customBrowserPreferences.preferences",
    "controls.customProfilePreferences.preferences",
];

/// Every field of a browser policy rule that the spec types as a URL or a
/// URL pattern. One with user info is hidden.
const BROWSER_RULE_URLS: &[&str] = &[
    "controls.dnsOverHttps.resolverUrl",
    "controls.extensionForceInstall.extensions.sourceUrl",
    "controls.managedShortcuts.shortcuts.url",
    "controls.sidebar.shortcuts.url",
    "controls.webAppForceList.webApps.url",
    "controls.webAppForceList.webApps.webAppIcon.iconUrl",
    "controls.onBrowserStartup.urlsToOpen",
    "controls.adminMessages.messages.externalLink",
    "controls.customTexts.overrides.link.url",
    "controls.internetExplorerCompatibilityMode.sites.url",
    "controls.automaticClientCertificateSelection.rules.urlPatterns",
    "access.enforceRedirect.url",
    "applications.saas.specific.urls",
    "access.customDialogText.externalLink.url",
    "access.enforceRedirectDialogText.externalLink.url",
    "access.openInPrismaBrowser.customDialogText.externalLink.url",
    "dataControls.clipboard.dataIn.customDialogText.externalLink.url",
    "dataControls.clipboard.dataOut.customDialogText.externalLink.url",
    "dataControls.fileProtection.fileDownload.customDialogText.externalLink.url",
    "dataControls.fileProtection.fileUpload.customDialogText.externalLink.url",
    "dataControls.genAIPrompt.customDialogText.externalLink.url",
    "dataControls.livePageScanning.customDialogText.externalLink.url",
    "dataControls.maliciousFileProtection.customDialogText.externalLink.url",
    "dataControls.print.customDialogText.externalLink.url",
    "dataControls.promptInjectionProtection.customDialogText.externalLink.url",
    "dataControls.readOnlyWebpage.customDialogText.externalLink.url",
    "dataControls.typingGuard.customDialogText.externalLink.url",
    "loginControls.formLogin.customDialogText.externalLink.url",
    "loginControls.idpLogin.customDialogText.externalLink.url",
    "loginControls.passkeyLogin.customDialogText.externalLink.url",
    "loginControls.socialLogin.customDialogText.externalLink.url",
];

/// The keys every browser policy keeps of a listed rule or section.
macro_rules! browser_policy_keys {
    ($($more:literal),*) => {
        &["name", "type", "description", "mode", "isBaseline", "scope", $($more),*]
    };
}

/// The keys a create or update of a rule sends; a section has only a name.
macro_rules! browser_policy_sends {
    ($($more:literal),*) => {
        &["name", "type", "description", "mode", "scope", $($more),*]
    };
}

const fn asset(key: &'static str, path: &'static str, what: &'static str) -> Asset {
    Asset {
        key,
        path,
        reply: key,
        what,
        headers: &[],
    }
}

/// The files a rule of a browser policy can name (lab tenant, 2026-12-27:
/// each upload answers 201 with the id under the key of the control, and
/// the same file gets a new id each time). The icon of a shortcut has no
/// upload request.
const BROWSER_ASSETS: &[Asset] = &[
    asset(
        "companyLogoId",
        "/seb-api/v1/assets/company-logo",
        "company logo (.png)",
    ),
    asset(
        "browserIconId",
        "/seb-api/v1/assets/browser-icon",
        "browser icon (.png)",
    ),
    asset(
        "backgroundImageId",
        "/seb-api/v1/assets/background-image",
        "background image (.png, .svg, .jpg)",
    ),
    asset("pacFileId", "/seb-api/v1/assets/pac-file", "PAC file"),
    asset(
        "webAppIconId",
        "/seb-api/v1/assets/web-app-icon",
        "web app icon (.png, .jpg, .gif)",
    ),
    // Uploaded in the console alone (spec); a shortcut needs none.
    asset("shortcutIconId", "", "shortcut icon"),
    Asset {
        key: "contentId",
        path: "/seb-api/v1/assets/eula",
        reply: "eulaId",
        what: "license text (.html)",
        headers: &[("x-prisma-browser-preview", "eula-upload")],
    },
];

/// One of the four policies of the browser: its rules and sections, and for
/// each rule the scope and the settings its answer by id holds (`detail`,
/// set per policy). What a rule names is `browser::RULE_REFS`; a bare id of
/// an object no listing holds (an uploaded image, an identity provider) is
/// under `id_keys`. The order is a collection of its own (`BROWSER_ORDER`).
/// The baseline rule of a policy is changed and never created or deleted.
const BROWSER_POLICY: TenantCollection = TenantCollection {
    key_also: &["type"],
    strip: &["id"],
    refs: browser::RULE_REFS,
    from_listing: Some(browser::policy_listed),
    to_request: Some(browser::policy_request),
    kind: Some(browser::POLICY_KIND),
    secret_urls: BROWSER_RULE_URLS,
    id_keys: &[
        "authProfileId",
        "scanConfigurationId",
        "allowedApplicationIds",
        "backgroundImageId",
        "browserIconId",
        "companyLogoId",
        "contentId",
        "idpAppsProviderId",
        "shortcutIconId",
        "pacFileId",
        "webAppIconId",
    ],
    assets: BROWSER_ASSETS,
    detail_when: Some(("type", "Rule")),
    standing: Some("isBaseline"),
    update_nulls: &["description"],
    whole_since: WHOLE_72,
    update_verb: Verb::Patch,
    noun: "policy rule or section",
    ..UNDER_DATA
};

/// The order of the rules and sections of a policy, and the section each
/// rule is in. The request must hold every rule and section but the
/// baseline (seen live), so it is sent after the deletes.
const BROWSER_ORDER: TenantCollection = TenantCollection {
    gather: Some(browser::policy_order),
    keep: Some(&["name", "positions"]),
    sends: Some(&["positions"]),
    update_at: At::Path,
    after_deletes: true,
    creates: false,
    deletes: false,
    reason: "a policy has one order, which is only changed",
    noun: "policy order",
    ..UNDER_DATA
};

/// Prisma Access Browser (`prisma-browser/PrismaAccess-Browser-Management-
/// latest.yaml`). The lab tenant answered HTTP 403. A listing reads the
/// draft configuration (the spec's default `configurationVersion`), and a
/// write changes that draft; `configuration-management/draft/publish`
/// puts it into effect, and scmuggler never calls it.
pub static BROWSER: TenantApi = TenantApi {
    name: "browser",
    title: "Prisma Access Browser",
    base_url: "https://api.sase.paloaltonetworks.com",
    prefix: "/seb-api/v1",
    absent_when: OPTIONAL,
    unseen: false,
    asked_once: true,
    licensed_by: &["seb"],
    refusal_hint: "The guide of this API says that only the roles Super User and View-Only \
                   Administrator work for it, and that a service account without one of them \
                   gets HTTP 403 for every call.",
    region_header: None,
    session_path: None,
    paging: Paging::Cursor,
    // The most the API gives in one page (seen live: `limit=1001` is
    // answered with 1,000 items). The application listing holds the
    // vendor's catalog, tens of thousands of entries.
    page_size: 1000,
    effect: Effect::Candidate,
    collections: &[
        TenantCollection {
            name: "user-groups",
            list_path: BROWSER_USER_GROUPS,
            strip: &["id", "lastUpdated", "createdAt"],
            // A group of the identity provider is not made here.
            locked: &[Lock::Other("provider", &["local"]), Lock::Empty("provider")],
            keep: Some(&["name", "provider"]),
            sends: Some(&["name"]),
            create_path: BROWSER_USER_GROUPS,
            delete_path: BROWSER_USER_GROUPS,
            changes: false,
            reason: "a group is only its name; its members are in user-group-members",
            noun: "user group",
            ..UNDER_DATA
        },
        // The people a rule or a group names. Only their addresses are
        // used, to find the same person in the target tenant.
        TenantCollection {
            name: "users",
            list_path: "/seb-api/v1/users",
            name_key: "email",
            keep: Some(&["email"]),
            lookup: true,
            creates: false,
            changes: false,
            deletes: false,
            reason: "people come from the identity provider",
            noun: "user",
            ..UNDER_DATA
        },
        // The members of a group, one per user and by address. An update
        // of the group adds or removes one.
        TenantCollection {
            name: "user-group-members",
            list_path: "/seb-api/v1/user-groups/{parent}/members",
            // The spec marks this listing as a preview that needs this.
            headers: &[("x-prisma-browser-preview", "user-group-members")],
            name_key: "email",
            keep: Some(&["group", "email"]),
            sends: Some(&["email"]),
            refs: &[IdRef {
                path: "",
                to: "users",
                name_key: "email",
                id_key: "id",
                revision_key: None,
                form: RefForm::SendId,
                or: &[],
            }],
            within: Some(Within {
                parent: "user-groups",
                key: "group",
            }),
            key_also: &["group"],
            names: &[("group", "user-groups")],
            to_request: Some(browser::member_added),
            create_verb: Verb::Put,
            create_path: "/seb-api/v1/user-groups/{parent}",
            delete_path: "/seb-api/v1/user-groups/{parent}",
            delete_put: Some(browser::member_removed),
            create_reply: Reply::Ignored,
            changes: false,
            reason: "a member is only its address",
            noun: "group member",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "tags",
            list_path: BROWSER_TAGS,
            // The spec marks the tag requests as a preview that needs this.
            headers: &[("x-prisma-browser-preview", "application-tags")],
            strip: &["id"],
            keep: Some(&["name"]),
            sends: Some(&["name"]),
            create_path: BROWSER_TAGS,
            delete_path: BROWSER_TAGS,
            changes: false,
            reason: "an application tag is only its name, and scmuggler does not send the \
                     rename request",
            no_rename: "a tag under another name is a delete and a create, which takes the \
                        tag off the applications that carry it",
            noun: "application tag",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "applications",
            list_path: "/seb-api/v1/applications",
            strip: &["id", "metadata", "iconId"],
            flatten: &[("tags", "id")],
            refs: &[IdRef::id("", "tags", "tags")],
            from_listing: Some(browser::application_listed),
            to_request: Some(browser::application_request),
            update_nulls: &["category", "description", "domainSuffix"],
            kind: Some(browser::APPLICATION_KIND),
            whole_since: WHOLE_72,
            keep: Some(&[
                "name",
                "description",
                "type",
                "category",
                "classification",
                "tags",
                "urls",
                "primaryUrl",
                "routeToPrisma",
                "domainSuffix",
                "cidrs",
                "address",
                "protocol",
                "port",
                "rdsGatewayHostname",
                "bypassRdsGatewayForLocalAddresses",
                "catalog_name",
                "tenant_condition_key",
                "executables",
            ]),
            // The catalog is the vendor's directory of applications, which
            // changes on its own: an entry keeps only what a tenant sets on
            // it and what a group needs to name it.
            keep_by: Some(KeepBy {
                key: "type",
                values: &["catalog", "localdesktopcatalog"],
                keep: &["name", "type", "classification", "tags"],
            }),
            // The catalog types are the vendor's, read-only per the spec,
            // which names the four types a tenant can create. Any other
            // type is shipped content: it is never written and a snapshot
            // without predefined content leaves it out (75,909 of 75,915
            // applications on one tenant).
            locked: &[
                Lock::Other("type", BROWSER_OWN_APPLICATIONS),
                Lock::Empty("type"),
            ],
            // Two catalog entries can have one name (26 names on that
            // tenant); they differ in their catalog and are kept as copies.
            same_name_twice: true,
            // A URL can carry user info, as the URL of a resolver EDL can.
            secret_urls: &["urls", "primaryUrl", "address"],
            sends: Some(&[
                "name",
                "description",
                "type",
                "category",
                "classification",
                "tags",
                "urls",
                "primaryUrl",
                "routeToPrisma",
                "domainSuffix",
                "cidrs",
                "address",
                "protocol",
                "port",
                "rdsGatewayHostname",
                "bypassRdsGatewayForLocalAddresses",
                "executables",
            ]),
            update_fixed: &["type"],
            create_path: "/seb-api/v1/applications/type/{kind}",
            update_path: "/seb-api/v1/applications/type/{kind}",
            delete_path: "/seb-api/v1/applications",
            update_verb: Verb::Patch,
            noun: "application",
            ..UNDER_DATA
        },
        // What a tenant set on an application of the vendor's catalog.
        TenantCollection {
            name: "catalog-applications",
            list_path: "/seb-api/v1/applications",
            reuse: Some("applications"),
            reset: Some(browser::catalog_reset),
            view_of: Some("applications"),
            only: Some(browser::is_changed_catalog),
            strip: &["id"],
            flatten: &[("tags", "id")],
            refs: &[IdRef::id("", "tags", "tags")],
            keep: Some(&["name", "type", "classification", "tags"]),
            sends: Some(&["type", "classification", "tags"]),
            to_request: Some(browser::application_request),
            kind: Some(browser::APPLICATION_KIND),
            same_name_twice: true,
            update_path: "/seb-api/v1/applications/type/{kind}",
            update_verb: Verb::Patch,
            creates: false,
            deletes: false,
            reason: "the application belongs to the vendor's catalog",
            noun: "catalog application",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "application-groups",
            list_path: BROWSER_APP_GROUPS,
            strip: &["id", "metadata"],
            // A listing gives `{id, name, type}` per application and a
            // request takes the ids.
            flatten: &[("applications", "id")],
            refs: &[IdRef::id("", "applications", "applications")],
            keep: Some(&["name", "description", "applications"]),
            sends: Some(&["name", "description", "applications"]),
            create_path: BROWSER_APP_GROUPS,
            update_path: BROWSER_APP_GROUPS,
            delete_path: BROWSER_APP_GROUPS,
            update_verb: Verb::Patch,
            // The product ships two groups it manages itself, of catalog
            // applications, whose membership cannot be edited (guide). No
            // field marks them, so this rule stands in for one.
            member_lock: Some(MemberLock {
                key: "applications",
                of: "applications",
                field: "type",
                open: BROWSER_OWN_APPLICATIONS,
                why: "every application it holds is of the browser's catalog, as in the two \
                      groups the product manages itself, which no field tells apart from a \
                      group someone made, so scmuggler never writes such a group",
            }),
            noun: "application group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "device-groups",
            list_path: BROWSER_DEVICE_GROUPS,
            strip: &[
                "id",
                "devices",
                "createdBy",
                "updatedBy",
                "createdAt",
                "updatedAt",
            ],
            // The serial numbers of devices are no config to copy.
            secrets: &[
                "attributes.serialNumber.serials",
                "attributes.mobileDeviceManagement.systems.configurationValue",
            ],
            never_kept: &["attributes.serialNumber.serials"],
            keep: Some(&["name", "platform", "attributes"]),
            sends: Some(&["name", "platform", "attributes"]),
            create_path: BROWSER_DEVICE_GROUPS,
            update_path: BROWSER_DEVICE_GROUPS,
            delete_path: BROWSER_DEVICE_GROUPS,
            noun: "device group",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "cloud-storage",
            list_path: "/seb-api/v1/integrations/cloud-storage",
            list_key: "providers",
            paging: Some(Paging::Single {
                size: None,
                count: None,
            }),
            name_key: "displayName",
            strip: &["id", "status"],
            keep: Some(&["displayName", "type", "microsoft", "google"]),
            // No answer holds the secret, so it comes from the file of missing
            // secrets; nothing else of the two objects is kept.
            keep_in: &[
                ("microsoft", &["tenantId", "clientId", "clientSecret"]),
                ("google", &["emailAddress", "serviceAccountKey"]),
            ],
            secrets: &["microsoft.clientSecret", "google.serviceAccountKey"],
            whole_since: WHOLE_72,
            unlisted_secrets: &["microsoft.clientSecret", "google.serviceAccountKey"],
            sends: Some(&["displayName", "type", "microsoft", "google"]),
            update_sends: Some(&["microsoft", "google"]),
            create_path: "/seb-api/v1/integrations/cloud-storage",
            update_path: "/seb-api/v1/integrations/cloud-storage",
            delete_path: "/seb-api/v1/integrations/cloud-storage",
            noun: "cloud storage integration",
            ..UNDER_DATA
        },
        TenantCollection {
            name: "sign-in-policy",
            list_path: "/seb-api/v1/policy/sign-in",
            keep: Some(browser_policy_keys!("action")),
            detail: &["scope", "action"],
            detail_path: "/seb-api/v1/policy/sign-in/rules",
            sends: Some(browser_policy_sends!("action")),
            create_path: "/seb-api/v1/policy/sign-in/{kind}",
            update_path: "/seb-api/v1/policy/sign-in/{kind}",
            delete_path: "/seb-api/v1/policy/sign-in/{kind}",
            ..BROWSER_POLICY
        },
        TenantCollection {
            name: "sign-in-policy-order",
            list_path: "/seb-api/v1/policy/sign-in",
            reuse: Some("sign-in-policy"),
            refs: &[
                IdRef::id("positions", "id", "sign-in-policy"),
                IdRef::id("positions", "sectionId", "sign-in-policy"),
            ],
            update_path: "/seb-api/v1/policy/sign-in/positions",
            ..BROWSER_ORDER
        },
        TenantCollection {
            name: "security-policy",
            list_path: "/seb-api/v1/policy/security",
            keep: Some(browser_policy_keys!("controls")),
            detail: &["scope", "controls"],
            detail_path: "/seb-api/v1/policy/security/rules",
            sends: Some(browser_policy_sends!("controls")),
            create_path: "/seb-api/v1/policy/security/{kind}",
            update_path: "/seb-api/v1/policy/security/{kind}",
            delete_path: "/seb-api/v1/policy/security/{kind}",
            ..BROWSER_POLICY
        },
        TenantCollection {
            name: "security-policy-order",
            list_path: "/seb-api/v1/policy/security",
            reuse: Some("security-policy"),
            refs: &[
                IdRef::id("positions", "id", "security-policy"),
                IdRef::id("positions", "sectionId", "security-policy"),
            ],
            update_path: "/seb-api/v1/policy/security/positions",
            ..BROWSER_ORDER
        },
        TenantCollection {
            name: "access-and-data-policy",
            list_path: "/seb-api/v1/policy/access-and-data",
            keep: Some(browser_policy_keys!(
                "access",
                "applications",
                "authenticationState",
                "dataControls",
                "dlp",
                "loginControls",
                "tracking"
            )),
            detail: &[
                "scope",
                "access",
                "applications",
                "authenticationState",
                "dataControls",
                "dlp",
                "loginControls",
                "tracking",
            ],
            detail_path: "/seb-api/v1/policy/access-and-data/rules",
            sends: Some(browser_policy_sends!(
                "access",
                "applications",
                "authenticationState",
                "dataControls",
                "dlp",
                "loginControls",
                "tracking"
            )),
            create_path: "/seb-api/v1/policy/access-and-data/{kind}",
            update_path: "/seb-api/v1/policy/access-and-data/{kind}",
            delete_path: "/seb-api/v1/policy/access-and-data/{kind}",
            secrets: BROWSER_RULE_SECRETS,
            ..BROWSER_POLICY
        },
        TenantCollection {
            name: "access-and-data-policy-order",
            list_path: "/seb-api/v1/policy/access-and-data",
            reuse: Some("access-and-data-policy"),
            refs: &[
                IdRef::id("positions", "id", "access-and-data-policy"),
                IdRef::id("positions", "sectionId", "access-and-data-policy"),
            ],
            update_path: "/seb-api/v1/policy/access-and-data/positions",
            ..BROWSER_ORDER
        },
        TenantCollection {
            name: "customization-policy",
            list_path: "/seb-api/v1/policy/customization",
            keep: Some(browser_policy_keys!("controls")),
            detail: &["scope", "controls"],
            detail_path: "/seb-api/v1/policy/customization/rules",
            sends: Some(browser_policy_sends!("controls")),
            create_path: "/seb-api/v1/policy/customization/{kind}",
            update_path: "/seb-api/v1/policy/customization/{kind}",
            delete_path: "/seb-api/v1/policy/customization/{kind}",
            secrets: BROWSER_RULE_SECRETS,
            ..BROWSER_POLICY
        },
        TenantCollection {
            name: "customization-policy-order",
            list_path: "/seb-api/v1/policy/customization",
            reuse: Some("customization-policy"),
            refs: &[
                IdRef::id("positions", "id", "customization-policy"),
                IdRef::id("positions", "sectionId", "customization-policy"),
            ],
            update_path: "/seb-api/v1/policy/customization/positions",
            ..BROWSER_ORDER
        },
    ],
};
