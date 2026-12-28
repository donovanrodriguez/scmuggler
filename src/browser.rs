//! How the objects of Prisma Access Browser go from a listing into a
//! snapshot and from there into a request (`TenantCollection::from_listing`
//! and `to_request`). Everything here was seen live on 2026-12-27: a rule
//! that is read by id is the create request, but for the keys the server
//! assigns and the references, which are `{id, name}` in an answer and an
//! id in a request.

use crate::json::{self, Value};
use crate::scope::{IdRef, Kind};

/// The four application types a tenant can create.
pub const OWN_APPLICATIONS: &[&str] = &["custom", "private", "non-web", "localdesktopcustom"];

/// The path segment of an application's type.
pub const APPLICATION_KIND: Kind = Kind {
    key: "type",
    segments: &[
        ("custom", "custom"),
        ("private", "private"),
        ("non-web", "non-web"),
        ("localdesktopcustom", "localdesktopcustom"),
        ("catalog", "catalog"),
        ("localdesktopcatalog", "localdesktopcatalog"),
    ],
    sent: true,
};

/// The path segment of a policy item.
pub const POLICY_KIND: Kind = Kind {
    key: "type",
    segments: &[("Rule", "rules"), ("Section", "sections")],
    sent: false,
};

/// What a rule names. The people of a scope are named by their address.
pub const RULE_REFS: &[IdRef] = &[
    IdRef::id("scope.users", "users", "users"),
    IdRef::id("scope.users", "excludedUsers", "users"),
    IdRef::id("scope.users", "userGroups", "user-groups"),
    IdRef::id("scope.users", "excludedUserGroups", "user-groups"),
    IdRef::id("scope.deviceGroups", "deviceGroups", "device-groups"),
    IdRef::id(
        "applications.saas.specific",
        "applicationIds",
        "applications",
    ),
    IdRef::id(
        "applications.private.specific",
        "applicationIds",
        "applications",
    ),
    IdRef::id(
        "applications.nonWeb.specific",
        "applicationIds",
        "applications",
    ),
    IdRef::id(
        "applications.localDesktop.specific",
        "applicationIds",
        "applications",
    ),
    IdRef::id(
        "applications.applicationGroups.specific",
        "applicationGroupIds",
        "application-groups",
    ),
    IdRef::id("dlp", "profileId", "dlp:data-profiles"),
    IdRef::id("dataControls", "dlpProfileId", "dlp:data-profiles"),
];

fn at<'v>(v: &'v mut Value, path: &[&str]) -> Option<&'v mut Value> {
    path.iter().try_fold(v, |v, key| v.get_mut(key))
}

/// An application a tenant changed although it is the vendor's: it has a
/// tag or a classification of the tenant's.
pub fn is_changed_catalog(v: &Value) -> bool {
    let kind = v.get("type").and_then(Value::as_str).unwrap_or_default();
    let tagged = v
        .get("tags")
        .and_then(Value::as_array)
        .is_some_and(|tags| !tags.is_empty());
    let classed = v
        .get("classification")
        .and_then(Value::as_str)
        .is_some_and(|c| c != "Unclassified");
    matches!(kind, "catalog" | "localdesktopcatalog") && (tagged || classed)
}

/// A vendor's application without the tags and the classification of a
/// tenant.
pub fn catalog_reset(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(fields) = v.as_object_mut() {
        fields.insert("tags".to_string(), Value::Array(Vec::new()));
        let none = Value::from("Unclassified");
        fields.insert("classification".to_string(), none);
    }
    v
}

/// An application as a snapshot holds it: without the keys that are
/// `null`, and without the URL the server makes for a non-web one.
pub fn application_listed(v: &mut Value) {
    let Some(fields) = v.as_object_mut() else {
        return;
    };
    fields.retain(|_, value| !matches!(value, Value::Null));
    if fields.get("type").and_then(Value::as_str) == Some("non-web") {
        fields.remove("urls");
    }
}

/// The request takes a URL as an object, and the tags under another name.
pub fn application_request(v: &mut Value) {
    if let Some(urls) = v.get_mut("urls") {
        url_objects(urls);
    }
    if let Some(fields) = v.as_object_mut() {
        if let Some(tags) = fields.remove("tags") {
            fields.insert("tagIDs".to_string(), tags);
        }
    }
}

fn url_objects(urls: &mut Value) {
    if let Value::Array(urls) = urls {
        for url in urls.iter_mut().filter(|url| url.as_str().is_some()) {
            let mut object = json::Map::new();
            object.insert("url".to_string(), url.take());
            *url = Value::Object(object);
        }
    }
}

/// A policy item as a snapshot holds it: each `{id, name}` as its id, which
/// the references then turn into a name.
pub fn policy_listed(v: &mut Value) {
    for r in RULE_REFS {
        let path: Vec<&str> = r.path.split('.').collect();
        if let Some(Value::Array(members)) = at(v, &path).and_then(|h| h.get_mut(r.id_key)) {
            for member in members.iter_mut() {
                if let Some(id) = member.get_mut("id").map(Value::take) {
                    *member = id;
                }
            }
        }
    }
    for (holder, object, key) in [
        ("dlp", "profile", "profileId"),
        ("dataControls", "dlpProfile", "dlpProfileId"),
    ] {
        let Some(fields) = v.get_mut(holder).and_then(Value::as_object_mut) else {
            continue;
        };
        if let Some(mut profile) = fields.remove(object) {
            if let Some(id) = profile.get_mut("id").map(Value::take) {
                fields.insert(key.to_string(), id);
            }
        }
    }
}

/// The request takes the URLs of a rule as objects, and refuses two
/// controls in the form the API lists for them when they are off: the data
/// masking of a rule without a data profile, and the custom header of a
/// customization rule, which moved to the access and data policy.
pub fn policy_request(v: &mut Value) {
    if let Some(urls) = at(v, &["applications", "saas", "specific", "urls"]) {
        url_objects(urls);
    }
    for (holder, control, key, off) in [
        ("dataControls", "webpageDataMasking", "action", "disable"),
        ("controls", "customHttpHeader", "mode", "default"),
    ] {
        let Some(fields) = v.get_mut(holder).and_then(Value::as_object_mut) else {
            continue;
        };
        let is_off = fields
            .get(control)
            .and_then(|c| c.get(key)?.as_str())
            .is_some_and(|value| value == off);
        if is_off {
            fields.remove(control);
        }
    }
}

/// The order of a policy as one object: every rule and section by its id,
/// with the section a rule is in. The baseline rule is always last and is
/// left out, as the request allows.
pub fn policy_order(items: Vec<Value>) -> Result<Vec<Value>, String> {
    let positions = items
        .iter()
        .filter(|item| item.get("isBaseline") != Some(&Value::Bool(true)))
        .map(|item| {
            let mut place = json::Map::new();
            for key in ["type", "id"] {
                place.insert(
                    key.to_string(),
                    item.get(key).cloned().unwrap_or(Value::Null),
                );
            }
            if let Some(id) = item.get("section").and_then(|s| s.get("id")) {
                place.insert("sectionId".to_string(), id.clone());
            }
            Value::Object(place)
        })
        .collect();
    let mut order = json::Map::new();
    order.insert("name".to_string(), Value::from(crate::scope::SINGLE_NAME));
    order.insert("positions".to_string(), Value::Array(positions));
    Ok(vec![Value::Object(order)])
}

/// The body that adds a user to a group.
pub fn member_added(v: &mut Value) {
    member(v, "add");
}

/// The body that takes a user out of a group.
pub fn member_removed(id: &str) -> Value {
    let mut v = json::Map::new();
    v.insert("id".to_string(), Value::from(id));
    let mut v = Value::Object(v);
    member(&mut v, "remove");
    v
}

fn member(v: &mut Value, action: &str) {
    let mut user = json::Map::new();
    let id = v.get_mut("id").map(Value::take).unwrap_or(Value::Null);
    user.insert("userId".to_string(), id);
    user.insert("action".to_string(), Value::from(action));
    let mut body = json::Map::new();
    body.insert("users".to_string(), Value::Array(vec![Value::Object(user)]));
    *v = Value::Object(body);
}
