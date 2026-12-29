//! Review of the fixes of the second tenant-level review
//! (`48325fc`, `646c7fe`, `f52a9ce`): pins of what the registry says.

use super::*;

fn every() -> impl Iterator<Item = (&'static TenantApi, &'static TenantCollection)> {
    TENANT_APIS
        .iter()
        .flat_map(|api| api.collections.iter().map(move |c| (*api, c)))
}

fn found(api: &str, collection: &str) -> &'static TenantCollection {
    super::api(api).unwrap().collection(collection).unwrap()
}

/// Which requests name their object by its id, so that two objects of
/// one name and content get a request each: an id in the path, in the
/// query, or in the body, and for an update also an etag that is read by
/// id first.
#[test]
fn revrel_ok_a_request_by_id_is_told_from_one_by_name() {
    let checks = found("posture", "checks");
    assert!(checks.update_names_id() && checks.delete_names_id());
    // An id in the query.
    let attributes = found("iot", "custom-attributes");
    assert_eq!(
        attributes.request.delete_at,
        At::IdInQuery("customAttributeId")
    );
    assert!(attributes.delete_names_id());
    // A subnet is listed once per segment and written by its prefix.
    let subnets = found("iot", "subnets");
    assert!(!subnets.update_names_id() && !subnets.delete_names_id());
    // A role is addressed by its name.
    let roles = found("iam", "custom-roles");
    assert!(!roles.update_names_id() && !roles.delete_names_id());
    for (api, c) in every() {
        let read_first = c.request.etag.is_some() || c.request.body_etag.is_some();
        assert!(
            !read_first || c.update_names_id(),
            "{}/{} reads its object by id before an update",
            api.name,
            c.name
        );
        let uses =
            (c.allow.changes && c.update_names_id()) || (c.allow.deletes && c.delete_names_id());
        assert_eq!(c.uses_id(), uses, "{}/{}", api.name, c.name);
    }
}

/// A delete gets a note only with a text of its own, which one
/// collection has.
#[test]
fn revrel_ok_only_the_wildcards_have_a_note_for_a_delete() {
    let with: Vec<(&str, &str)> = every()
        .filter(|(_, c)| !c.notes.delete_effect.is_empty())
        .map(|(api, c)| (api.name, c.name))
        .collect();
    assert_eq!(with, [("ztna-connector", "wildcards")]);
    let wildcards = found("ztna-connector", "wildcards");
    assert_eq!(wildcards.notes.delete_effect, wildcards.notes.side_effect);
    // The text of a create that a delete must not repeat.
    let subnets = found("adns", "connection-source-subnets");
    assert!(subnets.notes.side_effect.contains("adds a subnet"));
    assert!(subnets.notes.delete_effect.is_empty());
}

/// The catalog of DNS categories is a lookup: no file, never written,
/// listed before the profiles that name it, and no path of it names an
/// action.
#[test]
fn revrel_ok_the_category_catalog_is_a_lookup_before_the_profiles() {
    let adns = super::api("adns").unwrap();
    let at = |name: &str| {
        adns.collections
            .iter()
            .position(|c| c.name == name)
            .unwrap()
    };
    assert!(at("categories") < at("profiles"));
    assert!(
        at("categories") > 0,
        "the first collection answers for the product"
    );
    let c = found("adns", "categories");
    assert!(c.list.lookup);
    assert!(!c.allow.creates && !c.allow.changes && !c.allow.deletes);
    assert!(c.list_path.starts_with(adns.prefix));
    let named = found("adns", "profiles")
        .refs
        .iter()
        .find(|r| r.to == "categories")
        .unwrap();
    assert_eq!(named.path, "category_overrides");
    assert!(!found("adns", "profiles")
        .links
        .id_keys
        .contains(&"category_id"));
}
