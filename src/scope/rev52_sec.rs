use super::*;
use crate::json::{self, Value};

const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

/// An object that holds `leaf` at the dotted `path`.
fn at(path: &str, leaf: Value) -> Value {
    path.rsplit('.').fold(leaf, |inner, key| {
        let mut map = json::Map::new();
        map.insert(key.to_string(), inner);
        Value::Object(map)
    })
}

/// Item 52 keeps and sends stored secrets for folder collections only;
/// tenant-level secrets are "not built" and must stay hidden. But
/// `TenantCollection::has_secret` calls `snapshot::has_secret_field`,
/// which no longer counts a value in the stored form. Tenant-level files
/// are not hidden on read (`diff::Snapshot::tenant_have`), and no
/// `may_send` gate or manifest key covers a tenant-level write, so a
/// `-AQ==` text at a tenant-level secret path of any snapshot (with or
/// without `secrets: kept`) passes the secret check of the planner
/// (`plan_tenant_api`) and of the client (`tenant_body`). Today only
/// `canonical_one` in the planner still puts the placeholder into the
/// body, which the client then refuses in the middle of an apply.
#[test]
fn rev52_sec_a_stored_form_at_a_tenant_level_secret_path_is_still_a_secret() {
    let mut passed = Vec::new();
    let mut checked = 0;
    for api in TENANT_APIS {
        for c in api.collections {
            for path in c.secret.paths.iter().filter(|p| !p.contains(['*', '@'])) {
                // The control: a typed text there is a secret.
                if !c.has_secret(&at(path, Value::from("typed by hand"))) {
                    continue;
                }
                checked += 1;
                if !c.has_secret(&at(path, Value::from(STORED))) {
                    passed.push(format!("{}/{} {path}", api.name, c.name));
                }
            }
        }
    }
    assert!(checked > 10, "{checked}");
    assert!(
        passed.is_empty(),
        "a stored-form text at these tenant-level secret paths is no secret any more, so a \
             write would carry it ({} of {checked}): {passed:?}",
        passed.len()
    );
}
