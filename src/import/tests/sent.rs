use super::*;

const STORED_A: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
const STORED_B: &str =
    "-AQ==CCCCCCCCCCCCCCCCCCCCCCCCCCC=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=";
const UNSEEN: &str = "whether the secret changed cannot be seen";
const LDAP_KEY: &str = "Shared/ldap-server-profiles/dir/bind_password";

fn ldap(base: &str, secret: &str) -> Value {
    json!({"id": (id(1)), "name": "dir", "folder": "Shared", "base": base,
           "bind_password": secret})
}

/// The plan for one object of `collection` in `Shared` between two
/// tenants: `theirs` in the target, `ours` in a snapshot of another
/// tenant whose file of missing secrets holds `values`.
fn pair(
    collection: &'static str,
    theirs: Value,
    ours: Value,
    missing: diff::MissingSecrets,
) -> Plan {
    let mut m = manifest("tsg-lab", &["Shared"]);
    m.secrets_kept = true;
    let (tenant, ids) = side_with("tenant:lab", m, vec![("Shared", collection, vec![theirs])]);
    let tenant = tenant
        .secrets_as(true)
        .with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
            foreign: true,
            ..Default::default()
        }));
    let mut kept = manifest("tsg-src", &["Shared"]);
    kept.secrets_kept = true;
    let wanted = side_with("snap", kept, vec![("Shared", collection, vec![ours])])
        .0
        .secrets_as(true)
        .with_missing_secrets(std::sync::Arc::new(missing));
    planned(&(tenant, ids), &wanted)
}

fn file(values: &[(&str, &str)]) -> diff::MissingSecrets {
    diff::MissingSecrets {
        values: values
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        foreign: true,
        records: true,
        ..Default::default()
    }
}

fn noted(plan: &Plan, text: &str) -> usize {
    plan.notes.iter().filter(|n| n.contains(text)).count()
}

/// An object that equals the tenant's but for a secret from the file is
/// seen by the planner whether or not anything else differs: it gets the
/// quiet note, where it got one only next to a field a write does not
/// send.
#[test]
fn an_object_whose_only_difference_is_a_secret_of_the_file_is_noted() {
    let plan = pair(
        "ldap-server-profiles",
        ldap("dc=x", STORED_B),
        ldap("dc=x", STORED_A),
        file(&[(LDAP_KEY, "hunter2hunter2")]),
    );
    assert_eq!(brief(&plan), Vec::<String>::new(), "{:#?}", plan.notes);
    assert_eq!(noted(&plan, UNSEEN), 1, "{:#?}", plan.notes);
    assert!(plan.quiet.keys().any(|n| n.contains(UNSEEN)));
    assert!(!render(&plan).contains("hunter2"));
    // Without a value in the file the two are the same, and nothing is
    // said.
    let plan = pair(
        "ldap-server-profiles",
        ldap("dc=x", STORED_B),
        ldap("dc=x", STORED_A),
        file(&[]),
    );
    assert_eq!(brief(&plan), Vec::<String>::new());
    assert_eq!(noted(&plan, UNSEEN), 0, "{:#?}", plan.notes);
}
