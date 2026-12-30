//! Final review of the fix pass before 1.0.0-rc1 (`f52a9ce..feb32cf`):
//! mutant killers for the secrets of the file and the hosts of a
//! tenant-level note. All controls (`revfin_ok_*`).
use super::*;

fn ldap(n: u32, name: &str, base: &str, secret: &str) -> Value {
    json!({"id": (id(n)), "name": name, "folder": "Shared", "base": base,
           "bind_password": secret})
}

/// A secret counts as carried only when the file gave the value of that
/// very place. Two profiles of the tenant keep their passwords to
/// themselves and differ from the snapshot's in another field. The
/// snapshot's `dir` gets its password from the file, and `other` holds a
/// text in the plain form that no file gave: only `dir` is updated.
#[test]
fn revfin_ok_a_value_of_the_file_for_one_object_does_not_carry_the_secret_of_another() {
    let mut m = manifest("tsg-lab", &["Shared"]);
    m.secrets_kept = true;
    let theirs = vec![
        ldap(1, "dir", "dc=old", "********"),
        ldap(2, "other", "dc=old", "********"),
    ];
    let (tenant, ids) = side_with(
        "tenant:lab",
        m,
        vec![("Shared", "ldap-server-profiles", theirs)],
    );
    let tenant = tenant.secrets_as(true);
    let mut kept = manifest("tsg-lab", &["Shared"]);
    kept.secrets_kept = true;
    let typed = snapshot::plain("typed-into-the-snapshot");
    let ours = vec![
        ldap(1, "dir", "dc=new", "********"),
        ldap(2, "other", "dc=new", &typed),
    ];
    let wanted = side_with("snap", kept, vec![("Shared", "ldap-server-profiles", ours)])
        .0
        .secrets_as(true);
    let place = "Shared/ldap-server-profiles/dir/bind_password";
    let wanted = wanted.with_missing_secrets(std::sync::Arc::new(diff::MissingSecrets {
        values: [(place.to_string(), "from-the-file".to_string())].into(),
        records: true,
        ..Default::default()
    }));
    let plan = planned(&(tenant, ids), &wanted);
    assert_eq!(
        brief(&plan),
        ["update Shared/ldap-server-profiles/dir"],
        "{:#?}",
        plan.notes
    );
}

/// The hosts of a tenant-level note: the host, and for a
/// URL whose host is in doubt the text that says so, never a part of the
/// URL.
#[test]
fn revfin_ok_a_tenant_level_url_without_a_sure_host_is_named_as_such() {
    let api = scope::api("log-forwarding").unwrap();
    let c = api.collection("https-profiles").unwrap();
    let hosts = |url: &str| {
        let v = json!({"destination": {"uri": (snapshot::plain(url))}});
        let found = crate::import::tenant_text::hosts_at(c, &v);
        found.into_iter().collect::<Vec<String>>()
    };
    assert_eq!(
        hosts("https://u53r:pw0rd@logs.example/in"),
        ["logs.example"]
    );
    assert_eq!(
        hosts("https://u53r:pw/9@logs.example/in"),
        [crate::import::tenant_text::NO_HOST]
    );
    assert_eq!(
        hosts("https://logs.evil.example\\@logs.example/in"),
        [crate::import::tenant_text::NO_HOST]
    );
    assert!(crate::import::tenant_text::NO_HOST.contains(' '));
}
