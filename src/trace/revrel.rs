//! Review of the fixes of 2026-12-29: the secret paths the registries mark
//! as listed as plain text (`Secrets::listed`, `SecretSpec::listed`).
//! Tests named `revrel_ok_*` are controls and mutation killers.
use super::*;
use crate::json::json;

/// The rule `secrets_to_hide` had before the registries said it.
fn listed_before(pattern: &str) -> bool {
    pattern.contains('@')
        || [".value", "url_format", "ddns_vendor_config"]
            .iter()
            .any(|end| pattern.ends_with(end))
}

/// Every secret path of every registry entry, with whether it is listed.
fn every_path() -> Vec<(String, &'static str, bool)> {
    let mut all = Vec::new();
    for c in crate::client::all_collections() {
        for p in c.secret.paths {
            all.push((c.name.to_string(), *p, c.secret.listed.contains(p)));
        }
    }
    for api in crate::scope::TENANT_APIS {
        for c in api.collections {
            for p in c.secret.paths {
                let name = format!("{}/{}", api.name, c.name);
                all.push((name, *p, c.secret.listed.contains(p)));
            }
        }
    }
    all
}

/// Every registry entry, path by path, against the rule of before: no
/// path whose short texts were hidden before is listed now, and the only
/// paths that lost the mark are the two variable values of AIRS red
/// teaming, which can hold a secret.
#[test]
fn revrel_ok_the_listed_paths_are_those_of_the_old_rule_but_two() {
    let mut lost = Vec::new();
    for (name, path, listed) in every_path() {
        match (listed_before(path), listed) {
            (false, true) => panic!("{name}: {path} hid a short text before and is listed now"),
            (true, false) => lost.push(format!("{name} {path}")),
            _ => {}
        }
    }
    assert_eq!(
        lost,
        [
            "airs-red-teaming/adapters variables.value",
            "airs-red-teaming/targets adapter_variable_overrides.value"
        ]
    );
}

/// What a trace hides for the URL of each registry entry: a path the
/// entry does not list is never taken as listed because another entry of
/// the same path or API lists a path of that text.
#[test]
fn revrel_ok_the_rules_of_a_url_list_no_path_its_entries_hide_at_any_length() {
    for c in crate::client::all_collections() {
        let rules = Rules::of(&format!("{}{}", crate::client::BASE_URL, c.path));
        for p in c.secret.paths {
            assert!(rules.secrets.contains(p), "{}: {p}", c.name);
        }
        for p in c.secret.listed {
            assert!(rules.listed.contains(p), "{}: {p}", c.name);
        }
        for p in rules.listed {
            assert!(listed_before(p), "{}: {p}", c.name);
        }
    }
    for api in crate::scope::TENANT_APIS {
        let rules = Rules::of(&format!("{}{}/x", api.base_url, api.prefix));
        let unlisted: Vec<&str> = api
            .collections
            .iter()
            .flat_map(|c| {
                let listed = c.secret.listed;
                c.secret.paths.iter().filter(move |p| !listed.contains(p))
            })
            .copied()
            .collect();
        for p in rules.listed {
            assert!(
                !unlisted.contains(p),
                "{}: {p} is listed for the API",
                api.name
            );
        }
        for c in api.collections {
            for p in c.secret.listed {
                assert!(rules.listed.contains(p), "{}/{}: {p}", api.name, c.name);
            }
        }
    }
    // A URL no entry knows gets every path, and every listed path.
    let unknown = Rules::of("https://example.invalid/x");
    assert!(unknown.secrets.contains(&"variables.value"));
    assert!(!unknown.listed.contains(&"variables.value"));
    assert!(unknown.listed.contains(&"format.*.headers.value"));
    assert!(unknown.listed.contains(&"type.*.url@url"));
}

/// A short text is hidden at a path that is not listed and kept at one
/// that is; from eight characters on both are hidden.
#[test]
fn revrel_ok_a_short_text_is_hidden_by_the_listed_mark_alone() {
    let http = crate::client::collection_named("http-server-profiles")
        .unwrap()
        .1;
    let sent = json!({"format": {"system": {"url_format": "/hook",
        "headers": [{"name": "A", "value": "no"}, {"name": "B", "value": "12345678"},
                    {"name": "C", "value": "1234567"}]}}});
    let mut got = crate::snapshot::secrets_to_hide(&sent, http.secret.paths, http.secret.listed);
    got.sort();
    assert_eq!(got, ["12345678"]);
    let mut got = crate::snapshot::secrets_to_hide(&sent, http.secret.paths, &[]);
    got.sort();
    assert_eq!(got, ["/hook", "1234567", "12345678", "no"]);
    // The mark of one path says nothing of another.
    let mut got =
        crate::snapshot::secrets_to_hide(&sent, http.secret.paths, &["format.*.url_format"]);
    got.sort();
    assert_eq!(got, ["1234567", "12345678", "no"]);
}

/// What the lost mark costs: a short value of a red teaming adapter
/// variable that is no secret (type `VAR`) is hidden wherever a refusal
/// holds that text. Pinned as it is; see the report.
#[test]
fn revrel_ok_a_short_plain_variable_of_an_adapter_is_hidden_in_a_refusal() {
    let adapters = crate::scope::TENANT_APIS
        .iter()
        .flat_map(|api| api.collections.iter())
        .find(|c| c.name == "adapters")
        .unwrap();
    let sent = json!({"name": "a", "variables": [{"key": "T", "type": "VAR", "value": "1"}]});
    let hidden =
        crate::snapshot::secrets_to_hide(&sent, adapters.secret.paths, adapters.secret.listed);
    assert_eq!(hidden, ["1"]);
    let text = crate::http::hide_values("row 1 of 12 is not accepted", &hidden);
    assert_eq!(text, "row <hidden> of <hidden>2 is not accepted");
}
