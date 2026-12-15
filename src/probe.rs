//! Probe: one small read-only GET per endpoint, reporting status, response
//! structure, and field names with their types. Config values are not printed.
//! The exceptions are pagination numbers, the names of `container` and `cloud`
//! folders (device entries are only counted, since their names are serial
//! numbers), and error lines, which include the server's error text and can
//! echo request values such as the folder name. Review error lines before
//! sharing the output.

use crate::client::{ClientError, ScmClient, EXPORT_PATHS, FOLDERS_PATH};
use crate::config::Config;
use crate::error::{bail, Result};
use crate::folders;
use crate::http;
use crate::json::Value;
use crate::text::printable;
use std::io::Write;

pub fn run(cfg: &Config, tenant_name: &str, folder: &str) -> Result<()> {
    let tenant = cfg.tenant(tenant_name)?;
    let mut client = ScmClient::for_tenant(tenant)?;
    probe(&mut client, folder, &mut std::io::stdout().lock())
}

/// Prints a report for every endpoint, then fails if any endpoint failed so
/// scripts can tell a broken probe from a good one.
pub fn probe(client: &mut ScmClient, folder: &str, out: &mut dyn Write) -> Result<()> {
    let info = client.authenticate()?;
    writeln!(out, "token: ok, valid for {}s", info.lifetime.as_secs())?;

    let mut endpoints = 0;
    let mut failed = 0;
    let mut tally = |ok: bool| {
        endpoints += 1;
        if !ok {
            failed += 1;
        }
    };

    let q = [("limit", "200")];
    tally(report(
        out,
        "folders",
        FOLDERS_PATH,
        &q,
        client.get_json(FOLDERS_PATH, &q),
        true,
    )?);

    // Some collections know `Shared` only by its listed name.
    let listed = (folder == folders::SHARED).then_some(folders::SHARED_LISTED_AS);
    for c in EXPORT_PATHS {
        let mut q = vec![("folder", c.folder_query(folder, listed))];
        q.extend_from_slice(c.query);
        q.extend([("limit", "1"), ("offset", "0")]);
        tally(report(
            out,
            c.name,
            c.path,
            &q,
            client.get_json(c.path, &q),
            false,
        )?);
    }

    if failed > 0 {
        bail!("probe: {failed} of {endpoints} endpoints failed");
    }
    Ok(())
}

/// Writes one endpoint's report and returns whether the request succeeded.
fn report(
    out: &mut dyn Write,
    label: &str,
    path: &str,
    query: &[(&str, &str)],
    result: Result<Value, ClientError>,
    list_names: bool,
) -> std::io::Result<bool> {
    writeln!(out, "\n{label}\n  GET {path}?{}", http::encode_pairs(query))?;
    let body = match result {
        Ok(v) => v,
        Err(e) => {
            writeln!(out, "  error: {e}")?;
            return Ok(false);
        }
    };
    writeln!(out, "  top-level: {}", describe_top(&body))?;
    let items = body.get("data").and_then(Value::as_array);
    match items.and_then(|a| a.first()) {
        Some(first) => writeln!(out, "  item fields: {}", describe_fields(first))?,
        None => writeln!(out, "  item fields: (no items returned)")?,
    }
    if list_names {
        writeln!(out, "  item shapes by type:")?;
        let mut shapes: std::collections::BTreeMap<(String, String), usize> = Default::default();
        for item in items.into_iter().flatten() {
            let ty = item.get("type").and_then(Value::as_str).unwrap_or("(none)");
            *shapes
                .entry((printable(ty), describe_fields(item)))
                .or_default() += 1;
        }
        for ((ty, fields), n) in &shapes {
            writeln!(out, "  {n}x {ty}: {fields}")?;
        }
        let (named, other): (Vec<&Value>, Vec<&Value>) = items
            .into_iter()
            .flatten()
            .partition(|v| folders::is_config_folder(v));
        let names: Vec<&str> = named
            .iter()
            .filter_map(|v| v.get("name").and_then(Value::as_str))
            .collect();
        writeln!(out, "  names: {}", printable(&names.join(", ")))?;
        let roots: Vec<&str> = named
            .iter()
            .filter(|v| v.get("parent").and_then(Value::as_str) == Some(""))
            .filter_map(|v| v.get("name").and_then(Value::as_str))
            .collect();
        writeln!(
            out,
            "  roots (parent \"\"): {}",
            printable(&roots.join(", "))
        )?;
        if !other.is_empty() {
            writeln!(
                out,
                "  {} other entries not named (devices and other entries that are no config folder; a device is named by its serial number)",
                other.len()
            )?;
        }
    }
    Ok(true)
}

/// Top-level keys of a list response. Pagination numbers are shown with their
/// values; arrays with their length; everything else by type only.
pub fn describe_top(v: &Value) -> String {
    let Some(obj) = v.as_object() else {
        return format!("(not an object: {})", type_name(v));
    };
    obj.iter()
        .map(|(k, v)| (printable(k), v))
        .map(|(k, v)| match v {
            Value::Number(n) if matches!(k.as_str(), "limit" | "offset" | "total") => {
                format!("{k}={n}")
            }
            Value::Array(a) => format!("{k}: array of {}", a.len()),
            _ => format!("{k}: {}", type_name(v)),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn describe_fields(v: &Value) -> String {
    match v.as_object() {
        Some(obj) => obj
            .iter()
            .map(|(k, v)| format!("{}: {}", printable(k), type_name(v)))
            .collect::<Vec<_>>()
            .join(", "),
        None => type_name(v),
    }
}

/// Describes a value's type without revealing it. Nested objects list their
/// keys and types recursively; arrays describe their first element.
pub fn type_name(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(_) => "bool".into(),
        Value::Number(_) => "number".into(),
        Value::String(_) => "string".into(),
        Value::Array(a) => match a.first() {
            Some(first) => format!("[{}]", type_name(first)),
            None => "[]".into(),
        },
        Value::Object(_) => format!("{{{}}}", describe_fields(v)),
    }
}

/// The shape of a value without any of its content: the type of a scalar,
/// the keys of an object each with the shape of its value, and for an array
/// its length and the shape of its first member (`[3: string]`). `--trace`
/// writes bodies this way.
pub fn shape(v: &Value) -> String {
    match v {
        Value::Array(members) => match members.first() {
            Some(first) => format!("[{}: {}]", members.len(), shape(first)),
            None => "[]".into(),
        },
        Value::Object(fields) => {
            let inner: Vec<String> = fields
                .iter()
                .map(|(key, value)| format!("{}: {}", printable(key), shape(value)))
                .collect();
            format!("{{{}}}", inner.join(", "))
        }
        scalar => type_name(scalar),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;
    use crate::json::json;

    #[test]
    fn type_name_hides_values() {
        let v = json!({
            "name": "web-01",
            "ip_netmask": "10.0.0.1/32",
            "tag": ["prod"],
            "members": [],
            "count": 3,
            "disabled": false,
            "meta": {"owner": "alice", "ids": [1]},
            "gone": null
        });
        let s = describe_fields(&v);
        assert_eq!(
            s,
            "count: number, disabled: bool, gone: null, ip_netmask: string, members: [], \
             meta: {ids: [number], owner: string}, name: string, tag: [string]"
        );
        for secret in ["web-01", "10.0.0.1", "prod", "alice"] {
            assert!(!s.contains(secret), "leaked {secret}");
        }
    }

    #[test]
    fn describe_top_shows_pagination_values_and_array_lengths() {
        let v = json!({"data": [{}, {}], "limit": 1, "offset": 0, "total": 345});
        assert_eq!(
            describe_top(&v),
            "data: array of 2, limit=1, offset=0, total=345"
        );
    }

    #[test]
    fn describe_top_handles_non_objects() {
        assert_eq!(describe_top(&json!([1])), "(not an object: [number])");
    }

    fn page(item: Value) -> String {
        json!({"data": [item], "limit": 1, "offset": 0, "total": 7}).to_string()
    }

    #[test]
    fn probe_reports_every_endpoint_and_keeps_going_after_errors() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, &folders_body());
        t.respond(
            200,
            &page(json!({"name": "web-01", "ip_netmask": "10.0.0.1/32"})),
        );
        t.respond(404, "no such path");
        for _ in 2..EXPORT_PATHS.len() {
            t.respond(200, &page(json!({"name": "x"})));
        }

        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let mut out = Vec::new();
        let err = probe(&mut client, "Shared", &mut out).unwrap_err();
        let out = String::from_utf8(out).unwrap();
        let total = 1 + EXPORT_PATHS.len();
        assert_eq!(
            err.to_string(),
            format!("probe: 1 of {total} endpoints failed")
        );

        assert!(out.contains("token: ok, valid for 900s"), "{out}");
        assert!(out.contains("names: All, Shared"), "{out}");
        assert!(
            out.contains("item fields: ip_netmask: string, name: string"),
            "{out}"
        );
        assert!(
            out.contains("error: GET /config/objects/v1/address-groups: HTTP 404"),
            "{out}"
        );
        assert!(
            out.contains("security-rules?folder=Shared&position=pre&limit=1&offset=0"),
            "{out}"
        );
        assert!(out.contains("\nsecurity-rules-post\n"), "{out}");
        assert!(!out.contains("10.0.0.1"), "{out}");

        let urls: Vec<String> = t.requests().iter().map(|r| r.url.clone()).collect();
        assert_eq!(urls.len(), 1 + 1 + EXPORT_PATHS.len());
        assert!(urls[1].ends_with("/config/setup/v1/folders?limit=200"));
        let last = urls.last().unwrap();
        assert!(
            last.contains("/network_packet_broker_rules?folder="),
            "{last}"
        );
        assert!(last.ends_with("&position=post&limit=1&offset=0"), "{last}");
    }

    fn folders_body() -> String {
        json!({"data": [
            {"name": "All", "type": "container"},
            {"name": "Shared", "type": "container"},
            {"name": "000000000000001", "type": "on-prem"},
            {"name": "no-type-entry"}
        ]})
        .to_string()
    }

    #[test]
    fn probe_succeeds_when_every_endpoint_answers() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, &folders_body());
        for _ in 0..EXPORT_PATHS.len() {
            t.respond(200, &page(json!({"name": "x"})));
        }
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let mut out = Vec::new();
        probe(&mut client, "Shared", &mut out).unwrap();
    }

    /// Some collections know the folder `Shared` only by the name the
    /// folders listing gives it, so the probe asks them with that name.
    #[test]
    fn probe_asks_with_the_folder_name_each_collection_knows() {
        for (folder, zones, tags) in [
            ("Shared", "Prisma%20Access", "Shared"),
            ("All", "All", "All"),
        ] {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &folders_body());
            for _ in 0..EXPORT_PATHS.len() {
                t.respond(200, &page(json!({"name": "x"})));
            }
            let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            probe(&mut client, folder, &mut Vec::new()).unwrap();
            let asked = |collection: &str| -> String {
                let needle = format!("/{collection}?folder=");
                let requests = t.requests();
                let url = &requests
                    .iter()
                    .find(|r| r.url.contains(&needle))
                    .unwrap()
                    .url;
                let value = url.split("?folder=").nth(1).unwrap();
                value.split('&').next().unwrap().to_string()
            };
            assert_eq!(asked("zones"), zones, "{folder}");
            assert_eq!(asked("tags"), tags, "{folder}");
        }
    }

    #[test]
    fn folder_names_are_listed_only_for_container_and_cloud_entries() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(200, &folders_body());
        for _ in 0..EXPORT_PATHS.len() {
            t.respond(200, &page(json!({"name": "x"})));
        }
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let mut out = Vec::new();
        probe(&mut client, "Shared", &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();

        assert!(out.contains("names: All, Shared\n"), "{out}");
        assert!(out.contains("2 other entries not named"), "{out}");
        assert!(!out.contains("000000000000001"), "{out}");
        assert!(!out.contains("no-type-entry"), "{out}");
    }

    #[test]
    fn folder_report_counts_each_distinct_shape_per_type() {
        let body = json!({"data": [
            {"id": "1", "name": "All", "parent": "", "type": "container"},
            {"id": "2", "name": "c1", "parent": "All", "type": "container"},
            {"display_name": "C", "id": "3", "name": "c2", "parent": "All", "type": "cloud"},
            {"id": "4", "name": "c3", "parent": "All", "snippets": ["s"], "type": "container"},
            {"device_only": true, "id": "5", "name": "000000000000001", "parent": "c1",
             "serial_number": "000000000000001", "type": "on-prem"}
        ]});
        let mut out = Vec::new();
        report(&mut out, "folders", FOLDERS_PATH, &[], Ok(body), true).unwrap();
        let out = String::from_utf8(out).unwrap();

        assert!(
            out.contains(
                "  2x container: id: string, name: string, parent: string, type: string\n"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "  1x container: id: string, name: string, parent: string, snippets: [string], \
                 type: string\n"
            ),
            "{out}"
        );
        assert!(out.contains("  1x cloud: display_name: string,"), "{out}");
        assert!(out.contains("  roots (parent \"\"): All\n"), "{out}");
        assert!(
            out.contains("  1x on-prem: device_only: bool, id: string,"),
            "{out}"
        );
        assert!(!out.contains("000000000000001"), "{out}");
    }

    #[test]
    fn folder_report_never_names_an_entry_with_a_device_field() {
        let body = json!({"data": [
            {"id": "1", "name": "All", "parent": "", "type": "container"},
            {"id": "2", "name": "000000000000009", "parent": "All", "type": "cloud",
             "serial_number": "000000000000009"},
            {"device_only": true, "id": "3", "name": "example-resource", "parent": "",
             "type": "container"}
        ]});
        let mut out = Vec::new();
        report(&mut out, "folders", FOLDERS_PATH, &[], Ok(body), true).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("  names: All\n"), "{out}");
        assert!(out.contains("  roots (parent \"\"): All\n"), "{out}");
        assert!(out.contains("  2 other entries not named"), "{out}");
        assert!(!out.contains("000000000000009"), "{out}");
        assert!(!out.contains("example-resource"), "{out}");
    }

    #[test]
    fn probe_stops_if_authentication_fails() {
        let t = FakeTransport::default();
        t.respond(401, "invalid_client");
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let err = probe(&mut client, "Shared", &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("rejected"), "{err}");
        assert_eq!(t.requests().len(), 1);
    }

    #[test]
    fn server_text_in_the_report_is_escaped() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        t.respond(
            200,
            &json!({"data": [
                {"name": "Al\u{202e}l", "parent": "", "type": "container", "k\u{1b}[2Key": 1},
                {"name": "x", "type": "clo\u{9b}ud"}
            ], "to\u{2028}tal": 2})
            .to_string(),
        );
        t.respond(503, "down\u{1b}[31m\u{2066}");
        for _ in 1..EXPORT_PATHS.len() {
            t.respond(200, &page(json!({"name": "x"})));
        }
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let mut out = Vec::new();
        assert!(probe(&mut client, "Shared", &mut out).is_err());
        let out = String::from_utf8(out).unwrap();

        assert!(out.contains(r"names: Al\u{202e}l"), "{out:?}");
        assert!(out.contains(r#"roots (parent ""): Al\u{202e}l"#), "{out:?}");
        assert!(out.contains(r"k\u{1b}[2Key: number"), "{out:?}");
        assert!(out.contains(r"1x clo\u{9b}ud: "), "{out:?}");
        assert!(out.contains(r"to\u{2028}tal: number"), "{out:?}");
        assert!(out.contains(r"HTTP 503: down\u{1b}[31m\u{2066}"), "{out:?}");
        let unsafe_char = |c: char| c != '\n' && crate::text::is_unsafe_for_terminal(c);
        assert!(!out.chars().any(unsafe_char), "{out:?}");
    }
}
