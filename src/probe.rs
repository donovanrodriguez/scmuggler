//! Probe: one small read-only GET per endpoint, reporting status, response
//! structure, and field names with their types. Config values are not printed.
//! The exceptions are pagination numbers, the names of `container` and `cloud`
//! folders (device entries are only counted, since their names are serial
//! numbers), and error lines, which include the server's error text and can
//! echo request values such as the folder name. Review error lines before
//! sharing the output.

use crate::client::{
    Answer, ClientError, Collection, ScmClient, EXPORT_PATHS, FOLDERS_PATH, SHAPED_PATHS,
};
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
    let mut unserved: Vec<&str> = Vec::new();
    for c in EXPORT_PATHS {
        if !served(client, c, out, &mut tally, &mut unserved)? {
            continue;
        }
        let mut q = vec![("folder", c.folder_query(folder, listed))];
        q.extend_from_slice(c.list.query);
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

    // The collections of another shape, each asked as an export asks it:
    // only in a folder that has it, and without paging parameters for a
    // bare list or a single object (the device settings answer HTTP 500
    // when those are sent).
    // The folder the listing calls `Prisma Access` is `Shared`, which is
    // the name the registry binds a collection to.
    let config_name = match folder == folders::SHARED_LISTED_AS {
        true => folders::SHARED,
        false => folder,
    };
    let mut elsewhere: Vec<String> = Vec::new();
    for c in SHAPED_PATHS {
        if !c.serves(config_name) {
            elsewhere.push(format!("{} ({})", c.name, c.list.bound_to.join(", ")));
            continue;
        }
        if !served(client, c, out, &mut tally, &mut unserved)? {
            continue;
        }
        let mut q = vec![("folder", c.folder_query(folder, listed))];
        q.extend_from_slice(c.list.query);
        if c.list.answer == Answer::Paged {
            q.extend([("limit", "1"), ("offset", "0")]);
            let result = client.get_json(c.path, &q);
            tally(report(out, c.name, c.path, &q, result, false)?);
            continue;
        }
        let result = client.get_json_or_nothing(c.path, &q);
        tally(report_shaped(out, c.name, c.path, &q, result)?);
    }
    if !elsewhere.is_empty() {
        writeln!(
            out,
            "\n{} collection(s) exist only in other folders and were not asked: {}",
            elsewhere.len(),
            elsewhere.join(", ")
        )?;
    }

    if !unserved.is_empty() {
        writeln!(
            out,
            "\n{} collection(s) are not served by this tenant: {}",
            unserved.len(),
            unserved.join(", ")
        )?;
    }

    if failed > 0 {
        bail!("probe: {failed} of {endpoints} endpoints failed");
    }
    Ok(())
}

/// False when the tenant has no path for `collection` at all
/// (`ScmClient::serves`), which is reported and is no failed endpoint. A
/// question that could not be asked is a failed endpoint.
fn served(
    client: &mut ScmClient,
    collection: &'static Collection,
    out: &mut dyn Write,
    tally: &mut dyn FnMut(bool),
    unserved: &mut Vec<&'static str>,
) -> Result<bool> {
    if !collection.list.unserved {
        return Ok(true);
    }
    let (name, path) = (collection.name, collection.path);
    match client.serves(collection) {
        Ok(true) => return Ok(true),
        Ok(false) => {
            writeln!(out, "\n{name}\n  GET {path}?limit=1&offset=0")?;
            writeln!(out, "  not served: this tenant has no such path (HTTP 404)")?;
            unserved.push(name);
        }
        Err(e) => {
            writeln!(out, "\n{name}\n  GET {path}?limit=1&offset=0")?;
            writeln!(out, "  error: {e}")?;
            tally(false);
        }
    }
    Ok(false)
}

/// Writes the report of an endpoint whose answer is a bare list or one
/// object, and returns whether the request succeeded. An answer of another
/// form than these two is shown by its type and is no failure of the probe:
/// the probe says what the API answers.
fn report_shaped(
    out: &mut dyn Write,
    label: &str,
    path: &str,
    query: &[(&str, &str)],
    result: Result<Option<Value>, ClientError>,
) -> std::io::Result<bool> {
    writeln!(out, "\n{label}\n  GET {path}?{}", http::encode_pairs(query))?;
    match result {
        Err(e) => {
            writeln!(out, "  error: {e}")?;
            return Ok(false);
        }
        Ok(None) => writeln!(out, "  top-level: (no object: HTTP 204)")?,
        Ok(Some(Value::Array(items))) => {
            writeln!(out, "  top-level: array of {}", items.len())?;
            match items.first() {
                Some(first) => writeln!(out, "  item fields: {}", describe_fields(first))?,
                None => writeln!(out, "  item fields: (no items returned)")?,
            }
        }
        Ok(Some(body @ Value::Object(_))) => {
            writeln!(out, "  top-level: one object")?;
            let fields = describe_fields(&body);
            match fields.is_empty() {
                true => writeln!(out, "  fields: (none)")?,
                false => writeln!(out, "  fields: {fields}")?,
            }
        }
        Ok(Some(other)) => writeln!(out, "  top-level: {}", type_name(&other))?,
    }
    Ok(true)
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
        // Since item 49 the shaped collections the folder has are asked too
        // (the fake transport answers them with the empty answer).
        let shaped = SHAPED_PATHS.iter().filter(|c| c.serves("Shared")).count();
        let total = 1 + EXPORT_PATHS.len() + shaped;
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

    /// Item 49: the collections of another shape are probed too, each in
    /// the form its answer has, and only for a folder that has them.
    mod shaped {
        use super::*;
        use crate::client::SHAPED_PATHS;

        /// Probes `folder` with the given answers for some shaped
        /// collections and the empty answer of its shape for the others.
        fn probed(
            t: &FakeTransport,
            folder: &str,
            answers: &[(&'static str, u16, String)],
        ) -> (Result<()>, String) {
            for c in SHAPED_PATHS.iter().filter(|c| c.serves(folder)) {
                let empty = match c.list.answer {
                    Answer::Paged => json!({"data": [], "limit": 1, "offset": 0, "total": 0}),
                    Answer::Bare => json!([]),
                    Answer::Object => json!({}),
                };
                match answers.iter().find(|(name, ..)| *name == c.name) {
                    Some((name, status, body)) => t.respond_shaped_for(name, *status, body),
                    None => t.respond_shaped_for(c.name, 200, &empty.to_string()),
                };
            }
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &folders_body());
            for _ in 0..EXPORT_PATHS.len() {
                t.respond(200, &page(json!({"name": "x"})));
            }
            let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            let mut out = Vec::new();
            let result = probe(&mut client, folder, &mut out);
            (result, String::from_utf8(out).unwrap())
        }

        /// A path the tenant does not have (HTTP 404 for the path itself)
        /// is said to be not served and is no failed endpoint.
        #[test]
        fn a_collection_the_tenant_does_not_serve_is_said_so_and_is_no_failure() {
            let t = FakeTransport::default();
            t.does_not_serve("steering-rules");
            let (result, out) = probed(&t, "All", &[]);
            result.unwrap();
            assert!(
                out.contains(
                    "\nsteering-rules\n  GET /config/device/v1/steering-rules?limit=1&offset=0\n  \
                     not served: this tenant has no such path (HTTP 404)\n"
                ),
                "{out}"
            );
            assert!(
                out.contains("\n1 collection(s) are not served by this tenant: steering-rules\n"),
                "{out}"
            );
            assert!(!out.contains("steering-rules?folder="), "{out}");
            // The other collection of that kind is served and is asked as usual.
            assert!(
                out.contains("ha-interface-profiles?folder=All&limit=1&offset=0"),
                "{out}"
            );
            let listed = |r: &crate::http::Request| r.url.contains("/steering-rules?folder=");
            assert!(!t.all_requests().iter().any(listed));
        }

        /// A listing of a served collection that fails is still a failure.
        #[test]
        fn a_failed_listing_of_a_served_collection_still_fails_the_probe() {
            let t = FakeTransport::default();
            let answers = [("steering-rules", 404, "gone".to_string())];
            let (result, out) = probed(&t, "All", &answers);
            let err = result.unwrap_err().to_string();
            assert!(err.starts_with("probe: 1 of "), "{err}");
            assert!(!out.contains("not served"), "{out}");
        }

        #[test]
        fn a_folder_is_asked_for_the_shaped_collections_it_has_in_their_own_form() {
            let t = FakeTransport::default();
            let answers = [
                (
                    "service-settings",
                    200,
                    json!([{"id": "1", "folder": "Mobile Users",
                            "services": {"secure_proxy_password": "example-secret-value"}}])
                    .to_string(),
                ),
                (
                    "mobile-agent-global-settings",
                    200,
                    json!({"agent_version": "6.2.1", "manual_gateway": {"region": []}}).to_string(),
                ),
            ];
            let (result, out) = probed(&t, "Mobile Users", &answers);
            result.unwrap();
            // A bare list: its length and the fields of its first item.
            assert!(
                out.contains(
                    "\nservice-settings\n  GET /config/device/v1/service-settings?folder=Mobile%20Users\n  \
                     top-level: array of 1\n  item fields: folder: string, id: string, services: "
                ),
                "{out}"
            );
            // One object: its fields, with no value.
            assert!(
                out.contains(
                    "\nmobile-agent-global-settings\n  GET \
                     /config/mobile-agent/v1/global-settings?folder=Mobile%20Users\n  top-level: \
                     one object\n  fields: agent_version: string, manual_gateway: "
                ),
                "{out}"
            );
            assert!(!out.contains("example-secret-value"), "{out}");
            assert!(!out.contains("6.2.1"), "{out}");
            // A bare or one-object collection is asked without paging, and a
            // paged one of another shape with it.
            let urls: Vec<String> = t.shaped_requests().iter().map(|r| r.url.clone()).collect();
            let asked: Vec<&crate::client::Collection> = SHAPED_PATHS
                .iter()
                .filter(|c| c.serves("Mobile Users"))
                .collect();
            assert_eq!(urls.len(), asked.len());
            assert!(urls
                .iter()
                .any(|u| u.ends_with("/service-settings?folder=Mobile%20Users")));
            assert!(urls.iter().any(|u| u.ends_with(
                "/mobile-agent/v1/agent-profiles?folder=Mobile%20Users&limit=1&offset=0"
            )));
            // What only other folders have is not asked and is counted.
            assert!(
                !urls.iter().any(|u| u.contains("/remote-networks")),
                "{urls:?}"
            );
            let skipped = SHAPED_PATHS.len() - asked.len();
            assert!(
                out.contains(&format!(
                    "\n{skipped} collection(s) exist only in other folders and were not asked: "
                )),
                "{out}"
            );
            assert!(out.contains("remote-networks (Remote Networks)"), "{out}");
        }

        #[test]
        fn an_answer_without_a_settings_object_is_no_failure_and_a_refusal_is() {
            let t = FakeTransport::default();
            // HTTP 204 with no body: the folder has no such object.
            let answers = [
                ("auto-vpn-settings", 204, String::new()),
                ("auto-vpn-clusters", 500, "boom".to_string()),
            ];
            let (result, out) = probed(&t, "All", &answers);
            let asked = SHAPED_PATHS.iter().filter(|c| c.serves("All")).count();
            let total = 1 + EXPORT_PATHS.len() + asked;
            assert_eq!(
                result.unwrap_err().to_string(),
                format!("probe: 1 of {total} endpoints failed")
            );
            assert!(
                out.contains("\nauto-vpn-settings\n  GET /config/network/v1/auto-vpn-settings?folder=All\n  top-level: (no object: HTTP 204)\n"),
                "{out}"
            );
            assert!(
                out.contains("error: GET /config/network/v1/auto-vpn-clusters: HTTP 500"),
                "{out}"
            );
        }

        /// A collection that knows `Shared` by its listed name is asked
        /// with it, as the standard ones are.
        #[test]
        fn a_shaped_collection_is_asked_by_the_listed_folder_name() {
            let t = FakeTransport::default();
            let (result, _) = probed(&t, "Shared", &[]);
            result.unwrap();
            let urls: Vec<String> = t.shaped_requests().iter().map(|r| r.url.clone()).collect();
            assert!(
                urls.iter()
                    .any(|u| u
                        .ends_with("/config/device/v1/general-settings?folder=Prisma%20Access")),
                "{urls:?}"
            );
            assert!(
                urls.iter()
                    .any(|u| u.ends_with("/authentication-portals?folder=Shared&limit=1&offset=0")),
                "{urls:?}"
            );
        }
    }

    /// Bug review of item 49.
    mod rev49_bugs {
        use super::*;

        /// `--folder "Prisma Access"` is the folder `Shared` under the name
        /// the folders listing gives it (export and diff take both names).
        /// The collections bound to `Shared` are skipped for it, and the
        /// closing line says they exist only in another folder.
        #[test]
        fn rev49_bug_the_listed_name_of_shared_is_asked_for_what_shared_has() {
            let t = FakeTransport::default();
            t.respond(200, &token_body("tok-1", 900));
            t.respond(200, &folders_body());
            for _ in 0..EXPORT_PATHS.len() {
                t.respond(200, &page(json!({"name": "x"})));
            }
            let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
            let mut out = Vec::new();
            probe(&mut client, "Prisma Access", &mut out).unwrap();
            let out = String::from_utf8(out).unwrap();
            let urls: Vec<String> = t.shaped_requests().iter().map(|r| r.url.clone()).collect();
            assert!(
                urls.iter().any(|u| u.contains("/internal-dns-servers?")),
                "{urls:?}"
            );
            assert!(!out.contains("internal-dns-servers (Shared)"), "{out}");
        }
    }
}
