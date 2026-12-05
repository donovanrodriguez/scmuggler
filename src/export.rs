//! Export: pull every collection in client::EXPORT_PATHS and write a snapshot.

use crate::client::{ScmClient, EXPORT_PATHS};
use crate::config::Config;
use crate::error::{bail, Context, Result};
use crate::json::Value;
use crate::snapshot::{self, Manifest};
use std::path::{Path, PathBuf};

/// Folders exported by default. TODO: discover folders via the API instead.
const FOLDERS: &[&str] = &["Shared"];

pub fn run(cfg: &Config, tenant_name: &str, out: &str) -> Result<()> {
    let tenant = cfg.tenant(tenant_name)?;
    let mut client = ScmClient::connect(tenant)?;
    export(&mut client, &tenant.tsg_id, Path::new(out))?;
    eprintln!("snapshot written to {out}");
    Ok(())
}

/// Writes every collection in `EXPORT_PATHS` for each folder, then the
/// manifest, into a staging directory next to `out`. `out` is replaced only
/// after everything was written, so a failed export leaves the previous
/// snapshot untouched and a successful one leaves no stale files behind.
pub fn export(client: &mut ScmClient, tsg_id: &str, out: &Path) -> Result<()> {
    ensure_replaceable(out)?;
    let staging = sibling(out, "partial")?;
    let _ = std::fs::remove_dir_all(&staging);
    if let Err(e) = write_snapshot(client, tsg_id, &staging) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }
    replace_dir(&staging, out)
}

fn write_snapshot(client: &mut ScmClient, tsg_id: &str, out: &Path) -> Result<()> {
    for folder in FOLDERS {
        let dir = out.join(folder);
        for c in EXPORT_PATHS {
            eprint!("exporting {folder}/{} ... ", c.name);
            let items = snapshot::canonicalize(client.list_all(c.path, folder, c.query)?);
            eprintln!("{}", items.len());
            if let Some(w) = content_warning(c.name, &items) {
                eprintln!("{w}");
            }
            snapshot::write_collection(&dir, c.name, &items)?;
        }
    }

    snapshot::write_manifest(
        out,
        &Manifest {
            tsg_id: tsg_id.to_string(),
            exported_at: chrono_free_timestamp(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            folders: FOLDERS.iter().map(|s| s.to_string()).collect(),
        },
    )?;
    Ok(())
}

/// `out` is replaced wholesale, so it must be absent, empty, or a snapshot.
fn ensure_replaceable(out: &Path) -> Result<()> {
    if !out.exists() {
        return Ok(());
    }
    if !out.is_dir() {
        bail!("{} exists and is not a directory", out.display());
    }
    let empty = std::fs::read_dir(out)
        .with_context(|| format!("read {}", out.display()))?
        .next()
        .is_none();
    if !empty && !out.join("manifest.json").is_file() {
        bail!(
            "{} is not a snapshot (no manifest.json) and is not empty; refusing to replace it",
            out.display()
        );
    }
    Ok(())
}

fn sibling(out: &Path, tag: &str) -> Result<PathBuf> {
    let name = out
        .file_name()
        .with_context(|| format!("--out {} must name a directory", out.display()))?;
    Ok(out.with_file_name(format!(
        "{}.{tag}-{}",
        name.to_string_lossy(),
        std::process::id()
    )))
}

fn replace_dir(staging: &Path, out: &Path) -> Result<()> {
    if !out.exists() {
        return std::fs::rename(staging, out)
            .with_context(|| format!("move {} to {}", staging.display(), out.display()));
    }
    let backup = sibling(out, "old")?;
    let _ = std::fs::remove_dir_all(&backup);
    std::fs::rename(out, &backup)
        .with_context(|| format!("move {} to {}", out.display(), backup.display()))?;
    if let Err(e) = std::fs::rename(staging, out) {
        let _ = std::fs::rename(&backup, out);
        let _ = std::fs::remove_dir_all(staging);
        return Err(e).with_context(|| format!("move {} to {}", staging.display(), out.display()));
    }
    std::fs::remove_dir_all(&backup).with_context(|| format!("remove {}", backup.display()))
}

/// Warns about pre-rulebase security rules the API returned without content.
/// The live API (and a GET by id) returns some rules with only `folder`,
/// `name`, and `policy_type`; the cause is unknown (roadmap item 9). Post rules
/// have a different schema and are not checked.
fn content_warning(collection: &str, items: &[Value]) -> Option<String> {
    if collection != "security-rules" {
        return None;
    }
    let missing = items.iter().filter(|i| i.get("action").is_none()).count();
    (missing > 0).then(|| {
        format!(
            "warning: {missing} of {} security-rules have no `action`, so this snapshot does \
             not hold their rule content (roadmap item 9)",
            items.len()
        )
    })
}

/// RFC3339-ish UTC timestamp without pulling in chrono.
fn chrono_free_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    use crate::auth::test_support::{authenticator, token_body, FakeClock};
    use crate::http::fake::FakeTransport;

    #[test]
    fn export_writes_pre_and_post_security_rules_to_separate_collections() {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        for c in EXPORT_PATHS {
            let data = match c.name {
                "security-rules" => vec![json!({"name": "pre-1", "action": "allow"})],
                "security-rules-post" => {
                    vec![json!({"name": "post-1", "action": "deny", "position": "post"})]
                }
                _ => vec![],
            };
            let total = data.len();
            t.respond(200, &json!({"data": data, "total": total}).to_string());
        }
        let mut client = ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()));
        let dir = std::env::temp_dir().join(format!("scmuggler-{}-export", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        export(&mut client, "0", &dir).unwrap();

        let shared = dir.join("Shared");
        let pre = snapshot::read_collection(&shared, "security-rules").unwrap();
        let post = snapshot::read_collection(&shared, "security-rules-post").unwrap();
        assert_eq!(pre, vec![json!({"name": "pre-1", "action": "allow"})]);
        assert_eq!(post[0]["name"], "post-1");
        let urls: Vec<String> = t.requests().iter().map(|r| r.url.clone()).collect();
        assert!(urls
            .iter()
            .any(|u| u.contains("security-rules?folder=Shared&position=pre&")));
        assert!(urls
            .iter()
            .any(|u| u.contains("security-rules?folder=Shared&position=post&")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("scmuggler-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Client whose first `ok` collections return one item named `item`;
    /// `fail_at` (if any) answers HTTP 503 for that collection index.
    fn client_with(item: &str, fail_at: Option<usize>) -> ScmClient {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        for (i, _) in EXPORT_PATHS.iter().enumerate() {
            if Some(i) == fail_at {
                t.respond(503, "unavailable");
                break;
            }
            t.respond(
                200,
                &json!({"data": [{"name": item}], "total": 1}).to_string(),
            );
        }
        ScmClient::new(Box::new(t), authenticator(&FakeClock::new()))
    }

    fn names(dir: &Path, collection: &str) -> Vec<Value> {
        snapshot::read_collection(&dir.join("Shared"), collection)
            .unwrap()
            .into_iter()
            .map(|v| v["name"].clone())
            .collect()
    }

    /// Client that answers every collection with `items`, in the given order.
    fn client_listing(items: &[Value]) -> ScmClient {
        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        for _ in EXPORT_PATHS {
            let total = items.len();
            t.respond(
                200,
                &json!({"data": (items.to_vec()), "total": total}).to_string(),
            );
        }
        ScmClient::new(Box::new(t), authenticator(&FakeClock::new()))
    }

    #[test]
    fn export_canonicalizes_so_server_order_and_ids_do_not_change_the_files() {
        let base = scratch("canonical");
        let first = [
            json!({"id": "id-1", "name": "web-01", "folder": "Shared"}),
            json!({"id": "id-2", "name": "db-01", "folder": "Shared"}),
            json!({"id": "id-3", "name": "app-01", "folder": "All"}),
        ];
        let second = [
            json!({"id": "id-9", "name": "app-01", "folder": "All"}),
            json!({"id": "id-8", "name": "web-01", "folder": "Shared"}),
            json!({"id": "id-7", "name": "db-01", "folder": "Shared"}),
        ];
        export(&mut client_listing(&first), "0", &base.join("a")).unwrap();
        export(&mut client_listing(&second), "0", &base.join("b")).unwrap();

        for c in EXPORT_PATHS {
            let file = format!("Shared/{}.json", c.name);
            let a = std::fs::read_to_string(base.join("a").join(&file)).unwrap();
            let b = std::fs::read_to_string(base.join("b").join(&file)).unwrap();
            assert_eq!(a, b, "{file}");
            assert_eq!(
                a,
                "[\n  {\n    \"folder\": \"All\",\n    \"name\": \"app-01\"\n  },\n  \
                 {\n    \"folder\": \"Shared\",\n    \"name\": \"db-01\"\n  },\n  \
                 {\n    \"folder\": \"Shared\",\n    \"name\": \"web-01\"\n  }\n]\n",
                "{file}"
            );
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn failed_reexport_leaves_previous_snapshot_unchanged() {
        let base = scratch("failed-reexport");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out).unwrap();

        assert!(export(&mut client_with("new", Some(1)), "0", &out).is_err());

        for c in EXPORT_PATHS {
            assert_eq!(names(&out, c.name), [json!("old")], "{}", c.name);
        }
        assert!(snapshot::read_manifest(&out).is_ok());
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn non_object_item_fails_the_export_and_keeps_the_previous_snapshot() {
        let base = scratch("non-object-item");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out).unwrap();

        let t = FakeTransport::default();
        t.respond(200, &token_body("tok-1", 900));
        for _ in EXPORT_PATHS {
            t.respond(200, r#"{"data": [{"name": "new"}, "stray"], "total": 2}"#);
        }
        let mut client = ScmClient::new(Box::new(t), authenticator(&FakeClock::new()));
        let err = export(&mut client, "0", &out).unwrap_err();

        assert!(format!("{err:#}").contains("item 1 "), "{err:#}");
        for c in EXPORT_PATHS {
            assert_eq!(names(&out, c.name), [json!("old")], "{}", c.name);
        }
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn successful_reexport_replaces_stale_files() {
        let base = scratch("reexport-stale");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out).unwrap();
        std::fs::write(out.join("Shared/retired.json"), "[]\n").unwrap();

        export(&mut client_with("new", None), "0", &out).unwrap();

        assert_eq!(names(&out, "addresses"), [json!("new")]);
        assert!(!out.join("Shared/retired.json").exists());
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging or backup dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn refuses_to_replace_a_directory_that_is_not_a_snapshot() {
        let base = scratch("not-a-snapshot");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("keep.txt"), "mine").unwrap();

        let err = export(&mut client_with("new", None), "0", &base).unwrap_err();

        assert!(err.to_string().contains("not a snapshot"), "{err}");
        assert_eq!(
            std::fs::read_to_string(base.join("keep.txt")).unwrap(),
            "mine"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn post_rules_are_not_checked_for_action() {
        let rule = json!({"name": "a", "allow_url_category": []});
        assert_eq!(content_warning("security-rules-post", &[rule]), None);
    }

    #[test]
    fn counts_security_rules_without_action() {
        let items = vec![
            json!({"name": "a", "folder": "Shared", "policy_type": "Security"}),
            json!({"name": "b", "action": "allow", "from": ["any"]}),
            json!({"name": "c", "folder": "All", "policy_type": "Security"}),
        ];
        assert_eq!(
            content_warning("security-rules", &items).as_deref(),
            Some(
                "warning: 2 of 3 security-rules have no `action`, so this snapshot does \
             not hold their rule content (roadmap item 9)"
            )
        );
    }

    #[test]
    fn no_warning_for_complete_rules_or_other_collections() {
        let stub = json!({"name": "a", "folder": "Shared", "policy_type": "Security"});
        assert_eq!(content_warning("addresses", &[stub]), None);
        let full = json!({"name": "b", "action": "deny"});
        assert_eq!(content_warning("security-rules", &[full]), None);
    }
}
