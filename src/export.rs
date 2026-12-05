//! Export: pull every collection in client::EXPORT_PATHS and write a snapshot.

use crate::client::{ScmClient, EXPORT_PATHS};
use crate::config::Config;
use crate::error::{bail, Context, Result};
use crate::json::Value;
use crate::snapshot::{self, Manifest};
use crate::text;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Folders exported by default. TODO: discover folders via the API instead.
const FOLDERS: &[&str] = &["Shared"];

pub fn run(cfg: &Config, tenant_name: &str, out: &str) -> Result<()> {
    let tenant = cfg.tenant(tenant_name)?;
    run_with(Path::new(out), &tenant.tsg_id, || {
        ScmClient::connect(tenant)
    })?;
    eprintln!("snapshot written to {out}");
    Ok(())
}

/// Checks `out` before `connect` runs, so a directory that cannot be replaced
/// is reported without a token request.
fn run_with(out: &Path, tsg_id: &str, connect: impl FnOnce() -> Result<ScmClient>) -> Result<()> {
    ensure_replaceable(&resolve_out(out)?)?;
    let mut client = connect()?;
    export(&mut client, tsg_id, out)
}

/// The directory the snapshot is written to. An existing `out` is resolved
/// to its real path, so that with a symbolic link the staging directory, the
/// swap, and the kept entries all stay next to the directory the link points
/// at and the link itself is left alone.
fn resolve_out(out: &Path) -> Result<PathBuf> {
    if out.exists() {
        return out
            .canonicalize()
            .with_context(|| format!("resolve --out {}", out.display()));
    }
    if out.symlink_metadata().is_ok() {
        bail!(
            "--out {} is a symbolic link to a path that does not exist; create the target \
             directory or remove the link",
            out.display()
        );
    }
    Ok(out.to_path_buf())
}

/// Writes every collection in `EXPORT_PATHS` for each folder, then the
/// manifest, into a staging directory next to `out`. `out` is replaced only
/// after everything was written, so a failed export leaves the previous
/// snapshot untouched and a successful one leaves no stale snapshot files
/// behind. Entries in `out` that the previous snapshot did not own (a `.git`
/// directory, notes) are moved into the new snapshot.
pub fn export(client: &mut ScmClient, tsg_id: &str, out: &Path) -> Result<()> {
    let out = &resolve_out(out)?;
    let previous = ensure_replaceable(out)?;
    let staging = sibling(out, "partial")?;
    let _ = std::fs::remove_dir_all(&staging);
    let written = write_snapshot(client, tsg_id, &staging).and_then(|()| match &previous {
        Some(manifest) => entries_to_keep(out, manifest, &staging),
        None => Ok(Vec::new()),
    });
    match written {
        Ok(keep) => replace_dir(&staging, out, &keep),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            Err(e)
        }
    }
}

/// Names directly under `out` that the snapshot described by `previous` does
/// not own: everything except the manifest files and the folder directories
/// the manifest lists. A listed name counts as owned only when the entry is a
/// real directory, so a file or symbolic link with that name is kept. Fails if the new snapshot in `staging` has an entry
/// with one of those names, because replacing it would delete something the
/// old snapshot never wrote.
fn entries_to_keep(out: &Path, previous: &Manifest, staging: &Path) -> Result<Vec<OsString>> {
    let mut keep = Vec::new();
    for entry in std::fs::read_dir(out).with_context(|| format!("read {}", out.display()))? {
        let entry = entry.with_context(|| format!("read {}", out.display()))?;
        let name = entry.file_name();
        let is_dir = entry
            .file_type()
            .with_context(|| format!("read {}", out.display()))?
            .is_dir();
        let owned = name == snapshot::MANIFEST
            || name == snapshot::OLD_MANIFEST
            || (is_dir && previous.folders.iter().any(|f| name == f.as_str()));
        if owned {
            continue;
        }
        if staging.join(&name).symlink_metadata().is_ok() {
            bail!(
                "{} holds `{}`, which is not listed in its manifest, and this export would \
                 replace it; move it away or export to another directory",
                out.display(),
                text::printable(&name.to_string_lossy())
            );
        }
        keep.push(name);
    }
    keep.sort();
    Ok(keep)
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
            exported_at: rfc3339_utc(unix_now()),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            folders: FOLDERS.iter().map(|s| s.to_string()).collect(),
        },
    )?;
    Ok(())
}

/// The snapshot files in `out` are replaced, so it must be absent, empty, or
/// a snapshot. A snapshot is a directory whose `manifest.yaml` (or
/// `manifest.json` from before item 5) parses as a scmuggler manifest; a file
/// that merely has that name is not enough. Returns the manifest of the
/// snapshot that is there, if any.
fn ensure_replaceable(out: &Path) -> Result<Option<Manifest>> {
    if !out.exists() {
        return Ok(None);
    }
    if !out.is_dir() {
        bail!("{} exists and is not a directory", out.display());
    }
    let empty = std::fs::read_dir(out)
        .with_context(|| format!("read {}", out.display()))?
        .next()
        .is_none();
    if empty {
        return Ok(None);
    }
    let manifest = if out.join(snapshot::MANIFEST).is_file() {
        snapshot::read_manifest(out)
    } else if out.join(snapshot::OLD_MANIFEST).is_file() {
        snapshot::read_old_manifest(out)
    } else {
        bail!(
            "{} is not a snapshot (no {}) and is not empty; refusing to replace it",
            out.display(),
            snapshot::MANIFEST
        );
    };
    manifest.map(Some).with_context(|| {
        format!(
            "{} is not empty and its manifest is not a scmuggler manifest; \
             refusing to replace it",
            out.display()
        )
    })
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

/// Swaps `staging` into the place of `out`, then moves the entries named in
/// `keep` from the old directory into the new one and deletes the old one.
/// If a move fails, the old directory is left next to `out` and the error
/// names it, so nothing in `keep` is lost.
fn replace_dir(staging: &Path, out: &Path, keep: &[OsString]) -> Result<()> {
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
    for name in keep {
        std::fs::rename(backup.join(name), out.join(name)).with_context(|| {
            format!(
                "the new snapshot is in {}, but moving `{}` into it failed; it and the rest \
                 of the previous directory are in {}",
                out.display(),
                text::printable(&name.to_string_lossy()),
                backup.display()
            )
        })?;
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

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Seconds since the Unix epoch as an RFC 3339 UTC timestamp such as
/// `2026-12-04T10:20:30Z`. The date comes from the days-to-civil algorithm
/// for the proleptic Gregorian calendar (Howard Hinnant's `civil_from_days`),
/// which counts in 400-year eras that start on 1 March.
fn rfc3339_utc(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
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
            let file = format!("Shared/{}.yaml", c.name);
            let a = std::fs::read_to_string(base.join("a").join(&file)).unwrap();
            let b = std::fs::read_to_string(base.join("b").join(&file)).unwrap();
            assert_eq!(a, b, "{file}");
            assert_eq!(
                a,
                "- folder: All\n  name: app-01\n- folder: Shared\n  name: db-01\n\
                 - folder: Shared\n  name: web-01\n",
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
        std::fs::write(out.join("Shared/retired.yaml"), "[]\n").unwrap();
        std::fs::write(out.join("Shared/tags.json"), "[]\n").unwrap();

        export(&mut client_with("new", None), "0", &out).unwrap();

        assert_eq!(names(&out, "addresses"), [json!("new")]);
        assert!(!out.join("Shared/retired.yaml").exists());
        assert!(!out.join("Shared/tags.json").exists());
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging or backup dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn reexport_keeps_entries_the_snapshot_does_not_own() {
        let base = scratch("reexport-keeps-extras");
        let out = base.join("snap");
        export(&mut client_with("old", None), "0", &out).unwrap();
        std::fs::create_dir_all(out.join(".git/objects")).unwrap();
        std::fs::write(out.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(out.join(".gitignore"), "*.tmp\n").unwrap();
        std::fs::write(out.join("NOTES.md"), "mine\n").unwrap();
        std::fs::create_dir_all(out.join("scripts")).unwrap();
        std::fs::write(out.join("scripts/run.sh"), "true\n").unwrap();

        export(&mut client_with("new", None), "0", &out).unwrap();

        assert_eq!(names(&out, "addresses"), [json!("new")]);
        let read = |p: &str| std::fs::read_to_string(out.join(p)).unwrap();
        assert_eq!(read(".git/HEAD"), "ref: refs/heads/main\n");
        assert!(out.join(".git/objects").is_dir());
        assert_eq!(read(".gitignore"), "*.tmp\n");
        assert_eq!(read("NOTES.md"), "mine\n");
        assert_eq!(read("scripts/run.sh"), "true\n");
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging or backup dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn reexport_keeps_extras_next_to_an_old_json_snapshot() {
        let out = scratch("replace-old-json-extras");
        std::fs::create_dir_all(out.join("Shared")).unwrap();
        std::fs::write(out.join("manifest.json"), OLD_JSON_MANIFEST).unwrap();
        std::fs::write(out.join("Shared/tags.json"), "[]\n").unwrap();
        std::fs::write(out.join("NOTES.md"), "mine\n").unwrap();

        export(&mut client_with("new", None), "0", &out).unwrap();

        assert_eq!(
            std::fs::read_to_string(out.join("NOTES.md")).unwrap(),
            "mine\n"
        );
        assert!(!out.join("manifest.json").exists());
        assert!(!out.join("Shared/tags.json").exists());
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn refuses_to_replace_an_entry_the_old_manifest_does_not_list() {
        let base = scratch("reexport-collision");
        let out = base.join("snap");
        std::fs::create_dir_all(out.join("Shared")).unwrap();
        std::fs::write(out.join("Shared/mine.txt"), "mine").unwrap();
        std::fs::write(
            out.join("manifest.yaml"),
            "exported_at: \"2026-12-04T00:00:00Z\"\nfolders:\n  - Other\n\
             tool_version: \"0.1.0\"\ntsg_id: \"0\"\n",
        )
        .unwrap();

        let err = export(&mut client_with("new", None), "0", &out).unwrap_err();

        let text = format!("{err:#}");
        assert!(text.contains("not listed in its manifest"), "{text}");
        assert!(text.contains("Shared"), "{text}");
        assert_eq!(
            std::fs::read_to_string(out.join("Shared/mine.txt")).unwrap(),
            "mine"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging dir left behind");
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
    fn export_into_an_existing_empty_directory_succeeds() {
        let out = scratch("empty-out");
        std::fs::create_dir_all(&out).unwrap();

        export(&mut client_with("new", None), "0", &out).unwrap();

        assert!(out.join("manifest.yaml").is_file());
        assert_eq!(names(&out, "addresses"), [json!("new")]);
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reexport_through_a_symlink_updates_the_directory_it_points_at() {
        let base = scratch("symlinked-out");
        let real = base.join("real");
        let link = base.join("link");
        export(&mut client_with("old", None), "0", &real).unwrap();
        std::fs::create_dir_all(real.join(".git")).unwrap();
        std::fs::write(real.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::os::unix::fs::symlink("real", &link).unwrap();

        export(&mut client_with("new", None), "0", &link).unwrap();

        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(real.symlink_metadata().unwrap().file_type().is_dir());
        assert_eq!(names(&real, "addresses"), [json!("new")]);
        assert_eq!(
            std::fs::read_to_string(real.join(".git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
        let mut entries: Vec<_> = std::fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        entries.sort();
        assert_eq!(entries, ["link", "real"]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_an_out_that_is_a_dangling_symlink() {
        let base = scratch("dangling-out");
        std::fs::create_dir_all(&base).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink("missing", &link).unwrap();

        let err = export(&mut client_with("new", None), "0", &link).unwrap_err();

        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(!base.join("missing").exists());
        let leftovers: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "staging dir left behind");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn refuses_a_manifest_that_claims_a_dot_entry_or_a_manifest_file_as_a_folder() {
        for (i, claimed) in [".git", ".gitignore", "manifest.yaml", "manifest.json"]
            .iter()
            .enumerate()
        {
            let out = scratch(&format!("claimed-{i}"));
            export(&mut client_with("old", None), "0", &out).unwrap();
            std::fs::create_dir_all(out.join(".git")).unwrap();
            std::fs::write(out.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(out.join(".gitignore"), "*.tmp\n").unwrap();
            let manifest = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();
            let edited = manifest.replace("  - Shared\n", &format!("  - Shared\n  - {claimed}\n"));
            assert_ne!(edited, manifest);
            std::fs::write(out.join("manifest.yaml"), &edited).unwrap();

            let err = export(&mut client_with("new", None), "0", &out).unwrap_err();

            let text = format!("{err:#}");
            assert!(text.contains("refusing to replace it"), "{claimed}: {text}");
            assert!(out.join(".git/HEAD").is_file(), "{claimed}");
            assert!(out.join(".gitignore").is_file(), "{claimed}");
            assert_eq!(names(&out, "addresses"), [json!("old")], "{claimed}");
            std::fs::remove_dir_all(&out).unwrap();
        }
    }

    #[test]
    fn reexport_keeps_a_file_that_has_the_name_of_a_listed_folder() {
        let out = scratch("listed-name-is-a-file");
        export(&mut client_with("old", None), "0", &out).unwrap();
        let manifest = std::fs::read_to_string(out.join("manifest.yaml")).unwrap();
        let edited = manifest.replace("  - Shared\n", "  - Shared\n  - notes\n");
        assert_ne!(edited, manifest);
        std::fs::write(out.join("manifest.yaml"), edited).unwrap();
        std::fs::write(out.join("notes"), "mine\n").unwrap();

        export(&mut client_with("new", None), "0", &out).unwrap();

        assert_eq!(names(&out, "addresses"), [json!("new")]);
        assert_eq!(
            std::fs::read_to_string(out.join("notes")).unwrap(),
            "mine\n"
        );
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn a_refused_out_is_reported_before_any_connection_is_made() {
        let base = scratch("refused-before-connect");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("keep.txt"), "mine").unwrap();
        let file = base.join("keep.txt");

        for out in [&base, &file] {
            let mut connected = false;
            let err = run_with(out, "0", || {
                connected = true;
                Ok(client_with("new", None))
            })
            .unwrap_err();
            assert!(!connected, "{}: {err}", out.display());
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");
        std::fs::remove_dir_all(&base).unwrap();
    }

    const OLD_JSON_MANIFEST: &str = concat!(
        "{\n  \"exported_at\": \"unix:0\",\n  \"folders\": [\n    \"Shared\"\n  ],\n",
        "  \"tool_version\": \"0.1.0\",\n  \"tsg_id\": \"0\"\n}\n"
    );

    #[test]
    fn replaces_a_json_snapshot_from_an_older_version() {
        let out = scratch("replace-old-json");
        std::fs::create_dir_all(out.join("Shared")).unwrap();
        std::fs::write(out.join("manifest.json"), OLD_JSON_MANIFEST).unwrap();
        std::fs::write(out.join("Shared/tags.json"), "[]\n").unwrap();

        export(&mut client_with("new", None), "0", &out).unwrap();

        assert_eq!(names(&out, "tags"), [json!("new")]);
        assert!(!out.join("manifest.json").exists());
        assert!(!out.join("Shared/tags.json").exists());
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn refuses_to_replace_a_directory_whose_manifest_is_not_a_scmuggler_manifest() {
        let cases = [
            ("manifest.json", "{}\n"),
            (
                "manifest.json",
                "{\"manifest_version\": 3, \"name\": \"ext\", \"version\": \"1.0\"}\n",
            ),
            ("manifest.json", "not json\n"),
            (
                "manifest.json",
                "{\"tsg_id\": 1, \"exported_at\": \"x\", \"tool_version\": \"x\", \"folders\": []}\n",
            ),
            (
                "manifest.json",
                "{\"tsg_id\": \"1\", \"exported_at\": \"x\", \"tool_version\": \"x\", \"folders\": \"Shared\"}\n",
            ),
            ("manifest.yaml", "{}\n"),
            ("manifest.yaml", "name: ext\nversion: \"1.0\"\n"),
            ("manifest.yaml", "# some other tool\nkind: Deployment\n"),
        ];
        for (i, (file, body)) in cases.iter().enumerate() {
            let out = scratch(&format!("foreign-manifest-{i}"));
            std::fs::create_dir_all(&out).unwrap();
            std::fs::write(out.join(file), body).unwrap();
            std::fs::write(out.join("keep.txt"), "mine").unwrap();

            let err = export(&mut client_with("new", None), "0", &out).unwrap_err();

            let text = format!("{err:#}");
            assert!(text.contains("refusing to replace it"), "{file}: {text}");
            assert!(text.contains(file), "{file}: {text}");
            assert_eq!(
                std::fs::read_to_string(out.join("keep.txt")).unwrap(),
                "mine"
            );
            assert_eq!(std::fs::read_to_string(out.join(file)).unwrap(), *body);
            std::fs::remove_dir_all(&out).unwrap();
        }
    }

    #[test]
    fn export_writes_only_yaml_files_and_an_rfc3339_timestamp() {
        let out = scratch("yaml-only");
        export(&mut client_with("x", None), "42", &out).unwrap();

        let mut files: Vec<String> = std::fs::read_dir(out.join("Shared"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        let mut expected: Vec<String> = EXPORT_PATHS
            .iter()
            .map(|c| format!("{}.yaml", c.name))
            .collect();
        expected.sort();
        assert_eq!(files, expected);
        assert!(out.join("manifest.yaml").is_file());

        let stamp = snapshot::read_manifest(&out).unwrap().exported_at;
        let b = stamp.as_bytes();
        assert_eq!(b.len(), 20, "{stamp}");
        for (i, c) in b.iter().enumerate() {
            match i {
                4 | 7 => assert_eq!(*c, b'-', "{stamp}"),
                10 => assert_eq!(*c, b'T', "{stamp}"),
                13 | 16 => assert_eq!(*c, b':', "{stamp}"),
                19 => assert_eq!(*c, b'Z', "{stamp}"),
                _ => assert!(c.is_ascii_digit(), "{stamp}"),
            }
        }
        assert!(stamp.as_str() >= "2026-01-01T00:00:00Z", "{stamp}");
        std::fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn rfc3339_utc_matches_known_instants() {
        for (secs, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (59, "1970-01-01T00:00:59Z"),
            (86_399, "1970-01-01T23:59:59Z"),
            (86_400, "1970-01-02T00:00:00Z"),
            (5_097_600, "1970-03-01T00:00:00Z"),
            (68_169_600, "1972-02-29T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z"),
            (1_709_251_200, "2024-03-01T00:00:00Z"),
            (1_735_689_599, "2024-12-31T23:59:59Z"),
            (1_735_689_600, "2025-01-01T00:00:00Z"),
            (1_796_379_630, "2026-12-04T10:20:30Z"),
            (4_102_444_800, "2100-01-01T00:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
        ] {
            assert_eq!(rfc3339_utc(secs), expected, "{secs}");
        }
    }

    #[test]
    fn rfc3339_utc_steps_one_day_at_a_time_through_four_centuries() {
        let days_in = |y: u64, m: u64| match m {
            2 if y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        let (mut y, mut m, mut d) = (1970, 1, 1);
        for day in 0..146_097 * 2 {
            let expected = format!("{y:04}-{m:02}-{d:02}T12:00:00Z");
            assert_eq!(rfc3339_utc(day * 86_400 + 43_200), expected);
            d += 1;
            if d > days_in(y, m) {
                d = 1;
                m += 1;
            }
            if m > 12 {
                m = 1;
                y += 1;
            }
        }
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
