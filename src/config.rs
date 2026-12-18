//! Local configuration: tenants and their OAuth2 credentials.
//!
//! Lives at `$XDG_CONFIG_HOME/scmuggler/config.toml`, or
//! `~/.config/scmuggler/config.toml` when that variable is unset (never in
//! the repo). It is read by the TOML subset parser in `toml.rs`:
//!
//! ```toml
//! [tenants.prod]
//! tsg_id = "1234567890"
//! client_id = "svc-scmuggler@1234567890.iam.panserviceaccount.com"
//! client_secret = "..."   # the file must be readable by its owner alone
//! region = "americas"     # optional; see `Tenant::region`
//! ```
//!
//! Secrets come from this file only. Environment variables are not read, and
//! a `client_secret_env` key is refused with a message that says so.

use crate::error::{bail, Context, Result};
use crate::text;
use crate::toml;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    pub tenants: BTreeMap<String, Tenant>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Tenant {
    /// The name of the tenant's table, for messages.
    pub name: String,
    pub tsg_id: String,
    pub client_id: String,
    /// The client secret written in the config file (`client_secret`). A
    /// tenant without one fails when a command needs its credentials.
    pub client_secret: Option<FileSecret>,
    /// The region the tenant was set up in (`americas`, `de`, ...), for the
    /// APIs that want it in the `x-panw-region` header. Optional.
    pub region: Option<String>,
}

/// A client secret read from the config file. `Debug` never shows it, so a
/// `Config` or `Tenant` in a test failure or a log holds no secret.
#[derive(PartialEq, Eq)]
pub struct FileSecret(String);

#[cfg(test)]
impl FileSecret {
    pub fn for_test(s: &str) -> Self {
        FileSecret(s.to_string())
    }
}

impl std::fmt::Debug for FileSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FileSecret(<redacted>)")
    }
}

impl Config {
    pub fn tenant_names(&self) -> impl Iterator<Item = &String> {
        self.tenants.keys()
    }

    pub fn tenant(&self, name: &str) -> Result<&Tenant> {
        self.tenants
            .get(name)
            .with_context(|| format!("tenant '{}' not found in config", text::printable(name)))
    }

    /// Reads the `[tenants.<name>]` tables. Keys this version does not know
    /// are ignored if their values are in the supported TOML subset; an
    /// array, float, or date under any key fails the parse before this runs.
    /// Error text names only keys from the schema and a position, never a
    /// value from the file. A tenant name or field value with a character
    /// that is unsafe to print is an error.
    fn from_toml(root: &toml::Table) -> Result<Self> {
        let Some(entry) = root.get("tenants") else {
            bail!("no [tenants] table; define each tenant as [tenants.<name>]");
        };
        let toml::Value::Table(table) = &entry.value else {
            bail!(
                "`tenants` must be a table at {}; define each tenant as [tenants.<name>]",
                position(entry)
            );
        };
        let mut tenants = BTreeMap::new();
        for (name, entry) in &table.entries {
            let toml::Value::Table(fields) = &entry.value else {
                bail!(
                    "each entry in `tenants` must be a table, but the one at {} is not; \
                     define a tenant as [tenants.<name>]",
                    position(entry)
                );
            };
            if has_unsafe_char(name) {
                bail!("the tenant name at {} has {UNSAFE_CHARS}", position(entry));
            }
            let field = |key: &str| match fields.get(key) {
                Some(
                    e @ toml::Entry {
                        value: toml::Value::String(s),
                        ..
                    },
                ) => {
                    if has_unsafe_char(s) {
                        bail!("`{key}` at {} has {UNSAFE_CHARS}", position(e));
                    }
                    Ok(s.clone())
                }
                Some(other) => bail!("`{key}` must be a quoted string at {}", position(other)),
                None => bail!("the tenant table at line {} has no `{key}`", entry.line),
            };
            let region = match fields.get("region") {
                None => None,
                Some(_) => Some(field("region")?),
            };
            if let Some(region) = &region {
                let plain = (1..=32).contains(&region.len())
                    && region
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                if !plain {
                    bail!(
                        "`region` of the tenant table at line {} must be 1 to 32 lower-case \
                         letters, digits, and `-` (`americas`, `de`, `uk`, ...)",
                        entry.line
                    );
                }
            }
            if let Some(e) = fields.get("client_secret_env") {
                bail!(
                    "`client_secret_env` at {} is no longer read: scmuggler takes no secret from \
                     the environment; write it as `client_secret = \"...\"` in this table and run \
                     `chmod 600` on the file",
                    position(e)
                );
            }
            let client_secret = match fields.get("client_secret") {
                None => None,
                Some(_) => {
                    let secret = field("client_secret")?;
                    if secret.trim().is_empty() {
                        bail!(
                            "`client_secret` of the tenant table at line {} is empty",
                            entry.line
                        );
                    }
                    Some(FileSecret(secret))
                }
            };
            let tenant = Tenant {
                name: name.clone(),
                tsg_id: field("tsg_id")?,
                client_id: field("client_id")?,
                client_secret,
                region,
            };
            tenants.insert(name.clone(), tenant);
        }
        Ok(Config { tenants })
    }
}

/// Tenant names and field values are printed by `tenants`, `check`, and in
/// error messages, and a basic-string escape such as `\u001b` can put any
/// character in them, so the ones `text::printable` would escape are refused.
fn has_unsafe_char(s: &str) -> bool {
    s.chars().any(text::is_unsafe_for_terminal)
}

const UNSAFE_CHARS: &str = "a control character, line separator, or bidi format character, \
                            which is not allowed here";

fn position(entry: &toml::Entry) -> String {
    format!("line {}, column {}", entry.line, entry.column)
}

impl Tenant {
    pub fn client_secret(&self) -> Result<String> {
        match &self.client_secret {
            Some(FileSecret(secret)) => Ok(secret.clone()),
            None => bail!(
                "tenant '{}' has no `client_secret` in the config file; add \
                 `client_secret = \"...\"` to its table and run `chmod 600` on the file",
                text::printable(&self.name)
            ),
        }
    }
}

pub fn default_path() -> Result<PathBuf> {
    let dir = config_dir(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
    .context(
        "cannot find the config directory: set HOME or XDG_CONFIG_HOME to an absolute path, \
         or pass --config",
    )?;
    Ok(dir.join("scmuggler").join("config.toml"))
}

/// The XDG base directory rule: `$XDG_CONFIG_HOME` if it is set to an
/// absolute path, otherwise `$HOME/.config`. An empty or relative value is
/// ignored, as the XDG specification requires.
fn config_dir(xdg: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let absolute = |v: Option<OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    absolute(xdg).or_else(|| absolute(home).map(|h| h.join(".config")))
}

/// Loads `path` if given, otherwise the default location.
pub fn load(path: Option<&Path>) -> Result<Config> {
    let path = match path {
        Some(p) => p.to_path_buf(),
        None => default_path()?,
    };
    let shown = text::printable(&path.display().to_string());
    let read = || -> std::io::Result<(String, std::fs::Metadata)> {
        use std::io::Read;
        let mut file = std::fs::File::open(&path)?;
        // The mode is taken from the file that is read, not from the path
        // again, so a file swapped in between is never the one checked.
        let meta = file.metadata()?;
        let mut raw = String::new();
        file.read_to_string(&mut raw)?;
        Ok((raw, meta))
    };
    let (raw, meta) = read().with_context(|| format!("cannot read config file {shown}"))?;
    let tree = toml::parse(&raw).with_context(|| format!("invalid config file {shown}"))?;
    // A secret under a key scmuggler does not read (`client-secret`, a typo)
    // is as exposed as one it does, so any key that names a secret counts.
    if names_a_secret(&tree) {
        if let Some(mode) = shared_mode(&meta) {
            bail!(
                "config file {shown} holds a secret and can be read by group or others (mode \
                 {mode:o}); run `chmod 600` on it"
            );
        }
        let dir = std::fs::canonicalize(&path)
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        if let Some(mode) = dir
            .and_then(|d| std::fs::metadata(d).ok())
            .and_then(|m| writable_by_others(&m))
        {
            bail!(
                "config file {shown} holds a secret and its directory can be written by group or \
                 others (mode {mode:o}), so the file could be replaced; run `chmod go-w` on the \
                 directory or move the file"
            );
        }
    }
    Config::from_toml(&tree).with_context(|| format!("invalid config file {shown}"))
}

/// True when any key of the file, at any depth, contains `secret` in any
/// letter case.
fn names_a_secret(table: &toml::Table) -> bool {
    table.entries.iter().any(|(key, entry)| {
        key.to_ascii_lowercase().contains("secret")
            || matches!(&entry.value, toml::Value::Table(t) if names_a_secret(t))
    })
}

/// The permission bits of a directory that group or others can write.
#[cfg(unix)]
fn writable_by_others(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o7777;
    (mode & 0o022 != 0).then_some(mode)
}

#[cfg(not(unix))]
fn writable_by_others(_: &std::fs::Metadata) -> Option<u32> {
    None
}

/// The permission bits of a file that group or others can read or write,
/// or `None` when only the owner can. Other systems than Unix are not
/// checked.
#[cfg(unix)]
fn shared_mode(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

#[cfg(not(unix))]
fn shared_mode(_: &std::fs::Metadata) -> Option<u32> {
    None
}

#[cfg(test)]
fn parse(raw: &str) -> Result<Config> {
    Config::from_toml(&toml::parse(raw)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(name: &str, tsg_id: &str, client_id: &str, secret: Option<&str>) -> Tenant {
        Tenant {
            name: name.into(),
            tsg_id: tsg_id.into(),
            client_id: client_id.into(),
            client_secret: secret.map(|s| FileSecret(s.into())),
            region: None,
        }
    }

    #[test]
    fn a_tenant_without_a_secret_fails_when_the_secret_is_needed() {
        let config = parse("[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\n").unwrap();
        let e = config.tenant("lab").unwrap().client_secret().unwrap_err();
        let text = format!("{e:#}");
        assert!(
            text.contains("no `client_secret` in the config file"),
            "{text}"
        );
    }

    #[test]
    fn an_environment_variable_name_is_refused_with_a_way_out() {
        let e = parse(
            "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret_env = \"SECRETNAME\"\n",
        )
        .unwrap_err();
        let text = format!("{e:#}");
        assert!(
            text.contains("`client_secret_env` at line 4, column 21 is no longer read"),
            "{text}"
        );
        assert!(text.contains("client_secret = "), "{text}");
        assert!(!text.contains("SECRETNAME"), "{text}");
    }

    #[test]
    fn example_config_loads() {
        let cfg = parse(include_str!("../config.example.toml")).unwrap();
        assert_eq!(cfg.tenant_names().collect::<Vec<_>>(), ["lab", "prod"]);
        assert_eq!(
            cfg.tenant("prod").unwrap(),
            &tenant(
                "prod",
                "1234567890",
                "svc-scmuggler@1234567890.iam.panserviceaccount.com",
                Some("replace-with-the-client-secret")
            )
        );
        assert!(cfg.tenant("staging").is_err());
        assert_eq!(cfg.tenant("prod").unwrap().region, None);
        assert_eq!(
            cfg.tenant("lab").unwrap().region.as_deref(),
            Some("americas")
        );
    }

    /// `region` is optional, and a value that is no plain word is refused
    /// without being quoted.
    #[test]
    fn a_region_is_optional_and_must_be_a_plain_word() {
        let with = |region: &str| {
            format!(
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret = \"X\"\n{region}"
            )
        };
        let cfg = parse(&with("region = \"de\"\n")).unwrap();
        assert_eq!(cfg.tenant("lab").unwrap().region.as_deref(), Some("de"));
        assert_eq!(
            parse(&with("")).unwrap().tenant("lab").unwrap().region,
            None
        );
        for bad in [
            "region = \"US East\"\n",
            "region = \"\"\n",
            "region = \"de\\r\\nx: y\"\n",
        ] {
            let e = format!("{:#}", parse(&with(bad)).unwrap_err());
            assert!(e.contains("`region`"), "{e}");
            assert!(!e.contains("US East") && !e.contains("x: y"), "{e}");
        }
        let e = format!("{:#}", parse(&with("region = 7\n")).unwrap_err());
        assert!(e.contains("`region` must be a quoted string"), "{e}");
    }

    #[test]
    fn tenants_in_other_toml_spellings_load() {
        let raw = concat!(
            "[tenants]\n",
            "lab.tsg_id = '1'\n",
            "lab.client_id = \"a\\u0040b\"\n",
            "lab.client_secret = \"X\"\n",
            "[tenants.\"my lab\"]\n",
            "client_secret = \"Y\" # comment\n",
            "client_id = \"b\"\n",
            "tsg_id = \"2\"\n",
            "future_key = 5\n",
            "[other]\n",
            "ignored = true\n",
        );
        let cfg = parse(raw).unwrap();
        assert_eq!(
            cfg.tenant("lab").unwrap(),
            &tenant("lab", "1", "a@b", Some("X"))
        );
        assert_eq!(
            cfg.tenant("my lab").unwrap(),
            &tenant("my lab", "2", "b", Some("Y"))
        );
        assert_eq!(cfg.tenants.len(), 2);
    }

    #[test]
    fn empty_tenants_table_is_a_config_without_tenants() {
        assert_eq!(parse("[tenants]\n").unwrap().tenants.len(), 0);
    }

    #[test]
    fn schema_errors_say_what_is_wrong_and_where() {
        let cases = [
            ("", "no [tenants] table"),
            ("[other]\nx = 1\n", "no [tenants] table"),
            ("tenants = 3\n", "`tenants` must be a table at line 1, column 11"),
            (
                "[tenants]\nlab = \"x\"\n",
                "must be a table, but the one at line 2, column 7 is not",
            ),
            (
                "[tenants.lab]\nclient_id = \"a\"\nclient_secret = \"X\"\n",
                "the tenant table at line 1 has no `tsg_id`",
            ),
            (
                "[tenants.lab]\ntsg_id = 1234567890\nclient_id = \"a\"\nclient_secret = \"X\"\n",
                "`tsg_id` must be a quoted string at line 2, column 10",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\n[tenants.lab.client_secret]\n",
                "`client_secret` must be a quoted string at line 4, column 1",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\ntsg_id = \"2\"\n",
                "unterminated string; a string must end on the line it starts on at line 2, column 10",
            ),
        ];
        for (raw, expected) in cases {
            let e = parse(raw).unwrap_err();
            assert!(format!("{e:#}").contains(expected), "{raw:?}: {e:#}");
        }
    }

    #[test]
    fn errors_do_not_echo_values_from_the_file() {
        for raw in [
            "API_TOKEN=FAKESECRETVALUE123\n",
            "tenants = \"FAKESECRETVALUE123\"\n",
            "[tenants]\nFAKESECRETVALUE123 = \"FAKESECRETVALUE123\"\n",
            "[tenants.FAKESECRETVALUE123]\ntsg_id = \"FAKESECRETVALUE123\"\n",
            "[tenants.lab]\ntsg_id = 'FAKESECRETVALUE123'\nclient_id = FAKESECRETVALUE123\n",
        ] {
            let e = parse(raw).unwrap_err();
            assert!(!format!("{e:?}").contains("FAKESECRET"), "{e:?}");
        }
    }

    #[test]
    fn strings_that_are_unsafe_to_print_are_rejected_by_position() {
        let cases = [
            (
                "[tenants.\"a\\u001bb\"]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret = \"X\"\n",
                "the tenant name at line 1, column 1 has",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\\n2\"\nclient_id = \"a\"\nclient_secret = \"X\"\n",
                "`tsg_id` at line 2, column 10 has",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\\u202eb\"\nclient_secret = \"X\"\n",
                "`client_id` at line 3, column 13 has",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret = \"X\\u0000\"\n",
                "`client_secret` at line 4, column 17 has",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret = \"X\\tY\"\n",
                "`client_secret` at line 4, column 17 has",
            ),
        ];
        for (raw, expected) in cases {
            let text = format!("{:#}", parse(raw).unwrap_err());
            assert!(text.contains(expected), "{raw:?}: {text}");
            assert!(text.contains("control character"), "{text}");
            assert!(!text.chars().any(crate::text::is_unsafe_for_terminal));
        }
    }

    #[test]
    fn config_dir_prefers_an_absolute_xdg_config_home() {
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(
            config_dir(os("/xdg"), os("/home/u")),
            Some(PathBuf::from("/xdg"))
        );
        assert_eq!(
            config_dir(None, os("/home/u")),
            Some(PathBuf::from("/home/u/.config"))
        );
        assert_eq!(
            config_dir(os(""), os("/home/u")),
            Some(PathBuf::from("/home/u/.config"))
        );
        assert_eq!(
            config_dir(os("relative/dir"), os("/home/u")),
            Some(PathBuf::from("/home/u/.config"))
        );
        assert_eq!(config_dir(os("/xdg"), None), Some(PathBuf::from("/xdg")));
        assert_eq!(config_dir(None, None), None);
        assert_eq!(config_dir(os(""), os("")), None);
        assert_eq!(config_dir(None, os("relative")), None);
    }

    #[test]
    fn an_unknown_tenant_name_is_escaped_in_the_error() {
        let config = Config {
            tenants: BTreeMap::new(),
        };
        let e = config.tenant("a\u{1b}[31mRED\rX").unwrap_err().to_string();
        assert_eq!(e, r"tenant 'a\u{1b}[31mRED\u{d}X' not found in config");
        assert!(!e.chars().any(text::is_unsafe_for_terminal), "{e}");
    }

    /// Review of item 27: the limits of a `region` value. It goes into a
    /// request header, so it is at most 32 lower-case letters, digits, and
    /// `-`.
    #[test]
    fn review_a_region_has_at_most_32_characters_and_no_upper_case_letter() {
        let with = |region: &str| {
            format!(
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret = \"X\"\nregion = \"{region}\"\n"
            )
        };
        let longest = "a".repeat(32);
        let cfg = parse(&with(&longest)).unwrap();
        assert_eq!(
            cfg.tenant("lab").unwrap().region.as_deref(),
            Some(longest.as_str())
        );
        let cfg = parse(&with("us-east-1")).unwrap();
        assert_eq!(
            cfg.tenant("lab").unwrap().region.as_deref(),
            Some("us-east-1")
        );
        for bad in ["a".repeat(33), "DE".to_string(), "Americas".to_string()] {
            let e = format!("{:#}", parse(&with(&bad)).unwrap_err());
            assert!(e.contains("`region`"), "{bad}: {e}");
            assert!(!e.contains(&bad), "the value is not quoted: {e}");
        }
    }
}

/// Tests of the transport security audit of 2026-12-17. Each fails as long
/// as the finding it names stands.
#[cfg(test)]
mod audit {
    use super::*;

    /// `load` names the config path with `Path::display()` and no
    /// `text::printable`. The path comes from `-c` or from
    /// `XDG_CONFIG_HOME`/`HOME`, so an environment that holds an escape
    /// sequence (a shared shell profile, a CI variable) sends it raw to the
    /// terminal in `Error: ...`; every other path the tool prints is escaped.
    #[test]
    fn audit_a_config_path_with_control_characters_is_escaped_in_the_error() {
        let path =
            Path::new("/nonexistent-scmuggler-audit/\u{1b}]0;owned\u{7}\u{202e}/config.toml");
        let err = load(Some(path)).unwrap_err();
        // The `Debug` form puts its "Caused by:" list on lines of its own.
        let unsafe_char = |c: char| c != '\n' && text::is_unsafe_for_terminal(c);
        for text in [format!("{err}"), format!("{err:#}"), format!("{err:?}")] {
            assert!(
                !text.chars().any(unsafe_char),
                "the config path reaches the terminal unescaped: {text:?}"
            );
        }
    }
}

#[cfg(test)]
mod secret_in_file {
    use super::*;
    use crate::scratch::Scratch;

    const SECRET: &str = "example-secret-value";

    fn table(extra: &str) -> String {
        format!("[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\n{extra}")
    }

    #[cfg(unix)]
    fn write(dir: &Scratch, body: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&**dir).unwrap();
        let path = dir.join("config.toml");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn a_secret_in_the_file_is_used() {
        let config = parse(&table(&format!("client_secret = \"{SECRET}\"\n"))).unwrap();
        assert_eq!(
            config.tenant("lab").unwrap().client_secret().unwrap(),
            SECRET
        );
    }

    #[test]
    fn debug_output_never_shows_the_secret() {
        let config = parse(&table(&format!("client_secret = \"{SECRET}\"\n"))).unwrap();
        let shown = format!("{config:?} {:?}", config.tenant("lab").unwrap());
        assert!(!shown.contains(SECRET), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn a_bad_secret_is_refused_without_quoting_it() {
        for (body, says) in [
            ("client_secret = \"  \"\n", "is empty"),
            ("client_secret = 5\n", "must be a quoted string"),
            ("client_secret = \"ab\\u001bcd\"\n", "control character"),
        ] {
            let e = parse(&table(body)).unwrap_err();
            let text = format!("{e:#}");
            assert!(text.contains(says), "{body}: {text}");
            assert!(!text.contains("abcd") && !text.contains("cd\""), "{text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_with_a_secret_that_others_can_read_is_refused() {
        let dir = Scratch::new("config-secret-mode");
        let body = table(&format!("client_secret = \"{SECRET}\"\n"));
        for mode in [0o644, 0o640, 0o604, 0o660, 0o602] {
            let path = write(&dir, &body, mode);
            let e = load(Some(&path)).unwrap_err();
            let text = format!("{e:#}");
            assert!(text.contains("chmod 600"), "{mode:o}: {text}");
            assert!(!text.contains(SECRET), "{text}");
        }
        for mode in [0o600, 0o400] {
            let path = write(&dir, &body, mode);
            let config = load(Some(&path)).unwrap();
            assert_eq!(
                config.tenant("lab").unwrap().client_secret().unwrap(),
                SECRET
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_without_a_secret_may_be_readable_by_others() {
        let dir = Scratch::new("config-no-secret-mode");
        let path = write(&dir, &table(""), 0o644);
        assert!(load(Some(&path)).is_ok());
    }
}

#[cfg(test)]
mod rev37_bugs {
    /// The token endpoint's refusal still tells the user to check "the secret
    /// env var", which scmuggler no longer reads.
    #[test]
    fn a_rejected_token_request_does_not_point_at_an_environment_variable() {
        let e = crate::auth::AuthError::Rejected {
            status: 401,
            body: String::new(),
        };
        let text = e.to_string();
        assert!(!text.contains("env var"), "{text}");
        assert!(text.contains("client_secret"), "{text}");
    }
}

#[cfg(all(test, unix))]
mod rev37_sec {
    use super::*;
    use crate::scratch::Scratch;
    use std::os::unix::fs::PermissionsExt;

    const SECRET: &str = "rev37-very-secret-value";

    fn table(extra: &str) -> String {
        format!("[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\n{extra}")
    }

    fn write(dir: &Path, name: &str, body: &str, mode: u32) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn rev37_sec_a_link_to_a_readable_file_is_refused_and_a_link_to_a_private_one_works() {
        let dir = Scratch::new("rev37-sec-link");
        let body = table(&format!("client_secret = \"{SECRET}\"\n"));
        let open = write(&dir, "open.toml", &body, 0o644);
        let link = dir.join("link.toml");
        std::os::unix::fs::symlink(&open, &link).unwrap();
        let text = format!("{:#}", load(Some(&link)).unwrap_err());
        assert!(
            text.contains("chmod 600") && !text.contains(SECRET),
            "{text}"
        );
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(Some(&link)).is_ok());
    }

    #[test]
    fn rev37_sec_an_acl_that_lets_another_user_read_is_refused() {
        let dir = Scratch::new("rev37-sec-acl");
        let body = table(&format!("client_secret = \"{SECRET}\"\n"));
        let path = write(&dir, "c.toml", &body, 0o600);
        let ok = std::process::Command::new("setfacl")
            .args(["-m", "u:nobody:r"])
            .arg(&path)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return;
        }
        assert!(load(Some(&path)).is_err());
    }

    #[test]
    fn rev37_sec_malformed_secret_lines_never_echo_the_secret() {
        for line in [
            format!("client_secret = \"{SECRET}\n"),
            format!("client_secret = \"{SECRET}\\q\"\n"),
            format!("client_secret = {SECRET}\n"),
            format!("client_secret = \"\"\"{SECRET}\"\"\"\n"),
            format!("client_secret = '{SECRET}\n"),
            format!("client_secret = \"{SECRET}\"\nclient_secret = \"{SECRET}\"\n"),
            format!("client_secret = \"{SECRET}\" trailing\n"),
            format!("client_secret = [\"{SECRET}\"]\n"),
            format!("client_secret.x = \"{SECRET}\"\n"),
            format!("[tenants.lab.client_secret]\nv = \"{SECRET}\"\n"),
            format!("client_secret = \"{SECRET}\\u0007\"\n"),
        ] {
            let e = parse(&table(&line)).unwrap_err();
            for text in [format!("{e}"), format!("{e:#}"), format!("{e:?}")] {
                assert!(!text.contains("rev37"), "{line}: {text}");
                assert!(!text.contains("secret-value"), "{line}: {text}");
            }
        }
    }

    // A secret under a key the schema does not read (a typo, or another
    // table) is not used, so the mode check is skipped and a readable file
    // with the secret in it loads without a word.
    #[test]
    fn rev37_sec_a_mistyped_secret_key_in_a_readable_file_is_not_let_through() {
        let dir = Scratch::new("rev37-sec-typo");
        for extra in [
            format!("client-secret = \"{SECRET}\"\n"),
            format!("clientsecret = \"{SECRET}\"\n"),
            format!("secret = \"{SECRET}\"\n"),
            format!("[other]\nclient_secret = \"{SECRET}\"\n"),
        ] {
            let path = write(&dir, "c.toml", &table(&extra), 0o644);
            assert!(load(Some(&path)).is_err(), "{extra}");
        }
    }

    // The mode is read by path after the content was read, so it can be
    // from another file than the one read. And a directory others can write
    // to lets them swap the file. ssh refuses both.
    #[test]
    fn rev37_sec_a_private_file_in_a_directory_others_can_write_is_refused() {
        let dir = Scratch::new("rev37-sec-dir");
        let body = table(&format!("client_secret = \"{SECRET}\"\n"));
        let path = write(&dir, "c.toml", &body, 0o600);
        std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let result = load(Some(&path));
        std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
    }
}

#[cfg(all(test, unix))]
mod rev37_mut {
    use super::*;
    use crate::scratch::Scratch;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_file_with_a_secret_and_an_execute_bit_for_group_or_others_is_refused() {
        let dir = Scratch::new("config-secret-exec-mode");
        std::fs::create_dir_all(&*dir).unwrap();
        let path = dir.join("config.toml");
        let body = "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\n\
                    client_secret = \"example-secret-value\"\n";
        for mode in [0o610, 0o601] {
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let e = load(Some(&path)).unwrap_err();
            let text = format!("{e:#}");
            assert!(text.contains("chmod 600"), "{mode:o}: {text}");
        }
    }
}
