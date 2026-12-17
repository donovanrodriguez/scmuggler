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
//! client_secret_env = "SCMUGGLER_PROD_SECRET"   # read from env, not stored here;
//!                                              # optional, this name is the default
//!
//! [tenants.lab]
//! tsg_id = "0987654321"
//! client_id = "..."
//! client_secret_env = "SCMUGGLER_LAB_SECRET"
//! region = "americas"   # optional; see `Tenant::region`
//! ```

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
    pub tsg_id: String,
    pub client_id: String,
    /// Name of the environment variable holding the client secret.
    pub client_secret_env: String,
    /// The region the tenant was set up in (`americas`, `de`, ...), for the
    /// APIs that want it in the `x-panw-region` header. Optional.
    pub region: Option<String>,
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
            let tenant = Tenant {
                tsg_id: field("tsg_id")?,
                client_id: field("client_id")?,
                client_secret_env: match fields.get("client_secret_env") {
                    Some(_) => field("client_secret_env")?,
                    None => default_secret_env(name),
                },
                region,
            };
            tenants.insert(name.clone(), tenant);
        }
        Ok(Config { tenants })
    }
}

/// The variable a tenant's client secret is read from when its table has no
/// `client_secret_env`: `SCMUGGLER_<NAME>_SECRET`, with the tenant name in
/// upper case and `_` for every character that is no ASCII letter or digit.
fn default_secret_env(tenant: &str) -> String {
    let name: String = tenant
        .chars()
        .map(|c| match c.is_ascii_alphanumeric() {
            true => c.to_ascii_uppercase(),
            false => '_',
        })
        .collect();
    format!("SCMUGGLER_{name}_SECRET")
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
        let name = &self.client_secret_env;
        let Some(value) = std::env::var_os(name) else {
            bail!("env var {name} is not set");
        };
        // The OsString is dropped here on purpose: an error that carried it
        // would print the secret.
        match value.into_string() {
            Ok(secret) => Ok(secret),
            Err(_) => bail!("env var {name} is not valid UTF-8"),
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
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read config file {shown}"))?;
    parse(&raw).with_context(|| format!("invalid config file {shown}"))
}

fn parse(raw: &str) -> Result<Config> {
    Config::from_toml(&toml::parse(raw)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tenant_without_client_secret_env_reads_a_variable_named_after_it() {
        let config = parse(
            "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\n\
             [tenants.\"us-east.prod 2\"]\ntsg_id = \"2\"\nclient_id = \"b\"\n\
             [tenants.named]\ntsg_id = \"3\"\nclient_id = \"c\"\nclient_secret_env = \"X\"\n",
        )
        .unwrap();
        assert_eq!(
            config.tenant("lab").unwrap().client_secret_env,
            "SCMUGGLER_LAB_SECRET"
        );
        assert_eq!(
            config.tenant("us-east.prod 2").unwrap().client_secret_env,
            "SCMUGGLER_US_EAST_PROD_2_SECRET"
        );
        assert_eq!(config.tenant("named").unwrap().client_secret_env, "X");
        assert_eq!(default_secret_env("é1"), "SCMUGGLER__1_SECRET");
    }

    fn tenant(tsg_id: &str, client_id: &str, env: &str) -> Tenant {
        Tenant {
            tsg_id: tsg_id.into(),
            client_id: client_id.into(),
            client_secret_env: env.into(),
            region: None,
        }
    }

    #[test]
    fn missing_secret_variable_is_reported_by_name() {
        let t = tenant("1", "a", "SCMUGGLER_TEST_SECRET_THAT_IS_NOT_SET");
        let e = t.client_secret().unwrap_err();
        assert_eq!(
            format!("{e:#}"),
            "env var SCMUGGLER_TEST_SECRET_THAT_IS_NOT_SET is not set"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_that_is_not_utf8_is_never_printed() {
        use std::os::unix::ffi::OsStringExt;
        let name = "SCMUGGLER_TEST_SECRET_NOT_UTF8";
        std::env::set_var(name, OsString::from_vec(b"hunter2\xffsecretvalue".to_vec()));
        let e = tenant("1", "a", name).client_secret().unwrap_err();
        std::env::remove_var(name);
        for text in [format!("{e}"), format!("{e:#}"), format!("{e:?}")] {
            assert!(text.contains("is not valid UTF-8"), "{text}");
            assert!(text.contains(name), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
            assert!(!text.contains("secretvalue"), "{text}");
            assert!(!text.contains("not set"), "{text}");
        }
    }

    #[test]
    fn example_config_loads() {
        let cfg = parse(include_str!("../config.example.toml")).unwrap();
        assert_eq!(cfg.tenant_names().collect::<Vec<_>>(), ["lab", "prod"]);
        assert_eq!(
            cfg.tenant("prod").unwrap(),
            &tenant(
                "1234567890",
                "svc-scmuggler@1234567890.iam.panserviceaccount.com",
                "SCMUGGLER_PROD_SECRET"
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
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret_env = \"X\"\n{region}"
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
            "lab.client_secret_env = \"X\"\n",
            "[tenants.\"my lab\"]\n",
            "client_secret_env = \"Y\" # comment\n",
            "client_id = \"b\"\n",
            "tsg_id = \"2\"\n",
            "future_key = 5\n",
            "[other]\n",
            "ignored = true\n",
        );
        let cfg = parse(raw).unwrap();
        assert_eq!(cfg.tenant("lab").unwrap(), &tenant("1", "a@b", "X"));
        assert_eq!(cfg.tenant("my lab").unwrap(), &tenant("2", "b", "Y"));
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
                "[tenants.lab]\nclient_id = \"a\"\nclient_secret_env = \"X\"\n",
                "the tenant table at line 1 has no `tsg_id`",
            ),
            (
                "[tenants.lab]\ntsg_id = 1234567890\nclient_id = \"a\"\nclient_secret_env = \"X\"\n",
                "`tsg_id` must be a quoted string at line 2, column 10",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\n[tenants.lab.client_secret_env]\n",
                "`client_secret_env` must be a quoted string at line 4, column 1",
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
                "[tenants.\"a\\u001bb\"]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret_env = \"X\"\n",
                "the tenant name at line 1, column 1 has",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\\n2\"\nclient_id = \"a\"\nclient_secret_env = \"X\"\n",
                "`tsg_id` at line 2, column 10 has",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\\u202eb\"\nclient_secret_env = \"X\"\n",
                "`client_id` at line 3, column 13 has",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret_env = \"X\\u0000\"\n",
                "`client_secret_env` at line 4, column 21 has",
            ),
            (
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret_env = \"X\\tY\"\n",
                "`client_secret_env` at line 4, column 21 has",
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
                "[tenants.lab]\ntsg_id = \"1\"\nclient_id = \"a\"\nclient_secret_env = \"X\"\nregion = \"{region}\"\n"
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
