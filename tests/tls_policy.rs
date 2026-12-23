//! Certificate verification must not be switchable, and reqwest must stay
//! the only HTTP stack. reqwest and rustls let a caller skip or replace
//! verification, or change the trusted roots, only through the names listed
//! in `needles`, so none of them may appear in `src/`.

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Each name is split so this file would pass its own scan. `danger` covers
/// reqwest's `danger_accept_invalid_certs`, `danger_accept_invalid_hostnames`,
/// their `tls_danger_` spellings, and rustls's `dangerous()`. The last group
/// does not touch verification but would weaken the transport in other ways:
/// writing TLS session keys to a file, or sending requests through a custom
/// connector, socket, resolver, or proxy.
fn needles() -> Vec<String> {
    [
        ["dan", "ger"],
        ["ServerCert", "Verifier"],
        ["custom_", "certificate_verifier"],
        ["tls_backend_", "preconfigured"],
        ["use_preconfigured", "_tls"],
        ["tls_certs", "_only"],
        ["tls_certs", "_merge"],
        ["add_root_", "certificate"],
        ["tls_built_in_", "root_certs"],
        ["tls_", "sni"],
        ["tls_backend_", "native"],
        ["use_native", "_tls"],
        ["ssl", "keylog"],
        ["connector", "_layer"],
        ["unix_", "socket"],
        ["dns_", "resolver"],
        [".resolve", "("],
        [".resolve_to", "_addrs("],
        [".pro", "xy("],
        ["::resolve", "("],
        ["::resolve_to", "_addrs("],
        ["::pro", "xy("],
    ]
    .iter()
    .map(|parts| parts.concat())
    .collect()
}

fn offenders(files: &[PathBuf]) -> Vec<String> {
    let mut found = Vec::new();
    for path in files {
        let text = fs::read_to_string(path).unwrap();
        for needle in needles() {
            if text.contains(needle.as_str()) {
                found.push(format!("{} mentions {needle}", path.display()));
            }
        }
    }
    found
}

#[test]
fn no_source_file_uses_a_verification_escape_hatch() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    assert!(files.len() > 10, "expected to scan the source files");
    let build_script = root.join("build.rs");
    if build_script.exists() {
        files.push(build_script);
    }
    assert_eq!(offenders(&files), Vec::<String>::new());
}

#[test]
fn the_scan_reaches_module_directories_and_knows_the_reqwest_names() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tls_policy_scan");
    let _ = fs::remove_dir_all(&dir);
    let nested = dir.join("net").join("deep");
    fs::create_dir_all(&nested).unwrap();
    fs::write(dir.join("clean.rs"), "fn main() {}\n").unwrap();
    fs::write(nested.join("notes.txt"), needles()[0].as_str()).unwrap();
    fs::write(nested.join("verifier.rs"), needles()[1].as_str()).unwrap();
    let bypasses = [
        ["builder.dan", "ger_accept_invalid_certs(true)"].concat(),
        ["builder.dan", "ger_accept_invalid_hostnames(true)"].concat(),
        ["builder.tls_dan", "ger_accept_invalid_certs(true)"].concat(),
        ["config.dan", "gerous().set_certificate_verifier(v)"].concat(),
        ["builder.tls_backend_", "preconfigured(config)"].concat(),
        ["builder.tls_certs", "_only(certs)"].concat(),
        ["builder.tls_ssl", "keylogfile(true)"].concat(),
        ["builder.connector", "_layer(layer)"].concat(),
        ["builder.unix_", "socket(path)"].concat(),
        ["builder.dns_", "resolver(r)"].concat(),
        ["builder.resolve", "(host, addr)"].concat(),
        ["builder.pro", "xy(p)"].concat(),
    ];
    for (i, line) in bypasses.iter().enumerate() {
        fs::write(nested.join(format!("bypass{i}.rs")), line).unwrap();
    }
    let mut files = Vec::new();
    rust_files(&dir, &mut files);
    files.sort();
    assert_eq!(files.len(), 2 + bypasses.len());
    assert_eq!(files[0], dir.join("clean.rs"));
    assert!(!files.iter().any(|f| f.ends_with("notes.txt")));
    let found = offenders(&files);
    assert!(!found.iter().any(|f| f.contains("clean.rs")), "{found:?}");
    for name in ["verifier.rs", "bypass0", "bypass1", "bypass2", "bypass3"] {
        assert!(found.iter().any(|f| f.contains(name)), "{name}: {found:?}");
    }
    for i in 4..bypasses.len() {
        let name = format!("bypass{i}.rs");
        assert!(found.iter().any(|f| f.contains(&name)), "{name}: {found:?}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

/// Cuts a `#` comment off a manifest line. A `#` inside a quoted string
/// stays.
fn without_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' => return &line[..i],
            None => {}
        }
    }
    line
}

/// Reads a dotted TOML key from the start of `text` and returns its parts
/// without quotes, plus the text after the key. A quoted part with a
/// backslash is refused, because an escape could spell a name the check
/// would not recognize.
fn dotted_key(text: &str) -> Option<(Vec<String>, &str)> {
    let mut parts = Vec::new();
    let mut rest = text.trim_start();
    loop {
        let (part, after) = match rest.chars().next()? {
            q @ ('"' | '\'') => {
                let end = rest[1..].find(q)? + 1;
                let part = &rest[1..end];
                if part.contains('\\') {
                    return None;
                }
                (part, &rest[end + 1..])
            }
            _ => {
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                    .unwrap_or(rest.len());
                if end == 0 {
                    return None;
                }
                (&rest[..end], &rest[end..])
            }
        };
        parts.push(part.to_string());
        rest = after.trim_start();
        match rest.strip_prefix('.') {
            Some(after_dot) => rest = after_dot.trim_start(),
            None => return Some((parts, rest)),
        }
    }
}

#[test]
fn a_comment_is_cut_off_but_a_hash_in_a_string_stays() {
    assert_eq!(without_comment("a = 1 # note"), "a = 1 ");
    assert_eq!(without_comment("# only"), "");
    assert_eq!(without_comment("a = \"x#y\" # z"), "a = \"x#y\" ");
    assert_eq!(without_comment("a = 'x#y' # z"), "a = 'x#y' ");
    assert_eq!(without_comment("a = \"x\\\"#y\" # z"), "a = \"x\\\"#y\" ");
    assert_eq!(without_comment("a = 'x\\' # z"), "a = 'x\\' ");
}

fn is_dependency_table(part: &str) -> bool {
    part.ends_with("dependencies")
}

/// The manifest's direct dependencies and what the reader could not make
/// sense of.
#[derive(Default)]
struct Manifest {
    /// Name and entry text of every direct dependency.
    deps: Vec<(String, String)>,
    /// First part of every table header and key path, for the `[patch]` and
    /// `[replace]` check.
    roots: Vec<String>,
    problems: Vec<String>,
}

/// Reads the dependency entries of a manifest line by line. The full path of
/// a key is its table header plus its own dotted parts, quotes removed, so
/// `[dependencies]`, `["dev-dependencies"]`, `[target.'cfg(unix)'.dependencies]`,
/// `[dependencies.web]`, and a root key such as `dependencies.web = "1"` all
/// lead to an entry named after the part that follows `dependencies`. A
/// dotted key such as `web.package = "x"` is an entry named `web` with the
/// text `package="x"`. Comments are cut off first. Anything that mentions
/// `dependencies` in a form this reader does not understand (an inline table
/// for the whole table, a key with an escape) is reported as a problem, so
/// the check fails instead of skipping it.
fn read_manifest(manifest: &str) -> Manifest {
    let mut out = Manifest::default();
    let mut table: Vec<String> = Vec::new();
    for raw in manifest.lines() {
        let line = without_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let double = header.starts_with('[');
            let close = if double { "]]" } else { "]" };
            let parsed =
                dotted_key(header.trim_start_matches('[')).filter(|(_, rest)| rest.trim() == close);
            let Some((parts, _)) = parsed else {
                out.problems
                    .push(format!("cannot read the table header {line}"));
                table = vec![String::new()];
                continue;
            };
            out.roots.push(parts[0].clone());
            if let Some(i) = parts.iter().position(|p| is_dependency_table(p)) {
                if let Some(name) = parts.get(i + 1) {
                    out.deps.push((name.clone(), String::new()));
                }
            }
            table = parts;
            continue;
        }
        let key_value = dotted_key(line).and_then(|(parts, rest)| {
            rest.strip_prefix('=')
                .map(|value| (parts, value.trim().to_string()))
        });
        let Some((key, value)) = key_value else {
            let in_deps = table.iter().any(|p| is_dependency_table(p));
            match out.deps.last_mut() {
                Some(last) if in_deps => {
                    last.1.push_str(line);
                    last.1.push('\n');
                }
                _ if line.contains("dependencies") => out
                    .problems
                    .push("a line mentions dependencies in a form the check cannot read".into()),
                _ => {}
            }
            continue;
        };
        let path: Vec<String> = table.iter().cloned().chain(key).collect();
        out.roots.push(path[0].clone());
        let Some(i) = path.iter().position(|p| is_dependency_table(p)) else {
            if value.contains("dependencies") {
                out.problems.push(format!(
                    "the value of {} mentions dependencies",
                    path.join(".")
                ));
            }
            continue;
        };
        let Some(name) = path.get(i + 1) else {
            out.problems.push(format!(
                "{} is written as an inline table, which the check cannot read",
                path.join(".")
            ));
            continue;
        };
        let sub = path[i + 2..].join(".");
        if i + 1 < table.len() {
            if let Some(last) = out.deps.last_mut() {
                last.1.push_str(&format!("{sub}={value}\n"));
            }
        } else if sub.is_empty() {
            out.deps.push((name.clone(), value));
        } else {
            out.deps.push((name.clone(), format!("{sub}={value}")));
        }
    }
    out
}

/// The crates the dependency table in CLAUDE.md lists. A new direct
/// dependency fails this test until it is added here and there.
const ALLOWED: [&str; 3] = ["clap", "ctrlc", "reqwest"];

/// The keys of a dependency entry that take the crate from somewhere other
/// than crates.io: a local path, a git repository, another registry, or a
/// workspace table this check does not follow. The entry is cut at every
/// comma and line, so a comma inside a string can give a false alarm, which
/// fails the check instead of passing it.
fn source_keys(spec: &str) -> Vec<&'static str> {
    const SOURCES: [&str; 5] = ["path", "git", "registry", "registry-index", "workspace"];
    let mut found = Vec::new();
    for part in spec.split([',', '\n']) {
        let Some((key, _)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim_matches(|c: char| c.is_whitespace() || "{\"'".contains(c));
        if let Some(source) = SOURCES.iter().find(|s| **s == key) {
            found.push(*source);
        }
    }
    found
}

fn manifest_problems(manifest: &str) -> Vec<String> {
    let Manifest {
        deps,
        roots,
        mut problems,
    } = read_manifest(manifest);
    let mut reqwest_entries = 0;
    for (name, spec) in &deps {
        if !ALLOWED.contains(&name.as_str()) {
            problems.push(format!(
                "{name} is a direct dependency that the policy does not list"
            ));
        }
        if spec.contains('\\') {
            problems.push(format!(
                "the entry of {name} holds a backslash, which the check cannot read"
            ));
        }
        for key in source_keys(spec) {
            problems.push(format!("{name} does not come from crates.io ({key})"));
        }
        let spec: String = spec.split_whitespace().collect();
        let spec = spec.replace('\'', "\"");
        if let Some((_, rest)) = spec.split_once("package=\"") {
            let package = rest.split('"').next().unwrap_or(rest);
            problems.push(format!("{name} is {package} under another name"));
        }
        if name != "reqwest" {
            continue;
        }
        reqwest_entries += 1;
        if !spec.contains("default-features=false") {
            problems.push("reqwest must set default-features = false".to_string());
        }
        let mut features: Vec<&str> = spec
            .split_once("features=[")
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(list, _)| list.split(',').filter(|f| !f.is_empty()).collect())
            .unwrap_or_default();
        features.sort_unstable();
        if features != ["\"blocking\"", "\"rustls\""] {
            problems.push(format!(
                "reqwest must enable exactly the blocking feature and the rustls feature, \
                 found {}",
                features.join(" ")
            ));
        }
    }
    if reqwest_entries == 0 {
        problems.push("reqwest is not a dependency".to_string());
    }
    if manifest.contains("reqwest/") || manifest.contains("reqwest?/") {
        problems.push("the manifest enables a feature of reqwest outside its entry".to_string());
    }
    let patched = roots.iter().any(|r| r == "patch" || r == "replace");
    if patched || manifest.contains("[patch") || manifest.contains("[replace") {
        problems.push("the manifest patches or replaces a crate".to_string());
    }
    problems
}

#[test]
fn reqwest_over_rustls_is_the_only_http_stack_in_the_manifest() {
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    assert_eq!(manifest_problems(&manifest), Vec::<String>::new());
}

#[test]
fn the_manifest_check_catches_a_second_stack_or_another_tls_backend() {
    let good = "[dependencies]\nclap = \"4\"\nreqwest = { version = \"0.13\", \
                default-features = false, features = [\"blocking\", \"rustls\"] }\n";
    assert_eq!(manifest_problems(good), Vec::<String>::new());
    let table = "[dependencies.reqwest]\nversion = \"0.13\"\ndefault-features = false\n\
                 features = [\"blocking\", \"rustls\"]\n\n[profile.release]\nlto = true\n";
    assert_eq!(manifest_problems(table), Vec::<String>::new());
    let commented = "# dependencies of the tool\n[package]\nname = \"x\" # not dependencies\n\n\
                     [dependencies] # runtime\nclap = \"4\" # args\n\
                     reqwest = { version = \"0.13\", default-features = false, \
                     features = [\"blocking\", \"rustls\"] } # HTTP\n";
    assert_eq!(manifest_problems(commented), Vec::<String>::new());
    let cases = [
        (
            "[dependencies]\nclap = \"4\"\n".to_string(),
            "not a dependency",
        ),
        (
            "[dependencies]\nreqwest = { version = \"0.13\", features = [\"blocking\", \"rustls\"] }\n"
                .to_string(),
            "default-features",
        ),
        (
            good.replace("\"rustls\"", "\"native-tls\""),
            "native-tls",
        ),
        (good.replace("\"rustls\"", "\"rustls-no-provider\""), "rustls feature"),
        (
            good.replace("\"rustls\"]", "\"rustls\", \"socks\"]"),
            "socks",
        ),
        (
            good.replace("\"rustls\"]", "\"rustls\", \"http2\"]"),
            "http2",
        ),
        (
            good.replace("\"rustls\"]", "\"rustls\", \"system-proxy\"]"),
            "system-proxy",
        ),
        (good.replace("\"rustls\"]", "\"rustls\", \"gzip\"]"), "gzip"),
        (good.replace("\"blocking\", ", ""), "exactly"),
        (
            format!("{good}web = {{ package = \"ureq\", version = \"3\" }}\n"),
            "web is ureq under another name",
        ),
        (
            format!("{good}\n[dependencies.web]\npackage = \"hyper\"\nversion = \"1\"\n"),
            "web is hyper under another name",
        ),
        (
            format!("{good}web = {{ package = \"reqwest\", version = \"0.12\" }}\n"),
            "web is reqwest under another name",
        ),
        (format!("{good}ureq = \"3\"\n"), "ureq"),
        (format!("{good}rustls = \"0.23\"\n"), "rustls is a direct"),
        (format!("{good}\n[dev-dependencies]\nhyper = \"1\"\n"), "hyper"),
        (
            format!("{good}\n[dependencies.openssl]\nversion = \"0.10\"\n"),
            "openssl",
        ),
        (
            format!("{good}\n[patch.crates-io]\nreqwest = {{ path = \"x\" }}\n"),
            "patches",
        ),
        (
            format!("{good}\n[target.'cfg(unix)'.dependencies.ureq]\nversion = \"3\"\n"),
            "ureq is a direct",
        ),
        (format!("{good}ureq.version = \"3\"\n"), "ureq is a direct"),
        (format!("{good}'ureq' = \"3\"\n"), "ureq is a direct"),
        (
            format!("{good}\n[features]\ndefault = [\"reqwest/native-tls\", \"reqwest/socks\"]\n"),
            "feature of reqwest",
        ),
        (
            format!("{good}\n[features]\nextra = [\"reqwest?/http2\"]\n"),
            "feature of reqwest",
        ),
        (
            format!(
                "{good}\n[target.'cfg(unix)'.dependencies]\nreqwest = {{ version = \"0.13\", \
                 features = [\"native-tls\"] }}\n"
            ),
            "native-tls",
        ),
        (
            format!(
                "{good}\n[target.'cfg(unix)'.dependencies.web]\npackage = \"ureq\"\n\
                 version = \"3\"\n"
            ),
            "web is ureq under another name",
        ),
        (
            format!("{good}web.package = \"ureq\"\nweb.version = \"3\"\n"),
            "web is ureq under another name",
        ),
        (
            format!("{good}clap2 = {{ package = 'ureq', version = \"3\" }}\n"),
            "clap2 is ureq under another name",
        ),
        (format!("{good}hyper-tls = \"0.6\"\n"), "hyper-tls is a direct"),
        (format!("{good}http-req = \"0.14\"\n"), "http-req is a direct"),
        (
            good.replace("clap = \"4\"", "clap = { package = \"ureq\", version = \"3\" }"),
            "clap is ureq under another name",
        ),
        (
            format!("{good}\n[dev-dependencies] # test only\nureq = \"3\"\n"),
            "ureq is a direct",
        ),
        (
            format!("{good}\n[\"dev-dependencies\"]\nureq = \"3\"\n"),
            "ureq is a direct",
        ),
        (
            format!("{good}\n['build-dependencies']\nureq = \"3\"\n"),
            "ureq is a direct",
        ),
        (
            format!("{good}\n[ target . 'cfg(unix)' . \"dependencies\" ]\nureq = \"3\"\n"),
            "ureq is a direct",
        ),
        (format!("dependencies.ureq = \"3\"\n{good}"), "ureq is a direct"),
        (
            format!("\"dependencies\".ureq = \"3\"\n{good}"),
            "ureq is a direct",
        ),
        (
            format!("target.'cfg(unix)'.dependencies.ureq = \"3\"\n{good}"),
            "ureq is a direct",
        ),
        (
            format!("{good}\n[target]\n'cfg(unix)'.dependencies.ureq = \"3\"\n"),
            "ureq is a direct",
        ),
        (
            "[dependencies]\nreqwest = { version = \"0.13\", features = [\"blocking\", \
             \"rustls\"] } # default-features=false\n"
                .to_string(),
            "default-features",
        ),
        (
            "[dependencies]\nreqwest = { version = \"0.13\", default-features = false, \
             features = [\"blocking\", \"rustls\", \"socks\" # ]\n] }\n"
                .to_string(),
            "socks",
        ),
        (
            format!("dev-dependencies = {{ ureq = \"3\" }}\n{good}"),
            "inline table",
        ),
        (
            format!("target.'cfg(unix)' = {{ dependencies = {{ ureq = \"3\" }} }}\n{good}"),
            "mentions dependencies",
        ),
        (
            format!("{good}\n[\"dev-\\u0064ependencies\"]\nureq = \"3\"\n"),
            "cannot read the table header",
        ),
        (
            format!("{good}\n[\"patch\".crates-io]\nreqwest = {{ path = \"x\" }}\n"),
            "patches",
        ),
        (
            format!("patch.crates-io.reqwest = {{ path = \"x\" }}\n{good}"),
            "patches",
        ),
        (
            format!("{good}\n[workspace.dependencies]\nureq = \"3\"\n"),
            "ureq is a direct",
        ),
        (
            format!("{good}web = {{ version = \"1#\", package = \"ureq\" }}\n"),
            "web is ureq under another name",
        ),
        (
            format!("{good}web = {{ version = '1#', package = \"ureq\" }}\n"),
            "web is ureq under another name",
        ),
        (
            good.replace("version = \"0.13\"", "path = \"../reqwest\""),
            "reqwest does not come from crates.io (path)",
        ),
        (
            good.replace(
                "version = \"0.13\"",
                "git = 'https://example.invalid/reqwest', rev = \"abc\"",
            ),
            "reqwest does not come from crates.io (git)",
        ),
        (
            good.replace("version = \"0.13\"", "version = \"0.13\", registry = \"mine\""),
            "reqwest does not come from crates.io (registry)",
        ),
        (
            good.replace(
                "version = \"0.13\"",
                "version = \"0.13\", registry-index = \"https://example.invalid/index\"",
            ),
            "reqwest does not come from crates.io (registry-index)",
        ),
        (
            good.replace("clap = \"4\"", "clap = { path = \"vendor/clap\" }"),
            "clap does not come from crates.io (path)",
        ),
        (
            good.replace("clap = \"4\"", "clap.git = \"https://example.invalid/clap\""),
            "clap does not come from crates.io (git)",
        ),
        (
            good.replace("clap = \"4\"", "clap = { workspace = true }"),
            "clap does not come from crates.io (workspace)",
        ),
        (
            "[dependencies]\nclap = \"4\"\n\n[dependencies.reqwest]\npath = \"x\"\n\
             default-features = false\nfeatures = [\"blocking\", \"rustls\"]\n"
                .to_string(),
            "reqwest does not come from crates.io (path)",
        ),
    ];
    for (manifest, word) in cases {
        let problems = manifest_problems(&manifest);
        assert!(
            problems.iter().any(|p| p.contains(word)),
            "{word}: {problems:?}"
        );
    }
}

/// The wiring that no test can observe without a socket: the client builder
/// settings, and the lines of `send` that execute the request `build_request`
/// made (which has unit tests) and hand the response's own status, headers,
/// and body to `receive` (which has unit tests) with the real limit and a
/// deadline that starts before the request is sent.
#[test]
fn the_client_builder_and_send_keep_their_limits() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let transport = fs::read_to_string(root.join("src/reqwest_transport.rs")).unwrap();
    let code: String = transport.split_whitespace().collect();
    for required in [
        ".redirect(reqwest::redirect::Policy::none())",
        ".https_only(true)",
        ".retry(reqwest::retry::never())",
        ".connect_timeout(CONNECT_TIMEOUT)",
        ".timeout(TOTAL_TIMEOUT)",
        ".pool_max_idle_per_host(idle)",
        "letidle=matchreads_only{true=>1,false=>0,};",
        "pubfnnew()->Result<Self,HttpError>{Self::build(false)}",
        "pubfnfor_reads()->Result<Self,HttpError>{Self::build(true)}",
        "ifself.reads_only&&req.method!=Method::Get{returnErr(HttpError::InvalidRequest(",
        ".user_agent(USER_AGENT)",
        "constUSER_AGENT:&str=concat!(\"scmuggler/\",env!(\"CARGO_PKG_VERSION\"));",
        "letrequest=self.build_request(req)?;letdeadline=Instant::now()+TOTAL_TIMEOUT;\
         letresp=self.http.execute(request).map_err(|e|classify(&ErrorFacts::of(&e)))?;",
        ".pool_max_idle_per_host(idle).build().map_err(|e|build_failure(&ErrorFacts::of(&e)))?;",
        "ifletSome(inner)=e.get_ref().and_then(|inner|inner.downcast_ref::<reqwest::Error>())\
         {returnclassify(&ErrorFacts::of(inner));}",
        "let(messages,io_kinds)=walk_chain(e.source());ErrorFacts{builder:e.is_builder(),\
         timeout:e.is_timeout(),connect:e.is_connect(),body:e.is_body()||e.is_decode(),\
         messages,io_kinds,}",
        "Err(e)=>returnErr(from_read_error(&e)),",
        "letstatus=resp.status().as_u16();letheaders=plain_headers(resp.headers());\
         letlength=resp.content_length();",
        "receive(status,headers,length,resp,self.max_body,||{Instant::now()>=deadline})}",
        "max_body:MAX_BODY_BYTES,",
        "check_head(status,&headers,content_length,max_body)?;\
         letbody=read_capped(body,max_body,expired)?;",
    ] {
        assert!(code.contains(required), "missing {required}");
    }
    for once in [
        ".pool_max_idle_per_host(",
        "Self::build(true)",
        "reads_only:bool,",
        ".timeout(",
        ".connect_timeout(",
        "letdeadline=",
        "letstatus=",
        ".execute(",
    ] {
        assert_eq!(code.matches(once).count(), 1, "{once} must appear once");
    }
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    for path in files {
        let text: String = fs::read_to_string(&path)
            .unwrap()
            .split_whitespace()
            .collect();
        for banned in ["Policy::limited", "Policy::custom", "https_only(false)"] {
            assert!(
                !text.contains(banned),
                "{} mentions {banned}",
                path.display()
            );
        }
        if !path.ends_with("reqwest_transport.rs") {
            assert!(
                !text.contains("reqwest::"),
                "{} uses reqwest directly",
                path.display()
            );
        }
    }
}

#[test]
fn a_dependency_entry_with_an_escape_fails_the_manifest_check() {
    let inline = "[dependencies]\nclap = \"4\"\nreqwest = { version = \"0.13\", \
                  default-features = false, features = [\"blocking\", \"rustls\"], \
                  \"g\\u0069t\" = \"https://example.invalid/r\" }\n";
    let table = "[dependencies]\nclap = \"4\"\n[dependencies.reqwest]\nversion = \"0.13\"\n\
                 default-features = false\nfeatures = [\"blocking\", \"rustls\"]\n\
                 \"p\\u0061th\" = \"../r\"\n";
    let renamed = "[dependencies]\nreqwest = { version = \"0.13\", default-features = false, \
                   features = [\"blocking\", \"rustls\"] }\n\
                   clap = { version = \"4\", \"p\\u0061ckage\" = \"other\" }\n";
    for manifest in [inline, table, renamed] {
        let problems = manifest_problems(manifest);
        assert!(
            problems.iter().any(|p| p.contains("backslash")),
            "{manifest}: {problems:?}"
        );
    }
}

/// Cargo can also take a crate from another source through a config file
/// or record one in the lockfile, without a change to `Cargo.toml`.
#[test]
fn no_cargo_config_or_lockfile_entry_replaces_a_crate_source() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for name in [".cargo/config.toml", ".cargo/config"] {
        assert!(
            root.join(name).symlink_metadata().is_err(),
            "{name} exists; a Cargo config file can patch or replace crate sources"
        );
    }
    let lock = fs::read_to_string(root.join("Cargo.lock")).unwrap();
    assert_eq!(lock_problems(&lock), Vec::<String>::new());
}

/// Every `source` line of a lockfile that is not the crates.io index, and
/// every package without a `source` line other than scmuggler itself. Cargo
/// writes no `source` for a package it took from a local path, which a
/// `[patch]` or `paths` override in a config file outside the repo can cause.
fn lock_problems(lock: &str) -> Vec<String> {
    const CRATES_IO: &str = "source = \"registry+https://github.com/rust-lang/crates.io-index\"";
    let mut problems: Vec<String> = lock
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("source") && *line != CRATES_IO)
        .map(|line| format!("the lockfile has a package from another source: {line}"))
        .collect();
    for block in lock.split("[[package]]").skip(1) {
        let lines: Vec<&str> = block.lines().map(str::trim).collect();
        let name = lines
            .iter()
            .find_map(|line| line.strip_prefix("name = "))
            .unwrap_or("(no name)");
        let sourced = lines.iter().any(|line| line.starts_with("source"));
        if !sourced && name != "\"scmuggler\"" {
            problems.push(format!(
                "the lockfile has a package without a source (a local path): {name}"
            ));
        }
    }
    problems
}

#[test]
fn the_lockfile_check_catches_a_git_or_other_registry_source() {
    let good = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\
                source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    assert_eq!(lock_problems(good), Vec::<String>::new());
    for source in [
        "git+https://example.invalid/r#abc",
        "registry+https://example.invalid/index",
        "sparse+https://example.invalid/index/",
    ] {
        let bad = format!("{good}\n[[package]]\nname = \"b\"\nsource = \"{source}\"\n");
        assert_eq!(lock_problems(&bad).len(), 1, "{source}");
    }
}

#[test]
fn the_lockfile_check_catches_a_package_without_a_source() {
    let good = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\
                source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
                [[package]]\nname = \"scmuggler\"\nversion = \"0.1.0\"\n\
                dependencies = [\n \"a\",\n]\n";
    assert_eq!(lock_problems(good), Vec::<String>::new());
    let bad = format!("{good}\n[[package]]\nname = \"reqwest\"\nversion = \"0.13.5\"\n");
    assert_eq!(
        lock_problems(&bad),
        ["the lockfile has a package without a source (a local path): \"reqwest\""]
    );
}

/// Transport audit of 2026-12-17. The scan matches `.proxy(` and
/// `.resolve(` with the leading dot, so the same builder calls written as
/// associated functions (`ClientBuilder::proxy(builder, p)`, which compiles
/// and does the same) pass it, also in `src/reqwest_transport.rs`, the one
/// file that may name `reqwest::`.
#[test]
fn audit_a_builder_call_written_as_an_associated_function_is_caught() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tls_policy_audit_ufcs");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let calls = [
        ["let b = ClientBuilder::pro", "xy(b, p);"].concat(),
        [
            "let b = reqwest::blocking::ClientBuilder::resolve",
            "(b, host, addr);",
        ]
        .concat(),
    ];
    for (i, line) in calls.iter().enumerate() {
        fs::write(dir.join(format!("ufcs{i}.rs")), line).unwrap();
    }
    let mut files = Vec::new();
    rust_files(&dir, &mut files);
    let found = offenders(&files);
    fs::remove_dir_all(&dir).unwrap();
    for i in 0..calls.len() {
        let name = format!("ufcs{i}.rs");
        assert!(found.iter().any(|f| f.contains(&name)), "{name}: {found:?}");
    }
}
