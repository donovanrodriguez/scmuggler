//! Keeps the user docs (README.md and docs/*.md) and CLAUDE.md in step with
//! the binary: every command and flag the docs show must exist, every command
//! and flag the binary has must be in the docs, the docs hold no em dash,
//! every relative link points at a file and heading that exist, and
//! README.md stays short.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

const EM_DASH: char = '\u{2014}';

/// Flags of other tools that the docs may show.
const FOREIGN_FLAGS: [&str; 5] = [
    "--release",
    "--path",
    "--all-targets",
    "--check",
    "--ignored",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path = root().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The maintainer's notebook: `CLAUDE.md` and every Markdown file of
/// `notes/`, in name order. It is not in the repository (`.gitignore`), so a
/// clone has none, and the checks that read it only run where it is.
fn claude_md() -> Option<String> {
    let Ok(mut text) = std::fs::read_to_string(root().join("CLAUDE.md")) else {
        eprintln!("CLAUDE.md is not here; the checks that read it are skipped");
        return None;
    };
    for file in note_files() {
        text.push('\n');
        text.push_str(&read(&file));
    }
    Some(text)
}

fn note_files() -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(root().join("notes")) else {
        return Vec::new();
    };
    let mut files: Vec<String> = dir
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".md"))
        .map(|name| format!("notes/{name}"))
        .collect();
    files.sort();
    files
}

/// `CLAUDE.md` is loaded into every session of the assistant, so its details
/// belong in `notes/`.
#[test]
fn claude_md_stays_small_and_names_every_note() {
    let Ok(text) = std::fs::read_to_string(root().join("CLAUDE.md")) else {
        return;
    };
    assert!(text.len() < 20_000, "CLAUDE.md has {} bytes", text.len());
    for file in note_files() {
        assert!(text.contains(&format!("`{file}`")), "no word on {file}");
    }
}

/// The user docs as paths relative to the repo root: `README.md` and every
/// Markdown file directly under `docs/`, in name order.
fn doc_files() -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(root().join("docs"))
        .expect("read docs/")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".md"))
        .map(|name| format!("docs/{name}"))
        .collect();
    files.sort();
    assert!(files.len() >= 5, "found only {files:?} under docs/");
    files.insert(0, "README.md".to_string());
    files
}

/// Every user doc with its text.
fn docs() -> Vec<(String, String)> {
    doc_files()
        .into_iter()
        .map(|file| {
            let text = read(&file);
            (file, text)
        })
        .collect()
}

/// The code pieces of every user doc, each file read on its own so that a
/// fence in one file cannot swallow the next.
fn doc_code_pieces() -> Vec<String> {
    docs()
        .iter()
        .flat_map(|(_, text)| code_pieces(text))
        .collect()
}

fn help(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(args)
        .arg("--help")
        .output()
        .expect("run scmuggler");
    assert!(out.status.success(), "{args:?} --help failed");
    String::from_utf8(out.stdout).unwrap()
}

/// The `--long` flags in a piece of text.
fn flags_in(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = text;
    while let Some(at) = rest.find("--") {
        let before = rest[..at].chars().next_back();
        let tail = &rest[at + 2..];
        let len = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .unwrap_or(tail.len());
        let name = tail[..len].trim_end_matches('-');
        let starts_a_word = before.is_none_or(|c| !(c.is_alphanumeric() || c == '-'));
        if starts_a_word && name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            found.insert(format!("--{name}"));
        }
        rest = &tail[len.max(1).min(tail.len())..];
    }
    found
}

/// The subcommands the top-level help lists, without `help`.
fn subcommands() -> Vec<String> {
    let text = help(&[]);
    let listed: Vec<String> = text
        .lines()
        .skip_while(|l| l.trim() != "Commands:")
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .filter(|name| name != "help")
        .collect();
    assert!(listed.len() >= 7, "could not read the commands from {text}");
    listed
}

/// Every subcommand with the long flags its own help shows.
fn cli() -> BTreeMap<String, BTreeSet<String>> {
    subcommands()
        .into_iter()
        .map(|name| {
            let flags = flags_in(&help(&[&name]));
            (name, flags)
        })
        .collect()
}

/// The code in a Markdown text: the lines of fenced blocks and the inline
/// spans between backticks.
fn code_pieces(markdown: &str) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut prose = String::new();
    let mut fenced = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        } else if fenced {
            pieces.push(line.to_string());
        } else {
            prose.push_str(line);
            prose.push(' ');
        }
    }
    pieces.extend(prose.split('`').skip(1).step_by(2).map(str::to_string));
    pieces
}

/// The scmuggler invocation in a piece of code, without a trailing comment
/// or pipe: the words after the program name.
fn invocation(piece: &str) -> Option<Vec<String>> {
    let piece = piece.split(" #").next().unwrap_or(piece);
    let piece = piece.split(" | ").next().unwrap_or(piece);
    let words: Vec<&str> = piece.split_whitespace().collect();
    let at = words
        .iter()
        .position(|w| w.rsplit('/').next() == Some("scmuggler"))?;
    Some(words[at + 1..].iter().map(|w| w.to_string()).collect())
}

/// Like `invocation`, and also reads a piece that starts with a subcommand
/// and holds a flag (`export --folder X`), where the program name is left out.
fn command_line(piece: &str, commands: &[String]) -> Option<Vec<String>> {
    if let Some(words) = invocation(piece) {
        return Some(words);
    }
    let words: Vec<String> = piece.split_whitespace().map(str::to_string).collect();
    let starts_with_command = words.first().is_some_and(|w| commands.contains(w));
    let has_flag = words.iter().skip(1).any(|w| w.starts_with('-'));
    (starts_with_command && has_flag).then_some(words)
}

/// The short flags (`-c`) a help text lists.
fn short_flags_in(help: &str) -> BTreeSet<String> {
    help.lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(|word| word.trim_end_matches(',').trim_end_matches("..."))
        .filter(|word| is_short_flag(word))
        .map(str::to_string)
        .collect()
}

fn is_short_flag(word: &str) -> bool {
    let mut chars = word.chars();
    chars.next() == Some('-')
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.next().is_none()
}

/// The short flags in the words of a command line, in order.
fn short_flags_of(words: &[String]) -> Vec<String> {
    words.iter().filter(|w| is_short_flag(w)).cloned().collect()
}

#[test]
fn the_docs_hold_no_em_dash() {
    let mut files = doc_files();
    files.extend(
        [
            "config.example.toml",
            "tests/fixtures/README.md",
            "tests/fixtures/api/README.md",
        ]
        .map(str::to_string),
    );
    if claude_md().is_some() {
        files.push("CLAUDE.md".to_string());
        files.extend(note_files());
    }
    for file in &files {
        let text = read(file);
        let lines: Vec<usize> = text
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains(EM_DASH))
            .map(|(i, _)| i + 1)
            .collect();
        assert!(lines.is_empty(), "{file} has an em dash on lines {lines:?}");
    }
}

#[test]
fn every_scmuggler_command_line_in_the_docs_uses_real_commands_and_flags() {
    let cli = cli();
    let commands = subcommands();
    let global = flags_in(&help(&[]));
    let global_short = short_flags_in(&help(&[]));
    let mut seen = 0;
    for piece in doc_code_pieces() {
        let Some(words) = command_line(&piece, &commands) else {
            continue;
        };
        let Some(first) = words.iter().find(|w| !w.starts_with('-')) else {
            for flag in flags_in(&words.join(" ")) {
                assert!(global.contains(&flag), "`{piece}`: no global flag {flag}");
            }
            for flag in short_flags_of(&words) {
                assert!(
                    global_short.contains(&flag),
                    "`{piece}`: no global flag {flag}"
                );
            }
            continue;
        };
        let after_config = words
            .iter()
            .position(|w| w == "-c" || w == "--config")
            .map(|at| at + 2)
            .unwrap_or(0);
        let command = words
            .iter()
            .skip(after_config)
            .find(|w| !w.starts_with('-'))
            .unwrap_or(first);
        let flags = cli
            .get(command.as_str())
            .unwrap_or_else(|| panic!("`{piece}`: scmuggler has no command `{command}`"));
        for flag in flags_in(&words.join(" ")) {
            assert!(
                flags.contains(&flag),
                "`{piece}`: `scmuggler {command}` has no flag {flag}"
            );
        }
        let short = short_flags_in(&help(&[command.as_str()]));
        for flag in short_flags_of(&words) {
            assert!(
                short.contains(&flag) || global_short.contains(&flag),
                "`{piece}`: `scmuggler {command}` has no flag {flag}"
            );
        }
        seen += 1;
    }
    assert!(seen >= 10, "found only {seen} scmuggler command lines");
}

#[test]
fn every_flag_the_docs_mention_exists() {
    let mut known: BTreeSet<String> = cli().into_values().flatten().collect();
    known.extend(flags_in(&help(&[])));
    known.extend(FOREIGN_FLAGS.iter().map(|f| f.to_string()));
    for (file, text) in docs() {
        let unknown: Vec<String> = flags_in(&text)
            .into_iter()
            .filter(|f| !known.contains(f))
            .collect();
        assert!(
            unknown.is_empty(),
            "{file} names flags that do not exist: {unknown:?}"
        );
    }
}

/// The flags every command takes. The docs need a command line with each.
const GLOBAL_FLAGS: [&str; 6] = ["--config", "--trace-file", "-v", "-vv", "-vvv", "-vvvv"];

#[test]
fn the_docs_show_every_command_and_flag() {
    let all: String = docs().into_iter().map(|(_, text)| text).collect();
    let pieces = doc_code_pieces();
    let mut missing = Vec::new();
    for (command, flags) in cli() {
        let lines: Vec<Vec<String>> = pieces
            .iter()
            .filter_map(|p| invocation(p))
            .filter(|words| words.contains(&command))
            .collect();
        if lines.is_empty() {
            missing.push(format!("scmuggler {command}"));
        }
        for flag in flags {
            // A global flag needs one example, not one for each command.
            if flag == "--help" || GLOBAL_FLAGS.contains(&flag.as_str()) {
                continue;
            }
            if !lines.iter().any(|words| words.contains(&flag)) {
                missing.push(format!("scmuggler {command} {flag}"));
            }
        }
    }
    for global in ["--version", "--help"] {
        if !all.contains(global) {
            missing.push(global.to_string());
        }
    }
    for global in GLOBAL_FLAGS {
        let shown = pieces
            .iter()
            .filter_map(|p| invocation(p))
            .any(|words| words.iter().any(|w| w == global));
        if !shown {
            missing.push(global.to_string());
        }
    }
    assert!(
        missing.is_empty(),
        "README.md and docs/ have no example of: {missing:#?}"
    );
}

#[test]
fn the_example_config_loads_and_the_readme_points_at_it() {
    // The example holds a placeholder client_secret, so scmuggler takes it
    // only from a file its owner alone can read, as a real config.
    let example = Path::new(env!("CARGO_TARGET_TMPDIR")).join("config.example.toml");
    let _ = std::fs::remove_file(&example);
    std::fs::copy(root().join("config.example.toml"), &example).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&example, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .arg("--config")
        .arg(&example)
        .arg("tenants")
        .output()
        .expect("run scmuggler");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "lab\nprod\n");
    assert!(read("README.md").contains("config.example.toml"));
}

fn rust_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".rs"))
        .collect();
    names.sort();
    names
}

#[test]
fn claude_md_names_every_source_and_test_file() {
    let Some(text) = claude_md() else { return };
    let mut missing = Vec::new();
    for dir in ["src", "tests"] {
        for name in rust_files(&root().join(dir)) {
            let path = format!("{dir}/{name}");
            if !text.contains(&format!("`{path}`")) {
                missing.push(path);
            }
        }
    }
    assert!(
        missing.is_empty(),
        "CLAUDE.md does not describe {missing:?}"
    );
}

#[test]
fn every_roadmap_item_in_claude_md_has_a_status() {
    let Some(text) = claude_md() else { return };
    let roadmap = text
        .split("\n## Roadmap\n")
        .nth(1)
        .expect("CLAUDE.md has a Roadmap section");
    let roadmap = roadmap.split("\n## ").next().unwrap();
    let mut items = 0;
    for line in roadmap.lines() {
        let entry = line.trim_start();
        let number: String = entry
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if number.is_empty() || !number.ends_with('.') {
            continue;
        }
        items += 1;
        let rest = entry[number.len()..].trim_start();
        assert!(
            rest.starts_with("**Done") || rest.starts_with("**Open"),
            "roadmap item {number} has no status"
        );
    }
    assert!(items >= 16, "found only {items} roadmap items");
}

#[test]
fn flags_in_reads_long_flags_only() {
    let found = flags_in("use --map-folder A=B, `--yes`, a--b, -c, --- x, and --apply.");
    let expected: BTreeSet<String> = ["--apply", "--map-folder", "--yes"]
        .iter()
        .map(|f| f.to_string())
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn invocation_cuts_comments_and_pipes() {
    assert_eq!(
        invocation("X=1 scmuggler diff a b | head -1   # note --nope"),
        Some(vec!["diff".to_string(), "a".to_string(), "b".to_string()])
    );
    assert_eq!(invocation("cargo build --release"), None);
}

#[test]
fn flags_in_reads_upper_case_and_digit_flags() {
    let found = flags_in("try --Force and --2fa, not |---|---| or a --> b");
    let expected: BTreeSet<String> = ["--2fa", "--Force"].iter().map(|f| f.to_string()).collect();
    assert_eq!(found, expected);
}

#[test]
fn code_pieces_follows_a_span_over_a_line_break() {
    let text = "Run `scmuggler export\n--help` first, then `scmuggler --version` here.\n\n```\n$ scmuggler tenants\n```\nand `x`.";
    assert_eq!(
        code_pieces(text),
        vec![
            "$ scmuggler tenants".to_string(),
            "scmuggler export --help".to_string(),
            "scmuggler --version".to_string(),
            "x".to_string(),
        ]
    );
}

#[test]
fn invocation_finds_the_program_behind_a_path() {
    assert_eq!(
        invocation("$ ./target/release/scmuggler frobnicate --tenant x"),
        Some(vec![
            "frobnicate".to_string(),
            "--tenant".to_string(),
            "x".to_string()
        ])
    );
}

#[test]
fn invocation_reads_a_span_that_starts_with_a_command() {
    let commands = vec!["export".to_string(), "diff".to_string()];
    assert_eq!(
        command_line("export --apply --yes", &commands),
        Some(vec![
            "export".to_string(),
            "--apply".to_string(),
            "--yes".to_string()
        ])
    );
    assert_eq!(command_line("exported_at: x", &commands), None);
    assert_eq!(command_line("diff", &commands), None);
}

#[test]
fn short_flags_are_read_from_help_and_from_a_command_line() {
    let known =
        short_flags_in("Options:\n  -c, --config <FILE>  Path\n  -h, --help\n  -V, --version\n");
    let expected: BTreeSet<String> = ["-V", "-c", "-h"].iter().map(|f| f.to_string()).collect();
    assert_eq!(known, expected);
    let words: Vec<String> = ["export", "-t", "x", "-c", "--out", "-"]
        .iter()
        .map(|w| w.to_string())
        .collect();
    assert_eq!(
        short_flags_of(&words),
        vec!["-t".to_string(), "-c".to_string()]
    );
}

/// The calls that declare a registry entry with a literal name and path:
/// `collection(..)` and the two helpers of roadmap item 19.
const ENTRY_OPENERS: [&str; 3] = ["collection(", "device_setting(", "mobile_agent("];

/// The registry as the source declares it: `(name, path)` of every
/// `collection(..)`, `device_setting(..)`, and `mobile_agent(..)` call, of
/// the two security rulebases, and of every `rulebase(..)` call.
fn registry_in_the_source() -> Vec<(String, String)> {
    let source = read("src/client/registry.rs");
    let source = source.split("#[cfg(test)]\nmod tests {").next().unwrap();
    let mut found = Vec::new();
    for opener in ENTRY_OPENERS {
        let mut rest = source;
        while let Some(at) = rest.find(opener) {
            rest = &rest[at + opener.len()..];
            let mut strings = rest.split('"');
            let (before, name, between, path) = (
                strings.next().unwrap_or_default(),
                strings.next().unwrap_or_default(),
                strings.next().unwrap_or_default(),
                strings.next().unwrap_or_default(),
            );
            let only_space = |s: &str| s.chars().all(|c| c.is_whitespace() || c == ',');
            if only_space(before) && only_space(between) && path.starts_with("/config/") {
                found.push((name.to_string(), path.to_string()));
            }
        }
    }
    for rulebase in ["security-rules", "security-rules-post"] {
        assert!(
            source.contains(&format!("rules(\"{rulebase}\"")),
            "{rulebase}"
        );
        found.push((
            rulebase.to_string(),
            "/config/security/v1/security-rules".to_string(),
        ));
    }
    // `rulebase("name", PATH_CONSTANT, PRE)`: the path is a constant.
    let mut rest = source;
    while let Some(at) = rest.find("rulebase(") {
        rest = &rest[at + "rulebase(".len()..];
        let call = rest.split(')').next().unwrap_or_default();
        let mut parts = call.split(',').map(str::trim);
        let (name, constant) = (
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
        );
        let quoted = name.len() > 2 && name.starts_with('"') && name.ends_with('"');
        let is_constant =
            !constant.is_empty() && constant.chars().all(|c| c.is_ascii_uppercase() || c == '_');
        if !quoted || !is_constant {
            continue;
        }
        let declared = format!("const {constant}: &str = \"");
        let path = source
            .split(&declared)
            .nth(1)
            .and_then(|after| after.split('"').next())
            .unwrap_or_else(|| panic!("no path constant {constant}"));
        found.push((name.trim_matches('"').to_string(), path.to_string()));
    }
    found
}

/// What the source says about each entry of the registry besides its name
/// and path: the folder name it is asked by (`listed` or `config`) and its
/// rulebase kind (`moves`, `no move`, or `-` for a collection that is no
/// rulebase). The block read holds `EXPORT_PATHS`, `SHAPED_PATHS`, and
/// `ON_REQUEST_PATHS`.
fn registry_columns_in_the_source() -> Vec<(String, String, String)> {
    let source = read("src/client/registry.rs");
    let from = source.find("pub const EXPORT_PATHS").expect("EXPORT_PATHS");
    let to = source
        .find("pub fn default_collections")
        .expect("default_collections");
    let block = &source[from..to];
    let mut starts: Vec<(usize, &str, String)> = Vec::new();
    for opener in ["rulebase(", "rules("].into_iter().chain(ENTRY_OPENERS) {
        let mut at = 0;
        while let Some(found) = block[at..].find(opener) {
            let begin = at + found;
            at = begin + opener.len();
            // `rulebase(` and `rules(` must not be the tail of another word.
            let before = block[..begin].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let rest = block[at..].trim_start();
            if let Some(name) = rest.strip_prefix('"').and_then(|r| r.split('"').next()) {
                starts.push((begin, opener, name.to_string()));
            }
        }
    }
    starts.sort();
    let mut found = Vec::new();
    for (i, (begin, opener, name)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(block.len(), |next| next.0);
        let entry = &block[*begin..end];
        // Every device setting is asked by the listed folder name.
        let listed = entry.contains(".by_listed_folder_name()") || *opener == "device_setting(";
        let folder = match listed {
            true => "listed",
            false => "config",
        };
        let rulebase = match (*opener, entry.contains(".movable()")) {
            ("rules(", _) | ("rulebase(", true) => "moves",
            ("rulebase(", false) => "no move",
            _ => "-",
        };
        found.push((name.clone(), folder.to_string(), rulebase.to_string()));
    }
    found
}

/// The registry table under "Config paths" in CLAUDE.md names every
/// collection of the source with its path, the folder name it is asked by,
/// and whether it is a rulebase with or without moves, and nothing else.
#[test]
fn the_registry_table_in_claude_md_matches_the_source() {
    let mut source = registry_in_the_source();
    assert!(
        source.len() >= 156,
        "found only {} collections",
        source.len()
    );
    let Some(text) = claude_md() else { return };
    let mut table: Vec<(String, String)> = Vec::new();
    let mut columns: Vec<(String, String, String)> = Vec::new();
    for line in text.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() < 9 || cells[1].parse::<usize>().is_err() {
            continue;
        }
        let unquoted = |cell: &str| cell.trim_matches('`').to_string();
        table.push((
            unquoted(cells[2]),
            format!("/config/{}", unquoted(cells[3])),
        ));
        columns.push((
            unquoted(cells[2]),
            cells[5].to_string(),
            cells[6].to_string(),
        ));
    }
    source.sort();
    table.sort();
    assert_eq!(table, source);

    let mut declared = registry_columns_in_the_source();
    assert_eq!(declared.len(), source.len());
    let count = |kind: &str| declared.iter().filter(|d| d.2 == kind).count();
    assert_eq!((count("moves"), count("no move")), (10, 10));
    assert_eq!(declared.iter().filter(|d| d.1 == "listed").count(), 75);
    declared.sort();
    columns.sort();
    assert_eq!(columns, declared);
}

/// Every collection has a file name in the collection list of the docs.
#[test]
fn the_docs_name_every_collection() {
    let all: String = docs().into_iter().map(|(_, text)| text).collect();
    for (name, _) in registry_in_the_source() {
        assert!(
            all.contains(&format!("`{name}`")),
            "README.md and docs/ lack `{name}`"
        );
    }
}

/// The longest README.md may be. The details belong in `docs/`.
const README_MAX_LINES: usize = 300;

#[test]
fn the_readme_stays_short() {
    let lines = read("README.md").lines().count();
    assert!(
        lines < README_MAX_LINES,
        "README.md has {lines} lines; move details into docs/ to keep it under {README_MAX_LINES}"
    );
}

/// A Markdown text without its code: fenced blocks and inline spans removed.
fn prose_of(markdown: &str) -> String {
    let mut prose = String::new();
    let mut fenced = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        } else if !fenced {
            prose.push_str(line);
            prose.push('\n');
        }
    }
    prose.split('`').step_by(2).collect()
}

/// The targets of the Markdown links in a text, code left out.
fn link_targets(markdown: &str) -> Vec<String> {
    let prose = prose_of(markdown);
    let mut found = Vec::new();
    let mut rest = prose.as_str();
    while let Some(at) = rest.find("](") {
        rest = &rest[at + 2..];
        let Some(end) = rest.find(')') else { break };
        found.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    found
}

/// The anchors of the headings of a Markdown text, as GitHub builds them.
fn anchors_of(markdown: &str) -> BTreeSet<String> {
    let mut fenced = false;
    let mut found = BTreeSet::new();
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced || !line.starts_with('#') {
            continue;
        }
        let title = line.trim_start_matches('#').trim();
        let anchor: String = title
            .to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'))
            .map(|c| if c == ' ' { '-' } else { c })
            .collect();
        found.insert(anchor);
    }
    found
}

/// Every link of the user docs that is no web address points at a file that
/// exists, and its fragment at a heading of that file.
#[test]
fn every_relative_link_in_the_docs_points_at_a_file_and_heading() {
    let mut broken = Vec::new();
    let mut seen = 0;
    for (file, text) in docs() {
        let dir = root().join(&file).parent().unwrap().to_path_buf();
        for target in link_targets(&text) {
            if target.contains("://") || target.starts_with("mailto:") {
                continue;
            }
            seen += 1;
            let (path, fragment) = match target.split_once('#') {
                Some((path, fragment)) => (path, Some(fragment)),
                None => (target.as_str(), None),
            };
            let linked = match path.is_empty() {
                true => root().join(&file),
                false => dir.join(path),
            };
            if !linked.is_file() {
                broken.push(format!("{file}: {target} (no such file)"));
                continue;
            }
            let Some(fragment) = fragment else { continue };
            let is_markdown = linked.extension().is_some_and(|e| e == "md");
            let linked_text = std::fs::read_to_string(&linked).unwrap();
            if !is_markdown || !anchors_of(&linked_text).contains(fragment) {
                broken.push(format!("{file}: {target} (no such heading)"));
            }
        }
    }
    assert!(broken.is_empty(), "broken links: {broken:#?}");
    assert!(seen >= 30, "found only {seen} relative links");
}

#[test]
fn link_targets_skips_code_and_anchors_follow_headings() {
    let text = "# A Title, with `code`\n\nSee [x](a.md#b) and `[y](no.md)`.\n\n```\n[z](no.md)\n# not a heading\n```\n## export\n[w](https://example.com)\n";
    assert_eq!(
        link_targets(text),
        vec!["a.md#b".to_string(), "https://example.com".to_string()]
    );
    let expected: BTreeSet<String> = ["a-title-with-code", "export"]
        .iter()
        .map(|a| a.to_string())
        .collect();
    assert_eq!(anchors_of(text), expected);
}

/// CLAUDE.md still describes secrets as environment variables and forbids
/// secrets in config.toml, the opposite of what the code does now.
#[test]
fn rev37_claude_md_no_longer_says_secrets_come_from_the_environment() {
    let Some(text) = claude_md() else {
        return;
    };
    for stale in [
        "secrets come from env vars only",
        "secrets are env vars named by `client_secret_env`",
        "default_secret_env(name)",
        "can already read the client secret from its variable",
    ] {
        assert!(!text.contains(stale), "CLAUDE.md still says: {stale}");
    }
}

/// Review of item 40 (security): a single `-v` is no trace any more, and
/// the docs must not say it is, or a user takes a `-v` run for a trace.
#[test]
fn rev40v_sec_the_commands_page_does_not_say_a_single_v_traces() {
    let text =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/commands.md")).unwrap();
    assert!(
        !text.contains("`-v` traces"),
        "docs/commands.md still says `-v` traces"
    );
}

/// Bug review of item 40: `diff` now ends with a count line, so the sample
/// output of the fixture diff in README.md and docs/commands.md (which
/// CLAUDE.md says to change when the output format changes) no longer
/// matches what the binary prints for `snap_a` against `snap_b`.
#[test]
fn rev40v_bug_the_sample_diff_output_ends_with_the_count_line() {
    let a = root().join("tests/fixtures/snap_a");
    let b = root().join("tests/fixtures/snap_b");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_scmuggler"))
        .args(["diff", a.to_str().unwrap(), b.to_str().unwrap()])
        .env(
            "XDG_CONFIG_HOME",
            root().join("tests/fixtures/does-not-exist"),
        )
        .env("HOME", root().join("tests/fixtures/does-not-exist"))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let tail = text
        .split_once("+++")
        .unwrap()
        .1
        .split_once('\n')
        .unwrap()
        .1;
    for file in ["README.md", "docs/commands.md"] {
        assert!(read(file).contains(tail), "{file} lacks:\n{tail}");
    }
}

/// Bug review of item 40: CLAUDE.md still says that `--trace-file` is
/// accepted with `-v` and that `-vvv` prints the values warning.
#[test]
fn rev40v_bug_claude_md_states_the_new_meaning_of_v() {
    let Some(text) = claude_md() else { return };
    for stale in [
        "which clap accepts only with `-v`",
        "and `-vvv` prints one warning",
        "`--trace-file` without `-v` is a usage error",
        "only `-vvv` (and more `v`s",
        "`-vv`, `-vvv`) need one command line",
    ] {
        assert!(!text.contains(stale), "CLAUDE.md still says: {stale}");
    }
}

/// Bug review of item 59: since that item a text the API lists at a secret
/// field is kept and sent back, so the docs may not still say that any
/// other value there is hidden or that an agent profile is never updated.
#[test]
fn rev59_bug_the_docs_no_longer_say_that_a_listed_text_is_hidden() {
    let flat = |file: &str| read(file).split_whitespace().collect::<Vec<_>>().join(" ");
    let commands = flat("docs/commands.md");
    for stale in [
        "Any other value in a secret field of a folder or snippet object is written as `<secret not exported>`",
        "Any other value at a secret field of a folder or snippet object, which becomes `<secret not exported>`",
    ] {
        assert!(!commands.contains(stale), "docs/commands.md still says: {stale}");
    }
    let limitations = flat("docs/limitations.md");
    let stale = "agent profile is in practice never updated";
    assert!(
        !limitations.contains(stale),
        "docs/limitations.md still says: {stale}"
    );
}

/// Bug review of item 60: the collection table of the user docs still
/// calls two collections never written that `import` now writes.
#[test]
fn rev60_bug_the_docs_do_not_call_a_written_collection_never_written() {
    for (file, text) in docs() {
        for stale in [
            "`mobile-agent-infrastructure-settings` (never written)",
            "`mobile-agent-locations` (one object, never written)",
            "`bandwidth-allocations` (never written)",
        ] {
            assert!(!text.contains(stale), "{file} still says {stale}");
        }
    }
}

/// Since item 61 the decryption and autoscale settings are written by
/// their folder, so no user doc may still list them as never written.
#[test]
fn rev61_bug_no_doc_calls_the_folder_settings_never_written() {
    for (file, text) in docs() {
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for stale in [
            "never writes (`ssl-decryption-settings`",
            "never writes (`autoscale`",
            "`ssl-decryption-settings` (never written)",
            "`autoscale` (never written)",
        ] {
            assert!(!flat.contains(stale), "{file} still says: {stale}");
        }
    }
}

/// Review of item 76: two statements of the user docs that the change
/// left as they were. Since item 76 what uses a certificate is written in
/// the run that gets its key file, so the docs no longer send the reader
/// to a second run, and a snippet holds 128 collections of the default
/// set, not 123, so a snippet costs 128 list requests.
#[test]
fn rev76_bug_the_docs_say_what_a_key_file_and_a_snippet_cost_since_item_76() {
    let flat = |file: &str| read(file).split_whitespace().collect::<Vec<_>>().join(" ");
    let limitations = flat("docs/limitations.md");
    assert!(
        !limitations
            .contains("Give the key file when the import asks for it, then run the import again"),
        "docs/limitations.md still says that a key file needs a second run"
    );
    for file in ["docs/commands.md", "docs/limitations.md"] {
        let text = flat(file);
        assert!(
            !text.contains("123 list requests"),
            "{file} still counts 123 list requests for a snippet; `snippet_collections` of \
             the default set holds 128"
        );
    }
}
