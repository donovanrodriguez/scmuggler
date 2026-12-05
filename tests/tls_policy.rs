//! Certificate verification must not be switchable. rustls only lets a
//! caller replace or skip verification through its `dangerous` API and the
//! `ServerCertVerifier` trait, so neither name may appear in `src/`.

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

fn needles() -> [String; 3] {
    [
        ["danger", "ous"].concat(),
        ["ServerCert", "Verifier"].concat(),
        ["with_custom_", "certificate_verifier"].concat(),
    ]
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
fn no_source_file_uses_the_rustls_verification_escape_hatch() {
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
fn the_scan_reaches_module_directories() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tls_policy_scan");
    let _ = fs::remove_dir_all(&dir);
    let nested = dir.join("net").join("deep");
    fs::create_dir_all(&nested).unwrap();
    fs::write(dir.join("clean.rs"), "fn main() {}\n").unwrap();
    fs::write(nested.join("notes.txt"), needles()[0].as_str()).unwrap();
    fs::write(nested.join("verifier.rs"), needles()[1].as_str()).unwrap();
    let mut files = Vec::new();
    rust_files(&dir, &mut files);
    files.sort();
    assert_eq!(files, [dir.join("clean.rs"), nested.join("verifier.rs")]);
    let found = offenders(&files);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("verifier.rs"), "{found:?}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_manifest_has_no_http_client_or_second_tls_stack() {
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    for banned in ["reqwest", "native-tls", "openssl", "hyper", "ureq"] {
        assert!(!manifest.contains(banned), "Cargo.toml mentions {banned}");
    }
}
