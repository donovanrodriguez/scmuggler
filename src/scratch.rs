//! Scratch directories for unit tests.

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// A path under the system temp directory that is removed when the value is
/// dropped, so a test that fails an assertion leaves nothing behind. The
/// path does not exist until the test creates it.
pub struct Scratch(PathBuf);

impl Scratch {
    /// `name` must be unique among the tests of this binary.
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("scmuggler-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Scratch(dir)
    }
}

impl Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `tool_version` line a manifest of this build holds, as the YAML
/// emitter writes the version (quoted or plain).
pub fn version_line() -> String {
    let version = crate::json::Value::from(env!("CARGO_PKG_VERSION"));
    format!("tool_version: {}", crate::yaml::emit(&version).trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_is_removed_when_the_test_panics() {
        let seen = std::sync::Mutex::new(PathBuf::new());
        let result = std::panic::catch_unwind(|| {
            let dir = Scratch::new("scratch-guard");
            std::fs::create_dir_all(dir.join("inner")).unwrap();
            *seen.lock().unwrap() = dir.to_path_buf();
            panic!("a failed assertion");
        });
        assert!(result.is_err());
        let path = seen.into_inner().unwrap_or_else(|e| e.into_inner());
        assert!(path.ends_with(format!("scmuggler-{}-scratch-guard", std::process::id())));
        assert!(!path.exists());
    }
}
