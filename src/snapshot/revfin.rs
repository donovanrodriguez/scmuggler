//! Final review of the fix pass before 1.0.0-rc1 (`f52a9ce..feb32cf`):
//! a version with a pre-release part. All controls.
use super::*;

/// A pre-release version is at or after every `since` of the registries:
/// only the first two numbers are read, as numbers.
#[test]
fn revfin_ok_a_pre_release_version_is_read_by_its_first_two_numbers() {
    for since in [(0, 0), (0, 2), (0, 3), (0, 4), (1, 0)] {
        assert!(written_since("1.0.0-rc1", since), "{since:?}");
        assert!(written_since("1.0.0", since), "{since:?}");
    }
    assert!(!written_since("1.0.0-rc1", (1, 1)));
    assert!(!written_since("0.4.8", (1, 0)));
    assert!(!written_since("0.10.0", (1, 0)));
    assert!(written_since("0.10.0", (0, 4)), "numbers, not text");
    assert!(written_since("10.0.0", (9, 9)), "numbers, not text");
    // A version that cannot be read counts as old.
    for odd in ["", "1", "1.x", "v1.0.0", "1-rc1.0", "1.0-rc1"] {
        assert!(!written_since(odd, (0, 0)), "{odd:?}");
    }
    assert!(stores_own_settings(env!("CARGO_PKG_VERSION")));
    assert!(written_since(
        env!("CARGO_PKG_VERSION"),
        crate::scope::WHOLE_72
    ));
}

/// The version of this build goes through a manifest as it is, quoted
/// or plain.
#[test]
fn revfin_ok_the_version_of_this_build_round_trips_through_yaml() {
    for version in [env!("CARGO_PKG_VERSION"), "1.0.0-rc1", "1.0.0", "0.4.8"] {
        let text = crate::yaml::emit(&crate::json::Value::from(version));
        let back = crate::yaml::parse(&text).unwrap();
        assert_eq!(back.as_str(), Some(version), "{text:?}");
    }
    let line = crate::scratch::version_line();
    assert_eq!(
        crate::yaml::parse(&format!("{line}\n")).unwrap()["tool_version"].as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );
}
