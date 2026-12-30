use super::*;
use crate::json::json;

const SECRETS: &[&str] = &["bind_password", "server.secret"];
const STORED: &str =
    "-AQ==AAAAAAAAAAAAAAAAAAAAAAAAAAA=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

fn profile(base: &str, secret: &str) -> Value {
    json!({"name": "dir", "base": base, "bind_password": secret})
}

/// Between two sides the placeholder is unseen only against a text in the
/// plain form, on either side.
#[test]
fn between_two_sides_only_the_placeholder_against_a_plain_text_is_unseen() {
    let unseen = Unseen::AgainstPlain;
    let hidden = profile("dc=a", SECRET_PLACEHOLDER);
    let kept = profile("dc=a", &plain("one"));
    let other = profile("dc=a", &plain("two"));
    let stored = profile("dc=a", STORED);
    assert!(!secrets_seen_to_differ(&hidden, &kept, SECRETS, unseen));
    assert!(!secrets_seen_to_differ(&kept, &hidden, SECRETS, unseen));
    assert!(!secrets_seen_to_differ(&kept, &kept, SECRETS, unseen));
    assert!(secrets_seen_to_differ(&kept, &other, SECRETS, unseen));
    assert!(secrets_seen_to_differ(&hidden, &stored, SECRETS, unseen));
    assert!(secrets_seen_to_differ(&stored, &hidden, SECRETS, unseen));
    assert!(differ_at_most_in_unseen_secrets(
        &hidden, &kept, SECRETS, unseen
    ));
    let moved = profile("dc=b", &plain("one"));
    assert!(!differ_at_most_in_unseen_secrets(
        &hidden, &moved, SECRETS, unseen
    ));
}

/// Against a tenant the placeholder on its side is unseen whatever a
/// write would send, and the placeholder on the other side is not.
#[test]
fn against_a_tenant_its_placeholder_is_unseen_whatever_is_sent() {
    let unseen = Unseen::OnFirst;
    let theirs = profile("dc=a", SECRET_PLACEHOLDER);
    for sent in [plain("one"), STORED.to_string()] {
        let ours = profile("dc=a", &sent);
        assert!(differ_at_most_in_unseen_secrets(
            &theirs, &ours, SECRETS, unseen
        ));
        assert!(!differ_at_most_in_unseen_secrets(
            &ours, &theirs, SECRETS, unseen
        ));
    }
    let seen = profile("dc=a", STORED);
    let changed = profile("dc=a", &plain("one"));
    assert!(!differ_at_most_in_unseen_secrets(
        &seen, &changed, SECRETS, unseen
    ));
    assert!(differ_at_most_in_unseen_secrets(
        &seen, &seen, SECRETS, unseen
    ));
}

/// Two objects with other secret places are seen to differ, and a
/// collection without secret paths has no unseen secret.
#[test]
fn other_places_differ_and_no_secret_paths_means_no_unseen_secret() {
    let one = json!({"name": "r", "server": [{"name": "a", "secret": SECRET_PLACEHOLDER}]});
    let two = json!({"name": "r", "server": [
        {"name": "a", "secret": SECRET_PLACEHOLDER},
        {"name": "b", "secret": SECRET_PLACEHOLDER}]});
    for unseen in [Unseen::AgainstPlain, Unseen::OnFirst] {
        assert!(secrets_seen_to_differ(&one, &two, SECRETS, unseen));
        assert!(!differ_at_most_in_unseen_secrets(&one, &one, &[], unseen));
    }
}
