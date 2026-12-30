//! Review of the record of sent secrets: the `sent` part of a plan file.

use super::*;

fn plan_with(sent: SentSecrets) -> Plan {
    Plan {
        source: ("snap".to_string(), "tsg-src".to_string()),
        target: ("tenant:lab".to_string(), "tsg-lab".to_string()),
        ops: vec![Op::Delete {
            at: Target {
                collection: "addresses",
                folder: "Shared".to_string(),
                name: "a".to_string(),
                tenant: None,
            },
            id: "00000000-0000-4000-8000-000000000001".to_string(),
        }],
        notes: Vec::new(),
        warnings: Vec::new(),
        tenant_ids: TenantIds::new(),
        sent,
        info: Vec::new(),
        quiet: std::collections::BTreeMap::new(),
    }
}

/// The entries to record are under the signature like the operations,
/// and a signed file is still checked: an entry must name an operation
/// and hold 64 hex digits, so nothing else is ever written into the
/// record.
#[test]
fn rev5b_ok_the_entries_to_record_are_signed_and_checked() {
    let key = [9u8; 32];
    let entry = |op: usize, digest: &str| SentSecrets {
        file: "/snap/sent-secrets.yaml".to_string(),
        entries: vec![(op, "tsg-lab Shared/x/y/z".to_string(), digest.to_string())],
    };
    let good = entry(0, &"0f".repeat(32));
    let text = encode(&plan_with(good.clone()), 1_000, &key);
    assert_eq!(decode(&text, &key).unwrap().plan.sent, good);
    // A digest changed in the file breaks the signature.
    let forged = text.replace(&"0f".repeat(32), &"1e".repeat(32));
    assert_ne!(forged, text);
    assert!(decode(&forged, &key).is_err());
    let moved = text.replace("/snap/sent-secrets.yaml", "/else/sent-secrets.yaml");
    assert_ne!(moved, text);
    assert!(decode(&moved, &key).is_err());
    for (bad, said) in [
        (entry(0, &"zz".repeat(32)), "holds no digest"),
        (entry(0, &"0f".repeat(31)), "holds no digest"),
        (entry(0, &"0f".repeat(33)), "holds no digest"),
        (entry(1, &"0f".repeat(32)), "names no operation"),
    ] {
        let text = encode(&plan_with(bad), 1_000, &key);
        let error = format!("{:#}", decode(&text, &key).unwrap_err());
        assert!(error.contains(said), "{error}");
        assert!(!error.contains("tsg-lab Shared"), "{error}");
    }
}
