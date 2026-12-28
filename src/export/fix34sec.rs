use super::*;
use crate::scratch::Scratch;

/// Every snapshot read of `diff` checks the directories below the
/// root with `snapshot::real_dir`, but the export's check of a
/// refused parent reads the previous snapshot in `--out` with
/// `read_collection_if_present(held_in.join(dir), ..)`, which follows
/// a linked `tenant` or `tenant/<api>` directory. The file behind the
/// link then decides whether the export stops.
#[cfg(unix)]
#[test]
fn fix34sec_the_refused_parent_check_does_not_read_through_a_linked_directory() {
    let base = Scratch::new("fix34sec-linked-tenant-dir");
    let elsewhere = base.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(
        elsewhere.join("natpolicyrules.yaml"),
        "- name: r\n  policyset: other\n",
    )
    .unwrap();
    let out = base.join("out");
    std::fs::create_dir_all(out.join("tenant")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, out.join("tenant/sdwan")).unwrap();
    let refused = [RefusedParents {
        dir: "tenant/sdwan".to_string(),
        collection: "natpolicyrules",
        key: "policyset",
        parents: vec!["gone".to_string()],
    }];
    let got = ensure_no_parent_dropped(&out, &refused);
    let text = match &got {
        Ok(()) => String::new(),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        text.contains("symbolic link"),
        "the check read the previous snapshot through a linked directory: {got:?}"
    );
}
