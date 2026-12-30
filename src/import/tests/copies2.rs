//! Copies of one name that differ only in which copy of that name they
//! name: their numbers must not follow the ids of the tenant.

use super::item_26::{set, Edit};
use super::revrel::{none, tenant};
use super::*;

/// Data profiles that are all named `dup`: one per entry of `names`, with
/// the id the entry gives first, naming the profile whose id the entry
/// gives second.
fn dups(names: &'static [(&'static str, &'static str)]) -> Edit {
    (
        "data-profiles",
        Box::new(move |items| {
            let one = items[0].clone();
            for (id, named) in names {
                let named: u64 = named.parse().unwrap();
                let mut dup = one.clone();
                set(&mut dup, "name", json!("dup"));
                set(&mut dup, "id", json!(*id));
                let rules = json!([{"rule_type": "multi_profile", "multi_profile": {
                    "data_profile_ids": [(named)], "operator_type": "or"}}]);
                set(&mut dup, "detection_rules", rules);
                items.push(dup);
            }
        }),
    )
}

/// The file of the data profiles of a tenant with `names`.
fn file_of(tag: &str, names: &'static [(&'static str, &'static str)]) -> String {
    let base = Scratch::new(&format!("copies2-{tag}"));
    let (mut exporter, _) = tenant("dlp", &[dups(names)], &none);
    export::export(&mut exporter, "tsg-lab", &base.join("snap"), &[]).unwrap();
    let file = base.join("snap/tenant/dlp/data-profiles.yaml");
    std::fs::read_to_string(file).unwrap()
}

/// One profile names itself and the other names the first. Read with the
/// plain name in the place of every id, the two are the same text, and
/// the ids of the tenant decided which is the copy.
#[test]
fn a_copy_that_names_itself_is_told_from_one_that_names_the_other() {
    let one = file_of("self-one", &[("2002", "2002"), ("2003", "2002")]);
    let two = file_of("self-two", &[("2003", "2003"), ("2002", "2003")]);
    assert!(one.contains("copy: 2"), "{one}");
    assert!(!one.contains("2002") && !one.contains("2003"), "{one}");
    assert_eq!(
        one, two,
        "the same profiles under other ids are numbered the other way round"
    );
}

/// A chain of three: the first names itself, the second the first, and
/// the third the second. The second and the third differ only in what
/// the profile they name is, which one more round of looking tells.
#[test]
fn copies_in_a_chain_get_the_same_numbers_under_any_ids() {
    let files = [
        file_of(
            "chain-one",
            &[("2002", "2002"), ("2003", "2002"), ("2004", "2003")],
        ),
        file_of(
            "chain-two",
            &[("2004", "2004"), ("2002", "2004"), ("2003", "2002")],
        ),
        file_of(
            "chain-three",
            &[("2003", "2003"), ("2004", "2003"), ("2002", "2004")],
        ),
    ];
    assert!(files[0].contains("copy: 3"), "{}", files[0]);
    assert_eq!(files[0], files[1]);
    assert_eq!(files[0], files[2]);
}

/// Two profiles that name each other are one shape whichever comes
/// first, so the ids may break that tie: the file is the same.
#[test]
fn copies_that_name_each_other_give_one_file_either_way() {
    let one = file_of("ring-one", &[("2002", "2003"), ("2003", "2002")]);
    let two = file_of("ring-two", &[("2003", "2002"), ("2002", "2003")]);
    assert_eq!(one, two);
    assert!(one.contains("dup (copy 2)"), "{one}");
}
