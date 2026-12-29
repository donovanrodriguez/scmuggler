//! Review of the refactor of 2026-12-29 (`21d63cc..f3075b6`): the rules
//! that stay in place are the ones the scan of every pair kept, and the
//! range query of `HeldBack::recreates` answers as the scan of the set.

use super::order::{longest_increasing, longest_increasing_by_scan};
use super::HeldBack;
use crate::import::{ContainerKey, ContainerRef, ObjectAt, ObjectAtRef};
use std::collections::BTreeSet;

fn kept(positions: &[usize]) -> Vec<usize> {
    longest_increasing(positions).into_iter().collect()
}

/// Runs worked out by hand from the rule of the scan: the run ends at
/// the first index a longest run can end at, and each member is preceded
/// by the first index that can come before it.
#[test]
fn revrf_the_kept_run_is_the_first_one_also_among_ties() {
    assert_eq!(kept(&[]), Vec::<usize>::new());
    assert_eq!(kept(&[5]), [0]);
    assert_eq!(kept(&[1, 1, 1]), [0]);
    assert_eq!(kept(&[3, 2, 1]), [0]);
    assert_eq!(kept(&[2, 1, 3]), [0, 2]);
    assert_eq!(kept(&[1, 3, 2]), [0, 1]);
    assert_eq!(kept(&[2, 2, 3, 1, 3]), [0, 2]);
    assert_eq!(kept(&[1, 2, 1, 2, 3]), [0, 1, 4]);
    assert_eq!(kept(&[3, 1, 2, 0, 4]), [1, 2, 4]);
    assert_eq!(kept(&[0, 1, 2, 3]), [0, 1, 2, 3]);
    // A rule moved to the end, and one moved to the front.
    assert_eq!(kept(&[1, 2, 3, 0]), [0, 1, 2]);
    assert_eq!(kept(&[3, 0, 1, 2]), [1, 2, 3]);
    // Two rules swapped: the first of them stays.
    assert_eq!(kept(&[0, 2, 1, 3]), [0, 1, 3]);
}

/// The piles against the scan of every pair on a hundred thousand
/// generated lists: permutations, lists with few values (many ties),
/// nearly sorted lists, and long lists.
#[test]
fn revrf_the_piles_and_the_scan_agree_on_many_generated_lists() {
    let mut seed = 0x1234_5678_9ABC_DEF1u64;
    let mut below = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n.max(1)
    };
    let (mut ties, mut permutations) = (0, 0);
    for round in 0..100_000 {
        let len = match round % 50 {
            0 => 100 + below(200),
            1 => below(3),
            _ => 1 + below(24),
        };
        let mut positions: Vec<usize> = match round % 5 {
            0 => {
                let mut list: Vec<usize> = (0..len).collect();
                for i in (1..len).rev() {
                    list.swap(i, below(i + 1));
                }
                permutations += 1;
                list
            }
            1 => (0..len).map(|_| below(2)).collect(),
            2 => (0..len).map(|_| below(4)).collect(),
            3 => {
                let mut list: Vec<usize> = (0..len).collect();
                for _ in 0..below(4).min(len) {
                    let moved = list.remove(below(len));
                    list.insert(below(len), moved);
                }
                list
            }
            _ => (0..len).map(|_| below(len)).collect(),
        };
        if round % 17 == 0 {
            positions.reverse();
        }
        let distinct: BTreeSet<&usize> = positions.iter().collect();
        ties += usize::from(distinct.len() < positions.len());
        let (piles, scan) = (
            longest_increasing(&positions),
            longest_increasing_by_scan(&positions),
        );
        assert_eq!(piles, scan, "{positions:?}");
        // The run is strictly increasing.
        let run: Vec<usize> = piles.iter().map(|&i| positions[i]).collect();
        assert!(run.windows(2).all(|w| w[0] < w[1]), "{positions:?}");
    }
    assert!(ties > 30_000 && permutations > 10_000);
}

fn at(folder: &str, collection: &'static str, name: &str) -> ObjectAt {
    ObjectAt::new(ContainerKey::folder(folder), collection, name)
}

fn asks(held: &HeldBack, folder: &str, collection: &str, name: &str) -> bool {
    held.recreates(ObjectAtRef::new(ContainerRef::of(folder), collection, name))
}

/// One rule of a place that cannot be created again keeps every rule of
/// that place, and of no other place: not of the place before or after it
/// in the order of the set, not of the twin rulebase, and not of a folder
/// whose name the place's folder starts with.
#[test]
fn revrf_a_place_is_left_by_any_rule_of_it_and_by_no_rule_of_another_place() {
    let places = [
        ("A", "nat-rules"),
        ("A", "nat-rules-post"),
        ("A", "pbf-rules"),
        ("AB", "nat-rules"),
        ("B", "nat-rules"),
        ("", "nat-rules"),
    ];
    let names = ["", "a", "m", "z", "\u{10ffff}"];
    for (left_folder, left_collection) in places {
        for left_name in names {
            let mut held = HeldBack::default();
            for (folder, collection) in places {
                for name in names {
                    held.recreate.insert(at(folder, collection, name));
                }
            }
            held.no_recreate
                .insert(at(left_folder, left_collection, left_name));
            for (folder, collection) in places {
                for name in names {
                    let same = (folder, collection) == (left_folder, left_collection);
                    assert_eq!(
                        asks(&held, folder, collection, name),
                        !same,
                        "{folder}/{collection}/{name} with {left_folder}/{left_collection}/\
                         {left_name} left"
                    );
                }
            }
        }
    }
    // A rule that is not created again is none, whatever is left.
    let held = HeldBack::default();
    assert!(!asks(&held, "A", "nat-rules", "a"));
}

/// The dependencies of the creates of a rulebase without a move request
/// on each other never go when a loop is broken (`Graph::write_fixed`).
/// A dependency can only go when a reference that can wait is behind it,
/// and no such reference names a collection whose creates are sent in
/// order, so today no loop can be broken at one of them. A registry entry
/// that changes this needs a test of that loop.
#[test]
fn revrf_no_reference_that_can_wait_names_a_collection_created_in_order() {
    let mut waiting = 0;
    for c in crate::client::all_collections() {
        for reference in c.refs.iter().filter(|r| r.deferrable) {
            waiting += 1;
            for target in reference.to {
                let (_, named) = crate::client::collection_named(target).unwrap();
                assert!(
                    !named.is_ordered(),
                    "{}: `{}` can wait and names {target}, whose creates are sent in order",
                    c.name,
                    reference.field
                );
            }
        }
    }
    assert!(waiting > 0);
}
