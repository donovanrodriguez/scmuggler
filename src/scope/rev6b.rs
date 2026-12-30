//! Review of the fixes after release reviews 4 and 5: the host a plan
//! names, and ranks without ids. `rev6b_*` fail on the code as it is,
//! `rev6b_ok_*` are controls and mutant killers.

use super::ranks::ranks;
use super::url_host;

/// User info whose `@` is percent-encoded stands where the host should
/// be, and the plan prints it as the host. A host name holds no `%`.
#[test]
fn rev6b_an_encoded_at_sign_does_not_put_user_info_into_the_plan() {
    for url in [
        "https://svc%3Ahunter2%40hooks.example/in",
        "https://hunter2%40hooks.example/in",
        "https://hunter2%40hooks.example:8443/in",
    ] {
        assert_eq!(url_host(url), None, "{url}");
    }
}

#[test]
fn rev6b_ok_hosts_that_are_plain_are_named_and_others_are_not() {
    for (url, host) in [
        ("https://a.example/x", Some("a.example")),
        ("https://u:p@a.example:443/x", Some("a.example")),
        ("//u:p@a.example/x", Some("a.example")),
        ("https://[2001:db8::1]:443/x", Some("[2001:db8::1]")),
        ("https://[2001:db8::1]/x", Some("[2001:db8::1]")),
        ("https://a.example\\@b.example/x", None),
        ("https://u:p\\@b.example/x", None),
        ("https://u:p/w@b.example/x", None),
        ("https://u:p?w@b.example/x", None),
        ("https://u:p#w@b.example/x", None),
        ("https://u:pw", None),
        ("https:///", None),
        ("", None),
    ] {
        let found = url_host(url);
        let same = match host {
            // The port may be named with the host.
            Some(h) => found.is_some_and(|f| f.starts_with(h) && !f.contains('@')),
            None => found.is_none(),
        };
        assert!(same, "{url}: {found:?}");
    }
}

/// xorshift64*, as in the permutation tests.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }
}

/// What two listings of one config must agree in: the first rank and the
/// rank of every object, and the ranks of what it names. Objects of one
/// rank are listed once each.
type Shape = Vec<(usize, usize, Vec<Option<usize>>)>;

fn shape(first: &[usize], named: &[Vec<Option<usize>>]) -> Shape {
    let found = ranks(first, named);
    let mut all: Vec<_> = (0..first.len())
        .map(|i| {
            let names = named[i].iter().map(|t| t.map(|t| found[t])).collect();
            (first[i], found[i], names)
        })
        .collect();
    all.sort();
    all
}

fn assert_same_in_another_order(first: &[usize], named: &[Vec<Option<usize>>], rng: &mut Rng) {
    let n = first.len();
    let mut order: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        order.swap(i, rng.below(i + 1));
    }
    // `order[k]` is the object that stands at place `k` now.
    let mut place = vec![0; n];
    order.iter().enumerate().for_each(|(k, i)| place[*i] = k);
    let first_2: Vec<usize> = order.iter().map(|i| first[*i]).collect();
    let named_2: Vec<Vec<Option<usize>>> = order
        .iter()
        .map(|i| named[*i].iter().map(|t| t.map(|t| place[t])).collect())
        .collect();
    assert_eq!(
        shape(first, named),
        shape(&first_2, &named_2),
        "{first:?} {named:?} {order:?}"
    );
}

/// The same objects in another order get the same ranks: random forests
/// (each object names at most one that stands before it, as folders and
/// definitions name a parent), with few distinct first ranks so that many
/// are alike.
#[test]
fn rev6b_ok_a_forest_gets_the_same_ranks_in_every_order_of_the_listing() {
    let mut rng = Rng(0x6b6b_6b6b);
    for _ in 0..3_000 {
        let n = 2 + rng.below(9);
        let first: Vec<usize> = (0..n).map(|_| rng.below(2)).collect();
        let named: Vec<Vec<Option<usize>>> = (0..n)
            .map(|i| match rng.below(4) {
                0 => vec![None],
                1 => vec![Some(i)],
                _ if i > 0 => vec![Some(rng.below(i))],
                _ => vec![None],
            })
            .collect();
        assert_same_in_another_order(&first, &named, &mut rng);
    }
}

/// The same for objects that name several others (a data profile names
/// other data profiles), without a loop.
#[test]
fn rev6b_ok_objects_that_name_several_others_get_the_same_ranks_in_every_order() {
    let mut rng = Rng(0x7b6b_6b6b);
    for _ in 0..5_000 {
        let n = 2 + rng.below(9);
        let first: Vec<usize> = (0..n).map(|_| rng.below(2)).collect();
        let named: Vec<Vec<Option<usize>>> = (0..n)
            .map(|i| match i {
                0 => vec![],
                _ => (0..rng.below(3)).map(|_| Some(rng.below(i))).collect(),
            })
            .collect();
        assert_same_in_another_order(&first, &named, &mut rng);
    }
}
