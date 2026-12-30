//! Ranks for objects that name each other, which tell apart objects that
//! are alike in themselves by what they name and by what names them.
//!
//! No rank depends on the order of the objects or on anything but the
//! first ranks and the references, so the same objects get the same ranks
//! wherever they are listed. The work is near linear in the objects and
//! references: a round looks only at the objects next to one whose class
//! changed, and of the parts a class splits into the largest keeps its
//! identity, so an object changes its class a logarithmic number of times.

use std::collections::{BTreeMap, BTreeSet};

/// What an object names in a place: an object of the list, or nothing
/// that is listed.
pub(super) type Named = Vec<Option<usize>>;

/// What tells an object from the others of its class: what it names,
/// place by place, and what names it and where.
type Mark = (Vec<usize>, Vec<(usize, usize)>);

struct Classes<'a> {
    named: &'a [Named],
    /// For each object, the objects that name it and the place they do
    /// it in.
    named_by: Vec<Vec<(usize, usize)>>,
    /// The class of each object, and its place among the members.
    class: Vec<usize>,
    place: Vec<usize>,
    members: Vec<Vec<usize>>,
    /// The rank of a class: the number of objects in the classes below.
    start: Vec<usize>,
    by_start: BTreeMap<usize, usize>,
    /// The objects a round of `settle` looks at.
    looked: Vec<bool>,
}

/// A rank for each object: `first` refined by what each object names, then
/// by what names it, and at last, where objects that name each other are
/// still alike (a ring of equal objects), by picking one of them. Objects
/// that end with one rank name nothing of the list that could tell them
/// apart and are named by nothing, so any order of them is the same.
/// The order of the ranks keeps the order of `first`.
pub(super) fn ranks(first: &[usize], named: &[Named]) -> Vec<usize> {
    let mut classes = Classes::new(first, named);
    let all: Vec<usize> = (0..first.len()).collect();
    classes.settle(all.clone(), false);
    classes.settle(all, true);
    classes.pick_apart();
    (0..first.len())
        .map(|i| classes.start[classes.class[i]])
        .collect()
}

impl<'a> Classes<'a> {
    fn new(first: &[usize], named: &'a [Named]) -> Self {
        let n = first.len();
        let mut named_by = vec![Vec::new(); n];
        for (i, names) in named.iter().enumerate() {
            for (at, to) in names.iter().enumerate() {
                if let Some(to) = to.filter(|to| *to < n) {
                    named_by[to].push((i, at));
                }
            }
        }
        let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (i, rank) in first.iter().enumerate() {
            grouped.entry(*rank).or_default().push(i);
        }
        let mut classes = Classes {
            named,
            named_by,
            class: vec![0; n],
            place: vec![0; n],
            members: Vec::new(),
            start: Vec::new(),
            by_start: BTreeMap::new(),
            looked: vec![false; n],
        };
        let mut start = 0;
        for group in grouped.into_values() {
            let size = group.len();
            classes.add(group, start);
            start += size;
        }
        classes
    }

    fn add(&mut self, group: Vec<usize>, start: usize) -> usize {
        let id = self.members.len();
        for (place, i) in group.iter().enumerate() {
            self.class[*i] = id;
            self.place[*i] = place;
        }
        self.members.push(group);
        self.start.push(start);
        self.by_start.insert(start, id);
        id
    }

    /// 0 for the object itself, 1 for nothing that is listed, and above
    /// that the rank of the class.
    fn code(&self, i: usize, other: usize) -> usize {
        match other == i {
            true => 0,
            false => self.start[self.class[other]] + 2,
        }
    }

    fn mark(&self, i: usize, with_referrers: bool) -> Mark {
        let n = self.class.len();
        let names = self.named[i].iter().map(|to| match to {
            Some(to) if *to < n => self.code(i, *to),
            _ => 1,
        });
        let mut by: Vec<(usize, usize)> = match with_referrers {
            true => self.named_by[i]
                .iter()
                .map(|(from, at)| (self.code(i, *from), *at))
                .collect(),
            false => Vec::new(),
        };
        by.sort_unstable();
        (names.collect(), by)
    }

    /// The objects whose mark holds the class of `i`.
    fn next_to(&self, i: usize, with_referrers: bool, into: &mut Vec<usize>) {
        into.extend(self.named_by[i].iter().map(|(from, _)| *from));
        if with_referrers {
            let n = self.class.len();
            into.extend(self.named[i].iter().flatten().filter(|to| **to < n));
        }
    }

    /// Splits classes by the marks of their members, round by round, until
    /// no class splits. `look_at` are the objects whose mark may differ
    /// from the rest of their class. Every mark of a round is read before
    /// any class of that round is split, so the outcome is the one of
    /// splitting every class at once.
    fn settle(&mut self, mut look_at: Vec<usize>, with_referrers: bool) {
        while !look_at.is_empty() {
            let mut by_class: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for i in look_at.drain(..) {
                let class = self.class[i];
                if self.members[class].len() > 1 && !std::mem::replace(&mut self.looked[i], true) {
                    by_class.entry(class).or_default().push(i);
                }
            }
            let mut splits = Vec::new();
            for (class, some) in &by_class {
                let mut parts: BTreeMap<Mark, Vec<usize>> = BTreeMap::new();
                for i in some {
                    parts
                        .entry(self.mark(*i, with_referrers))
                        .or_default()
                        .push(*i);
                }
                // The members that were not looked at are alike, and one
                // of them speaks for all.
                let rest = self.members[*class].iter().find(|i| !self.looked[**i]);
                let rest = rest.map(|i| self.mark(*i, with_referrers));
                if let Some(rest) = &rest {
                    parts.entry(rest.clone()).or_default();
                }
                if parts.len() > 1 {
                    splits.push((*class, parts, rest));
                }
            }
            for i in by_class.values().flatten() {
                self.looked[*i] = false;
            }
            for (class, parts, rest) in splits {
                let moved = self.split(class, parts, rest.as_ref());
                for i in moved {
                    self.next_to(i, with_referrers, &mut look_at);
                }
            }
        }
    }

    /// Splits `class` into `parts`, in the order of their marks. The part
    /// with the mark `rest` also holds every member that is in no part.
    /// The largest part keeps the class, and the members of the others
    /// are returned.
    fn split(
        &mut self,
        class: usize,
        parts: BTreeMap<Mark, Vec<usize>>,
        rest: Option<&Mark>,
    ) -> Vec<usize> {
        let total = self.members[class].len();
        let listed: usize = parts.values().map(Vec::len).sum();
        let size = |mark: &Mark, part: &Vec<usize>| match Some(mark) == rest {
            true => part.len() + (total - listed),
            false => part.len(),
        };
        let keeps = parts
            .iter()
            .max_by_key(|(mark, part)| size(mark, part))
            .map(|(mark, _)| mark.clone());
        // The members in no part, when their part does not keep the class.
        let unlisted: Vec<usize> = match rest.is_some() && rest != keeps.as_ref() {
            true => {
                let listed: BTreeSet<usize> = parts.values().flatten().copied().collect();
                let all = self.members[class].iter();
                all.filter(|i| !listed.contains(i)).copied().collect()
            }
            false => Vec::new(),
        };
        let mut start = self.start[class];
        self.by_start.remove(&start);
        let mut moved = Vec::new();
        for (mark, mut part) in parts {
            let size = size(&mark, &part);
            if Some(&mark) == keeps.as_ref() {
                self.start[class] = start;
                self.by_start.insert(start, class);
            } else {
                if Some(&mark) == rest {
                    part.extend(unlisted.iter().copied());
                }
                for i in &part {
                    self.leave(*i);
                }
                moved.extend(part.iter().copied());
                self.add(part, start);
            }
            start += size;
        }
        moved
    }

    /// Takes `i` out of the members of its class.
    fn leave(&mut self, i: usize) {
        let members = &mut self.members[self.class[i]];
        let at = self.place[i];
        members.swap_remove(at);
        if let Some(last) = members.get(at) {
            self.place[*last] = at;
        }
    }

    /// True when a member of the class names another object of the list
    /// or is named by one. The members of a settled class are alike in
    /// that.
    fn is_tied_to_others(&self, class: usize) -> bool {
        let n = self.class.len();
        self.members[class].first().is_some_and(|i| {
            let names = self.named[*i].iter().flatten();
            names
                .chain(self.named_by[*i].iter().map(|(from, _)| from))
                .any(|other| other != i && *other < n)
        })
    }

    /// Objects that are still alike and name each other can only be told
    /// apart by picking one: the first member of the lowest such class
    /// gets the lowest rank of it, and the classes are settled again.
    /// Where the members of the class can be mapped onto each other (a
    /// ring), every pick gives the same ranks to the same shape.
    fn pick_apart(&mut self) {
        let mut from = 0;
        loop {
            let next = self.by_start.range(from..).find(|(_, class)| {
                self.members[**class].len() > 1 && self.is_tied_to_others(**class)
            });
            let Some((start, class)) = next.map(|(start, class)| (*start, *class)) else {
                return;
            };
            let Some(picked) = self.members[class].first().copied() else {
                return;
            };
            let total = self.members[class].len();
            self.leave(picked);
            self.by_start.remove(&start);
            self.add(vec![picked], start);
            self.start[class] = start + 1;
            self.by_start.insert(start + 1, class);
            debug_assert_eq!(self.members[class].len(), total - 1);
            let mut look_at = Vec::new();
            self.next_to(picked, true, &mut look_at);
            self.settle(look_at, true);
            from = start + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ranks;

    #[test]
    fn a_chain_is_ranked_from_its_head() {
        // 0 names itself, and each other object the one before it.
        let named: Vec<Vec<Option<usize>>> = (0..50usize)
            .map(|i| vec![Some(i.saturating_sub(1))])
            .collect();
        let first = vec![0; 50];
        assert_eq!(ranks(&first, &named), (0..50).collect::<Vec<usize>>());
    }

    #[test]
    fn the_first_ranks_keep_their_order() {
        let named = vec![vec![Some(1)], vec![Some(0)], vec![], vec![]];
        let found = ranks(&[1, 0, 0, 2], &named);
        assert!(found[1] < found[0] && found[2] < found[0] && found[0] < found[3]);
    }

    /// The shape of a ring decides its ranks, whichever object is listed
    /// first: each object names the one of the next rank down the ring.
    #[test]
    fn a_ring_gets_the_same_ranks_in_either_direction_of_the_list() {
        let shape = |named: &[Vec<Option<usize>>]| {
            let found = ranks(&[0, 0, 0], named);
            let mut edges: Vec<(usize, usize)> = (0..3)
                .map(|i| (found[i], found[named[i][0].unwrap()]))
                .collect();
            edges.sort();
            edges
        };
        let one = shape(&[vec![Some(1)], vec![Some(2)], vec![Some(0)]]);
        let two = shape(&[vec![Some(2)], vec![Some(0)], vec![Some(1)]]);
        assert_eq!(one, two);
        assert_eq!(one.len(), 3);
    }

    /// What names an object tells it from one that nothing names.
    #[test]
    fn an_object_is_told_by_what_names_it() {
        let found = ranks(&[0, 0, 1], &[vec![], vec![], vec![Some(1)]]);
        assert_ne!(found[0], found[1]);
        let other = ranks(&[0, 0, 1], &[vec![], vec![], vec![Some(0)]]);
        assert_eq!(found[1], other[0]);
    }

    /// Objects that name nothing and are named by nothing stay alike.
    #[test]
    fn objects_without_references_keep_one_rank() {
        assert_eq!(ranks(&[0, 0, 0], &[vec![], vec![None], vec![]]).len(), 3);
        assert_eq!(ranks(&[0, 0], &[vec![], vec![]]), [0, 0]);
    }

    /// A long chain and many equal rings are ranked in time that does not
    /// grow with the square of their number.
    #[test]
    fn long_chains_and_many_rings_are_ranked_in_near_linear_time() {
        let n = 60_000usize;
        let chain: Vec<Vec<Option<usize>>> =
            (0..n).map(|i| vec![Some(i.saturating_sub(1))]).collect();
        let started = std::time::Instant::now();
        let found = ranks(&vec![0; n], &chain);
        assert_eq!(found[n - 1], n - 1);
        let rings: Vec<Vec<Option<usize>>> = (0..n)
            .map(|i| vec![Some(i - i % 3 + (i + 1) % 3)])
            .collect();
        let found = ranks(&vec![0; n], &rings);
        let distinct: std::collections::BTreeSet<usize> = found.into_iter().collect();
        assert_eq!(distinct.len(), n);
        let took = started.elapsed();
        assert!(took.as_millis() < 3_000, "{took:?}");
    }
}
