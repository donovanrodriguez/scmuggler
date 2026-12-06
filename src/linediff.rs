//! Line diff with unified output. The edit script comes from Myers' O(ND)
//! algorithm ("An O(ND) Difference Algorithm and Its Variations", 1986), so
//! it has the fewest inserted and deleted lines possible.

/// One step of an edit script that turns the old lines into the new ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Equal,
    Delete,
    Insert,
}

/// The search keeps one row of end points per edit distance: row `d` holds
/// `2d - 1` `usize` values, so the rows up to this distance hold about
/// 2048 squared values, which is 32 MiB on a 64-bit target. Past this
/// distance the two texts are reported as one block that replaces the
/// other, which is still a correct diff, only not the shortest one.
const MAX_DISTANCE: usize = 2048;

/// The edit script from `a` to `b`. Within a run of changes the deletes come
/// before the inserts.
pub fn edit_script<T: PartialEq>(a: &[T], b: &[T]) -> Vec<Op> {
    edit_script_within(a, b, MAX_DISTANCE)
}

fn edit_script_within<T: PartialEq>(a: &[T], b: &[T], max_distance: usize) -> Vec<Op> {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[prefix..], &b[prefix..]);
    let suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (a, b) = (&a[..a.len() - suffix], &b[..b.len() - suffix]);

    let mut ops = vec![Op::Equal; prefix];
    ops.extend(deletes_first(middle(a, b, max_distance)));
    ops.extend(std::iter::repeat_n(Op::Equal, suffix));
    ops
}

/// Reorders each run of changes so its deletes come first. The search was
/// not seen to return an insert before a delete (every pair of words up to
/// five letters and 20,000 generated pairs were tried), but nothing proves
/// that it cannot, and the unified output relies on the order.
fn deletes_first(ops: Vec<Op>) -> Vec<Op> {
    let mut out = Vec::with_capacity(ops.len());
    let mut inserts = 0;
    for op in ops {
        match op {
            Op::Delete => out.push(Op::Delete),
            Op::Insert => inserts += 1,
            Op::Equal => {
                out.extend(std::iter::repeat_n(Op::Insert, inserts));
                inserts = 0;
                out.push(Op::Equal);
            }
        }
    }
    out.extend(std::iter::repeat_n(Op::Insert, inserts));
    out
}

/// Myers' greedy search. `v[k]` is the furthest `x` reached on diagonal
/// `k = x - y`; `rows[d]` is `v` as it was before step `d`, which is what
/// the walk back from the end needs.
fn middle<T: PartialEq>(a: &[T], b: &[T], max_distance: usize) -> Vec<Op> {
    let (n, m) = (a.len(), b.len());
    if n == 0 || m == 0 {
        let mut ops = vec![Op::Delete; n];
        ops.extend(std::iter::repeat_n(Op::Insert, m));
        return ops;
    }
    let limit = (n + m).min(max_distance);
    let offset = limit + 1;
    let mut v = vec![0usize; 2 * limit + 3];
    let mut rows: Vec<Vec<usize>> = Vec::new();
    let at = |k: isize| (offset as isize + k) as usize;

    for d in 0..=limit as isize {
        let reach = (d - 1).max(0);
        rows.push(v[at(-reach)..=at(reach)].to_vec());
        for k in (-d..=d).step_by(2) {
            let mut x = if k == -d || (k != d && v[at(k - 1)] < v[at(k + 1)]) {
                v[at(k + 1)]
            } else {
                v[at(k - 1)] + 1
            };
            let mut y = (x as isize - k) as usize;
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[at(k)] = x;
            if x >= n && y >= m {
                return walk_back(&rows, n, m);
            }
        }
    }
    let mut ops = vec![Op::Delete; n];
    ops.extend(std::iter::repeat_n(Op::Insert, m));
    ops
}

fn walk_back(rows: &[Vec<usize>], n: usize, m: usize) -> Vec<Op> {
    let (mut x, mut y) = (n, m);
    let mut ops = Vec::new();
    for d in (1..rows.len() as isize).rev() {
        let row = &rows[d as usize];
        let get = |k: isize| row[(k + d - 1) as usize];
        let k = x as isize - y as isize;
        let down = k == -d || (k != d && get(k - 1) < get(k + 1));
        let prev_k = if down { k + 1 } else { k - 1 };
        let prev_x = get(prev_k);
        let prev_y = (prev_x as isize - prev_k) as usize;
        while x > prev_x && y > prev_y {
            ops.push(Op::Equal);
            x -= 1;
            y -= 1;
        }
        if down {
            ops.push(Op::Insert);
            y -= 1;
        } else {
            ops.push(Op::Delete);
            x -= 1;
        }
    }
    ops.extend(std::iter::repeat_n(Op::Equal, x));
    ops.reverse();
    ops
}

/// Unified diff of two texts by line, with `context` unchanged lines around
/// each change and no file header. Hunks whose context would touch are
/// joined. Empty when the texts are equal. A last line without a newline is
/// followed by the usual `\ No newline at end of file` marker.
pub fn unified(old: &str, new: &str, context: usize) -> String {
    let a: Vec<&str> = old.split_inclusive('\n').collect();
    let b: Vec<&str> = new.split_inclusive('\n').collect();
    let ops = edit_script(&a, &b);

    // Each step with the index of its line in `a` and in `b`.
    let mut steps = Vec::with_capacity(ops.len());
    let (mut i, mut j) = (0, 0);
    for op in ops {
        steps.push((op, i, j));
        match op {
            Op::Equal => {
                i += 1;
                j += 1;
            }
            Op::Delete => i += 1,
            Op::Insert => j += 1,
        }
    }

    let changed: Vec<usize> = (0..steps.len())
        .filter(|&s| steps[s].0 != Op::Equal)
        .collect();
    let mut out = String::new();
    let mut at = 0;
    while at < changed.len() {
        let mut last = at;
        while last + 1 < changed.len() && changed[last + 1] - changed[last] - 1 <= 2 * context {
            last += 1;
        }
        let start = changed[at].saturating_sub(context);
        let end = (changed[last] + context + 1).min(steps.len());
        let hunk = &steps[start..end];
        let old_len = hunk.iter().filter(|s| s.0 != Op::Insert).count();
        let new_len = hunk.iter().filter(|s| s.0 != Op::Delete).count();
        out.push_str(&format!(
            "@@ -{} +{} @@\n",
            range(hunk[0].1, old_len),
            range(hunk[0].2, new_len)
        ));
        for &(op, i, j) in hunk {
            let (sign, line) = match op {
                Op::Equal => (' ', a[i]),
                Op::Delete => ('-', a[i]),
                Op::Insert => ('+', b[j]),
            };
            out.push(sign);
            out.push_str(line);
            if !line.ends_with('\n') {
                out.push_str("\n\\ No newline at end of file\n");
            }
        }
        at = last + 1;
    }
    out
}

/// A hunk range as GNU diff writes it: the 1-based first line and the
/// length, the length left out when it is 1, and an empty range placed on
/// the line before it.
fn range(start: usize, len: usize) -> String {
    match len {
        1 => format!("{}", start + 1),
        0 => format!("{start},0"),
        _ => format!("{},{len}", start + 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applies an edit script to `a` and checks every `Equal` step.
    fn apply<T: PartialEq + Clone + std::fmt::Debug>(a: &[T], b: &[T], ops: &[Op]) -> Vec<T> {
        let (mut i, mut j) = (0, 0);
        let mut out = Vec::new();
        for op in ops {
            match op {
                Op::Equal => {
                    assert_eq!(a[i], b[j], "Equal step over different items");
                    out.push(a[i].clone());
                    i += 1;
                    j += 1;
                }
                Op::Delete => i += 1,
                Op::Insert => {
                    out.push(b[j].clone());
                    j += 1;
                }
            }
        }
        assert_eq!((i, j), (a.len(), b.len()), "script does not cover both");
        out
    }

    fn changes(ops: &[Op]) -> usize {
        ops.iter().filter(|o| **o != Op::Equal).count()
    }

    /// Length of the longest common subsequence, by the textbook table.
    fn lcs(a: &[u8], b: &[u8]) -> usize {
        let mut t = vec![vec![0usize; b.len() + 1]; a.len() + 1];
        for i in 0..a.len() {
            for j in 0..b.len() {
                t[i + 1][j + 1] = if a[i] == b[j] {
                    t[i][j] + 1
                } else {
                    t[i][j + 1].max(t[i + 1][j])
                };
            }
        }
        t[a.len()][b.len()]
    }

    #[test]
    fn the_script_for_the_example_in_the_myers_paper_has_five_changes() {
        let (a, b) = (b"ABCABBA", b"CBABAC");
        let ops = edit_script(a, b);
        assert_eq!(apply(a, b, &ops), b);
        assert_eq!(changes(&ops), 5);
    }

    #[test]
    fn equal_and_empty_inputs() {
        assert_eq!(edit_script::<u8>(&[], &[]), []);
        assert_eq!(edit_script(b"ab", b"ab"), [Op::Equal, Op::Equal]);
        assert_eq!(edit_script(b"ab", b""), [Op::Delete, Op::Delete]);
        assert_eq!(edit_script(b"", b"ab"), [Op::Insert, Op::Insert]);
    }

    #[test]
    fn deletes_come_before_inserts_in_a_run_of_changes() {
        assert_eq!(
            edit_script(b"axyb", b"apqb"),
            [
                Op::Equal,
                Op::Delete,
                Op::Delete,
                Op::Insert,
                Op::Insert,
                Op::Equal
            ]
        );
    }

    /// Every pair of strings over three letters up to length 5: the script
    /// must rebuild `b` and have exactly `n + m - 2 * lcs` changes.
    #[test]
    fn every_short_script_is_correct_and_shortest() {
        let mut words: Vec<Vec<u8>> = vec![vec![]];
        let mut from = 0;
        for _ in 0..5 {
            let upto = words.len();
            for w in from..upto {
                for c in b"abc" {
                    let mut next = words[w].clone();
                    next.push(*c);
                    words.push(next);
                }
            }
            from = upto;
        }
        assert_eq!(words.len(), 364);
        for a in &words {
            for b in &words {
                let ops = edit_script(a, b);
                assert_eq!(&apply(a, b, &ops), b);
                assert_eq!(
                    changes(&ops),
                    a.len() + b.len() - 2 * lcs(a, b),
                    "{a:?} {b:?}"
                );
            }
        }
    }

    #[test]
    fn deletes_first_moves_the_inserts_of_a_run_behind_its_deletes() {
        use Op::{Delete as D, Equal as E, Insert as I};
        assert_eq!(
            deletes_first(vec![I, D, I, D, E, I, E, D, I, D]),
            [D, D, I, I, E, I, E, D, D, I]
        );
        assert_eq!(deletes_first(vec![]), []);
    }

    /// Longer generated inputs with few distinct lines, so there are many
    /// equally short scripts to choose from.
    #[test]
    fn generated_scripts_are_correct_and_shortest() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        for _ in 0..300 {
            let a: Vec<u8> = (0..next(60)).map(|_| next(4) as u8).collect();
            let mut b = a.clone();
            for _ in 0..next(12) {
                let at = next(b.len() as u64 + 1) as usize;
                if next(2) == 0 || b.is_empty() {
                    b.insert(at, next(4) as u8);
                } else {
                    b.remove(at.min(b.len() - 1));
                }
            }
            let ops = edit_script(&a, &b);
            assert_eq!(apply(&a, &b, &ops), b);
            assert_eq!(changes(&ops), a.len() + b.len() - 2 * lcs(&a, &b));
        }
    }

    #[test]
    fn past_the_distance_limit_the_script_is_still_correct() {
        let (a, b) = (b"xaybzc", b"paqbrc");
        let ops = edit_script_within(a, b, 2);
        assert_eq!(apply(a, b, &ops), b);
        assert_eq!(changes(&ops), 10);
        assert_eq!(changes(&edit_script_within(a, b, 6)), 6);
    }

    #[test]
    fn unified_output_for_one_changed_line() {
        let old = "a\nb\nc\nd\ne\nf\ng\n";
        let new = "a\nb\nc\nD\ne\nf\ng\n";
        assert_eq!(
            unified(old, new, 2),
            "@@ -2,5 +2,5 @@\n b\n c\n-d\n+D\n e\n f\n"
        );
        assert_eq!(unified(old, new, 0), "@@ -4 +4 @@\n-d\n+D\n");
    }

    #[test]
    fn equal_texts_give_no_output() {
        assert_eq!(unified("a\nb\n", "a\nb\n", 2), "");
        assert_eq!(unified("", "", 2), "");
    }

    #[test]
    fn an_empty_side_has_a_zero_range() {
        assert_eq!(unified("", "a\nb\n", 2), "@@ -0,0 +1,2 @@\n+a\n+b\n");
        assert_eq!(unified("a\n", "", 2), "@@ -1 +0,0 @@\n-a\n");
        assert_eq!(unified("a\nb\nc\n", "a\nc\n", 0), "@@ -2 +1,0 @@\n-b\n");
        assert_eq!(unified("a\nc\n", "a\nb\nc\n", 0), "@@ -1,0 +2 @@\n+b\n");
    }

    #[test]
    fn changes_closer_than_twice_the_context_share_a_hunk() {
        let old = "1\n2\n3\n4\n5\n6\n7\n8\n9\n";
        let near = "1\nX\n3\n4\n5\n6\nY\n8\n9\n";
        assert_eq!(
            unified(old, near, 2),
            "@@ -1,9 +1,9 @@\n 1\n-2\n+X\n 3\n 4\n 5\n 6\n-7\n+Y\n 8\n 9\n"
        );
        let far = "1\nX\n3\n4\n5\n6\n7\nY\n9\n";
        assert_eq!(
            unified(old, far, 2),
            "@@ -1,4 +1,4 @@\n 1\n-2\n+X\n 3\n 4\n@@ -6,4 +6,4 @@\n 6\n 7\n-8\n+Y\n 9\n"
        );
    }

    #[test]
    fn a_last_line_without_a_newline_is_marked() {
        assert_eq!(
            unified("a\nb", "a\nc\n", 2),
            "@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n"
        );
        assert_eq!(
            unified("a\n", "a", 2),
            "@@ -1 +1 @@\n-a\n+a\n\\ No newline at end of file\n"
        );
    }

    #[test]
    fn a_moved_line_is_one_delete_and_one_insert() {
        assert_eq!(
            unified("a\nb\nc\nd\n", "b\nc\nd\na\n", 1),
            "@@ -1,2 +1 @@\n-a\n b\n@@ -4 +3,2 @@\n d\n+a\n"
        );
    }
}
