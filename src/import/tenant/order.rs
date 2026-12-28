//! The order in which the creates and updates of one collection are
//! planned and sent.

use super::changes::TenantChange;
use super::cx::strings;
use crate::import::Kind;
use crate::json::Value;
use crate::scope::TenantCollection;
use std::collections::{BTreeMap, BTreeSet};

/// The creates and updates of `c` in the order they are written, and the
/// names of the objects whose parents form a loop.
pub(super) fn write_order<'c, 'r>(
    c: &'static TenantCollection,
    changes: &'c [TenantChange<'r>],
) -> (Vec<&'c TenantChange<'r>>, BTreeSet<&'r str>) {
    let mut mine: Vec<&TenantChange> = changes
        .iter()
        .filter(|ch| std::ptr::eq(ch.c, c) && ch.kind != Kind::Delete)
        .collect();
    let (depths, looping) = parent_depths(c, &mine);
    let mut order: Vec<(usize, &TenantChange)> = mine
        .iter()
        .map(|ch| (depths.get(ch.name).copied().unwrap_or(0), *ch))
        .collect();
    let later = |ch: &TenantChange| {
        let flagged = |key| ch.wanted.and_then(|v| v.get(key)) == Some(&Value::Bool(true));
        c.plan.first.is_some_and(|key| !flagged(key))
    };
    let own_depth = own_depths(c, &mine);
    // One that takes a member another object gives up comes after it.
    let gains = |ch: &TenantChange| {
        let Some((key, current)) = c.plan.exclusive.zip(ch.current) else {
            return false;
        };
        let had = strings(current.get(key));
        strings(ch.wanted.and_then(|v| v.get(key)))
            .iter()
            .any(|m| !had.contains(m))
    };
    order.sort_by_key(|(depth, ch)| {
        let own = own_depth.get(ch.name).copied().unwrap_or(0);
        let rank = c.plan.ranked.and_then(|key| ch.wanted?.get(key)?.as_u64());
        (*depth, gains(ch), later(ch), own, rank, ch.name)
    });
    mine = order.into_iter().map(|(_, ch)| ch).collect();
    (mine, looping)
}

/// How deep each object sits below the objects it names as its parents,
/// and the names on a loop of parents.
fn parent_depths<'r>(
    c: &'static TenantCollection,
    mine: &[&TenantChange<'r>],
) -> (BTreeMap<&'r str, usize>, BTreeSet<&'r str>) {
    // An object is written after the one it names as its parent. The
    // depths are found once per object, and a loop of parents (which
    // the checks below refuse) ends the walk.
    let parents: BTreeMap<&str, &str> = match c.content.parent_key {
        Some(key) => mine
            .iter()
            .filter_map(|ch| Some((ch.name, ch.wanted?.get(key)?.as_str()?)))
            .collect(),
        None => BTreeMap::new(),
    };
    let mut depths: BTreeMap<&str, usize> = BTreeMap::new();
    let mut looping: BTreeSet<&str> = BTreeSet::new();
    for ch in mine {
        let mut path: Vec<&str> = Vec::new();
        let mut on_path: BTreeSet<&str> = BTreeSet::new();
        let mut at = ch.name;
        let mut base = 0;
        loop {
            if let Some(&known) = depths.get(at) {
                base = known + 1;
                break;
            }
            if !on_path.insert(at) {
                let from = path.iter().position(|n| *n == at).unwrap_or(0);
                looping.extend(path[from..].iter().copied());
                break;
            }
            path.push(at);
            match parents.get(at) {
                Some(parent) => at = parent,
                None => break,
            }
        }
        for (k, name) in path.iter().rev().enumerate() {
            depths.entry(name).or_insert(base + k);
        }
    }
    (depths, looping)
}

/// How deep each object sits below the objects of its own collection that
/// it names.
fn own_depths<'r>(
    c: &'static TenantCollection,
    mine: &[&TenantChange<'r>],
) -> BTreeMap<&'r str, usize> {
    // An object that names others of its own collection comes after
    // them, at any depth. A loop ends the walk; the checks below leave
    // what it cannot order out.
    let mut own: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for ch in mine.iter().filter(|_| c.content.parent_key.is_none()) {
        let named = ch.wanted.map(|v| c.referenced(v)).unwrap_or_default();
        let names = named.into_iter().flat_map(|(r, name)| r.points(name));
        let names: Vec<&str> = names
            .filter(|(to, name)| *to == c.name && *name != ch.name)
            .map(|(_, name)| name)
            .collect();
        if !names.is_empty() {
            own.insert(ch.name, names);
        }
    }
    let mut own_depth: BTreeMap<&str, usize> = BTreeMap::new();
    for _ in 0..own.len() {
        let mut moved = false;
        for (name, named) in &own {
            let below = named.iter().map(|n| own_depth.get(n).copied().unwrap_or(0));
            let depth = 1 + below.max().unwrap_or(0);
            if depth <= own.len() && own_depth.get(name) != Some(&depth) {
                own_depth.insert(name, depth);
                moved = true;
            }
        }
        if !moved {
            break;
        }
    }
    own_depth
}
