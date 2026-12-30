//! Review of the split of `Collection::drop_refused_empties` into
//! `drop_unsent` and its three parts: the old function, as it was, against
//! the new one on generated bodies of every collection.

use super::*;
use crate::json::{json, Map, Value};

/// `Collection::drop_refused_empties` as it was before the split.
fn drop_refused_empties(c: &Collection, body: &mut Value) {
    if let Some(fields) = body.as_object_mut() {
        for key in c.write.unsent_when_empty {
            if matches!(fields.get(*key), Some(Value::Array(items)) if items.is_empty()) {
                fields.remove(*key);
            }
        }
        for key in c.write.unsent_when_false {
            if fields.get(*key) == Some(&Value::Bool(false)) {
                fields.remove(*key);
            }
        }
        for (key, word) in c.write.unsent_words {
            let only_the_word = matches!(
                fields.get(*key),
                Some(Value::Array(items)) if items.len() == 1 && items[0].as_str() == Some(word)
            );
            if only_the_word {
                fields.remove(*key);
            }
        }
    }
    for path in c.write.unsent_empty_objects {
        let (above, key) = path.rsplit_once('.').unwrap_or(("", path));
        let mut at = Some(&mut *body);
        for part in above.split('.').filter(|p| !p.is_empty()) {
            at = at
                .and_then(|v| v.as_object_mut())
                .and_then(|o| o.get_mut(part));
        }
        if let Some(fields) = at.and_then(|v| v.as_object_mut()) {
            if matches!(fields.get(key), Some(Value::Object(o)) if o.is_empty()) {
                fields.remove(key);
            }
        }
    }
    for (path, default) in c.write.unsent_defaults {
        let (above, key) = path.rsplit_once('.').unwrap_or(("", path));
        let mut at = Some(&mut *body);
        for part in above.split('.').filter(|p| !p.is_empty()) {
            at = at
                .and_then(|v| v.as_object_mut())
                .and_then(|o| o.get_mut(part));
        }
        if let Some(fields) = at.and_then(|v| v.as_object_mut()) {
            if fields.get(key).and_then(Value::as_str) == Some(default) {
                fields.remove(key);
            }
        }
    }
    if let Some(SentEntries { path, names, .. }) = c.write.sent_entries {
        let mut at = Some(&mut *body);
        for part in path.split('.') {
            at = at
                .and_then(|v| v.as_object_mut())
                .and_then(|o| o.get_mut(part));
        }
        if let Some(Value::Array(entries)) = at {
            entries.retain(|e| {
                e.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| names.contains(&n))
            });
        }
    }
}

/// xorshift64*, with a constant seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[(self.next() % of.len() as u64) as usize]
    }
}

/// Puts `value` at the dotted `path` of `body`, making objects on the
/// way, unless something that is no object is in the way.
fn put(body: &mut Value, path: &str, value: Value) {
    let mut at = body;
    let parts: Vec<&str> = path.split('.').collect();
    for part in &parts[..parts.len() - 1] {
        let Some(fields) = at.as_object_mut() else {
            return;
        };
        at = fields
            .entry(part.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    if let Some(fields) = at.as_object_mut() {
        fields.insert(parts[parts.len() - 1].to_string(), value);
    }
}

/// The paths the registry names for what a write leaves out, of every
/// collection, so that a body of one collection also holds the keys of
/// the others.
fn every_path() -> Vec<&'static str> {
    let mut paths = Vec::new();
    for c in all_collections() {
        paths.extend(c.write.unsent_when_empty);
        paths.extend(c.write.unsent_when_false);
        paths.extend(c.write.unsent_empty_objects);
        paths.extend(c.write.unsent_defaults.iter().map(|(p, _)| *p));
        paths.extend(c.write.unsent_words.iter().map(|(p, _)| *p));
        if let Some(entries) = c.write.sent_entries {
            paths.push(entries.path);
        }
    }
    paths.sort_unstable();
    paths.dedup();
    paths
}

fn values_for(c: &Collection) -> Vec<Value> {
    let mut values = vec![
        json!(false),
        json!(true),
        json!(null),
        json!([]),
        json!({}),
        json!(["any"]),
        json!(["any", "Windows"]),
        json!([false]),
        json!("text"),
        json!(0),
        json!({"inner": false}),
        json!([{"name": "connect-method", "value": "x"}, {"name": "other", "value": "y"},
               {"value": "nameless"}, "text"]),
        json!([{"name": "other"}]),
    ];
    for (_, default) in c.write.unsent_defaults {
        values.push(Value::from(*default));
        values.push(json!([(*default)]));
    }
    for (_, word) in c.write.unsent_words {
        values.push(json!([(*word)]));
        values.push(Value::from(*word));
        values.push(json!([(*word), (*word)]));
    }
    if let Some(entries) = c.write.sent_entries {
        let named: Vec<Value> = entries
            .names
            .iter()
            .map(|n| json!({"name": (*n)}))
            .collect();
        values.push(Value::Array(named));
    }
    values
}

/// The split changed nothing: for every collection, the old function and
/// `drop_unsent` give the same body.
#[test]
fn rev5b_ok_the_split_of_what_a_write_leaves_out_changes_no_body() {
    let paths = every_path();
    assert!(paths.len() >= 6, "the control: {paths:?}");
    let mut rng = Rng(0x5EED_5B5B_0000_0001);
    let (mut bodies, mut changed) = (0, 0);
    for c in all_collections() {
        let values = values_for(c);
        let w = &c.write;
        let ruled = !(w.unsent_when_empty.is_empty()
            && w.unsent_when_false.is_empty()
            && w.unsent_empty_objects.is_empty()
            && w.unsent_defaults.is_empty()
            && w.unsent_words.is_empty()
            && w.sent_entries.is_none());
        let rounds = match ruled {
            true => 1_500,
            false => 20,
        };
        for round in 0..rounds {
            let mut body = match round % 20 {
                0 => json!("no object"),
                1 => json!([{"ipv6": false}]),
                _ => json!({"name": "x", "folder": "Shared"}),
            };
            for path in &paths {
                // A nested path is also tried as one literal key, and
                // with a value in the way of its parents.
                match rng.next() % 6 {
                    0 => {}
                    1 => {
                        if let Some(fields) = body.as_object_mut() {
                            fields.insert(path.to_string(), rng.pick(&values).clone());
                        }
                    }
                    2 => {
                        let top = path.split('.').next().unwrap();
                        put(&mut body, top, rng.pick(&values).clone());
                    }
                    _ => put(&mut body, path, rng.pick(&values).clone()),
                }
            }
            let (mut old, mut new) = (body.clone(), body.clone());
            drop_refused_empties(c, &mut old);
            c.drop_unsent(&mut new);
            assert_eq!(old, new, "{}: {body}", c.name);
            // What the server adds is a part of it, in either order.
            let mut other = body.clone();
            c.drop_server_added(&mut other);
            c.drop_unsent(&mut other);
            assert_eq!(other, new, "{}: {body}", c.name);
            let mut after = new.clone();
            c.drop_server_added(&mut after);
            assert_eq!(after, new, "{}: {body}", c.name);
            // Done twice it changes nothing more.
            let mut twice = new.clone();
            c.drop_unsent(&mut twice);
            assert_eq!(twice, new, "{}: {body}", c.name);
            bodies += 1;
            changed += usize::from(new != body);
        }
    }
    assert!(bodies > 5_000, "{bodies}");
    assert!(
        changed > 500,
        "the control: only {changed} bodies lost a key"
    );
}

/// What the server adds is a part of what a write leaves out, and no
/// more: `drop_server_added` takes out nothing that `drop_unsent` keeps,
/// and leaves the lists the API refuses and the entries it does not take.
#[test]
fn rev5b_ok_what_the_server_adds_is_a_part_of_what_a_write_leaves_out() {
    let (_, gateway) = collection_named("ike-gateways").unwrap();
    let mut body = json!({"name": "g", "ipv6": false, "protocol": {"version": "ikev2-preferred"}});
    gateway.drop_server_added(&mut body);
    assert_eq!(body, json!({"name": "g", "protocol": {}}));
    let mut kept = json!({"name": "g", "ipv6": true, "protocol": {"version": "ikev2"}});
    gateway.drop_server_added(&mut kept);
    assert_eq!(
        kept,
        json!({"name": "g", "ipv6": true, "protocol": {"version": "ikev2"}})
    );
    let (_, profile) = collection_named("agent-profiles").unwrap();
    let listed = json!({"name": "p", "os": ["any"],
        "gp_app_config": {"config": [{"name": "connect-method"}, {"name": "x"}]}});
    let mut body = listed.clone();
    profile.drop_server_added(&mut body);
    assert_eq!(body, listed, "the server adds none of these");
    profile.drop_unsent(&mut body);
    assert_eq!(
        body,
        json!({"name": "p", "gp_app_config": {"config": [{"name": "connect-method"}]}})
    );
    let (_, routing) = collection_named("bgp-routing").unwrap();
    let listed = json!({"outbound_routes_for_services": []});
    let mut body = listed.clone();
    routing.drop_server_added(&mut body);
    assert_eq!(body, listed);
    routing.drop_unsent(&mut body);
    assert_eq!(body, json!({}));
}
