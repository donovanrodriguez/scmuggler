//! Config scopes.
//!
//! SCM config lives in three kinds of place, and a snapshot has one area for
//! each:
//!
//! - a folder: the collections in `client::EXPORT_PATHS`, listed with
//!   `folder=<name>` and written to `<dir>/<collection>.yaml`
//! - a snippet: the rules of every rulebase
//!   (`client::snippet_collections`), listed with `snippet=<name>` and
//!   written to `snippets/<dir>/<collection>.yaml`
//! - the tenant: the collections of a `TenantApi`, which belong to no folder
//!   and are written to `tenant/<api>/<collection>.yaml`
//!
//! A tenant API has its own host, list shape, paging, and write paths, so
//! each one is described here as data and the client, the export, `diff`,
//! and the import planner work from that description. Adding an API means
//! adding a `TenantApi` to `TENANT_APIS`.
//!
//! The AI Security (Prisma AIRS) entries follow the management API spec
//! (`prisma-airs/management/mgmt-service_latest.yaml` in the pan.dev repo)
//! and a live check on 2026-12-06; see "AI Security API facts" in CLAUDE.md.

use crate::json::{self, Value};
use std::collections::BTreeMap;

/// A place inside an object that names an object of another collection of
/// the same API and carries that object's server id next to the name. The
/// id means nothing in another tenant, so a snapshot keeps only the name
/// and a write puts the target tenant's id back.
#[derive(Debug)]
pub struct IdRef {
    /// Object keys from the item down to the referring objects, joined with
    /// `.`; an array on the way adds no part.
    pub path: &'static str,
    /// Name of the collection the reference points into.
    pub to: &'static str,
    pub name_key: &'static str,
    pub id_key: &'static str,
    /// The referring object also repeats the revision of its target here.
    pub revision_key: Option<&'static str>,
}

/// One tenant-level collection.
#[derive(Debug)]
pub struct TenantCollection {
    /// Snapshot file name; unique within the API.
    pub name: &'static str,
    pub list_path: &'static str,
    /// Key of the item array in a list response.
    pub list_key: &'static str,
    pub name_key: &'static str,
    pub id_key: &'static str,
    /// Key of the revision counter the server keeps per object.
    pub revision_key: Option<&'static str>,
    /// True when a listing holds one item per stored revision of an object,
    /// each with its own id. A snapshot keeps the highest revision.
    pub every_revision_listed: bool,
    /// Top-level keys the server assigns; a snapshot does not hold them and
    /// a write does not send them.
    pub strip: &'static [&'static str],
    pub refs: &'static [IdRef],
    /// `POST <create_path>`.
    pub create_path: &'static str,
    /// `PUT <update_path>/<id>`.
    pub update_path: &'static str,
    /// `DELETE <delete_path>/<id>`.
    pub delete_path: &'static str,
}

/// How a list request of an API pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paging {
    /// `offset` and `limit` in the query; the answer holds
    /// `pagination: {limit, skip, total_items}` and, while more items
    /// remain, `next_offset`.
    OffsetWithTotalItems,
}

/// A config API whose objects belong to the tenant and to no folder.
#[derive(Debug)]
pub struct TenantApi {
    /// Directory name under `tenant/` and the name in the manifest. Only
    /// lower-case ASCII letters, digits, and `-`.
    pub name: &'static str,
    /// What the API is called in messages.
    pub title: &'static str,
    /// Scheme and host; the paths of the collections follow it.
    pub base_url: &'static str,
    pub paging: Paging,
    pub page_size: usize,
    /// In dependency order: a collection comes after the ones its objects
    /// refer to.
    pub collections: &'static [TenantCollection],
}

const AIRS_TOPIC_REF: IdRef = IdRef {
    path: "policy.ai-security-profiles.model-configuration.model-protection.topic-list.topic",
    to: "topics",
    name_key: "topic_name",
    id_key: "topic_id",
    revision_key: Some("revision"),
};

/// AI Security (Prisma AIRS) management config: custom topics and the
/// security profiles that can name them. API keys are secrets and are
/// never read. Customer apps, DLP profiles, and deployment profiles are not
/// exported (see CLAUDE.md for the reasons).
pub static AIRS: TenantApi = TenantApi {
    name: "airs",
    title: "AI Security (Prisma AIRS)",
    base_url: "https://api.sase.paloaltonetworks.com",
    paging: Paging::OffsetWithTotalItems,
    page_size: 100,
    collections: &[
        TenantCollection {
            name: "topics",
            list_path: "/aisec/v1/mgmt/topics",
            list_key: "custom_topics",
            name_key: "topic_name",
            id_key: "topic_id",
            revision_key: Some("revision"),
            every_revision_listed: false,
            strip: &[
                "topic_id",
                "revision",
                "last_modified_ts",
                "created_ts",
                "created_by",
                "updated_by",
                "csp_id",
                "tsg_id",
            ],
            refs: &[],
            create_path: "/aisec/v1/mgmt/topic",
            update_path: "/aisec/v1/mgmt/topic/uuid",
            delete_path: "/aisec/v1/mgmt/topic",
        },
        TenantCollection {
            name: "profiles",
            list_path: "/aisec/v1/mgmt/profiles",
            list_key: "ai_profiles",
            name_key: "profile_name",
            id_key: "profile_id",
            revision_key: Some("revision"),
            every_revision_listed: true,
            strip: &[
                "profile_id",
                "revision",
                "last_modified_ts",
                "created_by",
                "updated_by",
                "csp_id",
                "tsg_id",
            ],
            refs: &[AIRS_TOPIC_REF],
            create_path: "/aisec/v1/mgmt/profile",
            update_path: "/aisec/v1/mgmt/profile/uuid",
            delete_path: "/aisec/v1/mgmt/profile",
        },
    ],
};

/// Every tenant API an export reads, in the order it reads them.
pub static TENANT_APIS: &[&TenantApi] = &[&AIRS];

/// The API called `name` in a manifest.
pub fn api(name: &str) -> Option<&'static TenantApi> {
    TENANT_APIS.iter().copied().find(|a| a.name == name)
}

impl TenantApi {
    pub fn collection(&self, name: &str) -> Option<&'static TenantCollection> {
        self.collections.iter().find(|c| c.name == name)
    }
}

/// What a raw listing says about one stored revision of an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub id: String,
    pub revision: Option<u64>,
    /// The objects this revision names, as collection and name.
    pub names: Vec<(&'static str, String)>,
}

/// The id and revision a reference to an object carries.
pub type Known = (String, Option<u64>);

fn each<'v>(v: &'v Value, parts: &[&str], found: &mut Vec<&'v Value>) {
    match v {
        Value::Array(members) => {
            for m in members {
                each(m, parts, found);
            }
        }
        Value::Object(map) => match parts.split_first() {
            None => found.push(v),
            Some((key, rest)) => {
                if let Some(child) = map.get(*key) {
                    each(child, rest, found);
                }
            }
        },
        _ => {}
    }
}

fn each_mut(
    v: &mut Value,
    parts: &[&str],
    change: &mut dyn FnMut(&mut json::Map) -> Result<(), String>,
) -> Result<(), String> {
    match v {
        Value::Array(members) => members
            .iter_mut()
            .try_for_each(|m| each_mut(m, parts, change)),
        Value::Object(map) => match parts.split_first() {
            None => change(map),
            Some((key, rest)) => match map.get_mut(*key) {
                Some(child) => each_mut(child, rest, change),
                None => Ok(()),
            },
        },
        _ => Ok(()),
    }
}

fn parts(path: &str) -> Vec<&str> {
    path.split('.').collect()
}

impl TenantCollection {
    /// The object's name, when it has a string one.
    pub fn name_of<'v>(&self, v: &'v Value) -> Option<&'v str> {
        v.get(self.name_key).and_then(Value::as_str)
    }

    /// The names `v` refers to, each with the reference that holds it.
    pub fn referenced<'v>(&self, v: &'v Value) -> Vec<(&'static IdRef, &'v str)> {
        let mut out = Vec::new();
        for reference in self.refs {
            let mut found = Vec::new();
            each(v, &parts(reference.path), &mut found);
            for holder in found {
                if let Some(name) = holder.get(reference.name_key).and_then(Value::as_str) {
                    out.push((reference, name));
                }
            }
        }
        out
    }

    /// What one raw item says about the revision it is: `None` when it has
    /// no string name or no string id.
    pub fn listed(&self, raw: &Value) -> Option<Listed> {
        let name = self.name_of(raw)?.to_string();
        let id = raw.get(self.id_key)?.as_str()?.to_string();
        let revision = self
            .revision_key
            .and_then(|k| raw.get(k))
            .and_then(Value::as_u64);
        let names = self
            .referenced(raw)
            .into_iter()
            .map(|(r, n)| (r.to, n.to_string()))
            .collect();
        Some(Listed {
            name,
            id,
            revision,
            names,
        })
    }

    /// The raw items a snapshot is built from. For a collection that lists
    /// every revision, that is the highest revision of each name; an item
    /// without an integer revision, or two items with one name and one
    /// revision, is an error, because nothing says which one is current.
    /// For any other collection two items with one name are an error. The
    /// message gives the item index and never the name.
    pub fn current(&self, raw: Vec<Value>) -> Result<Vec<Value>, String> {
        let mut best: BTreeMap<String, (Option<u64>, usize)> = BTreeMap::new();
        for (i, item) in raw.iter().enumerate() {
            let Some(name) = self.name_of(item) else {
                continue;
            };
            let revision = self
                .revision_key
                .and_then(|k| item.get(k))
                .and_then(Value::as_u64);
            if self.every_revision_listed && revision.is_none() {
                return Err(format!("item {i} has no integer revision"));
            }
            match best.get(name) {
                None => {
                    best.insert(name.to_string(), (revision, i));
                }
                Some(_) if !self.every_revision_listed => {
                    return Err(format!("item {i} has the name of an earlier item"));
                }
                Some((earlier, _)) if *earlier == revision => {
                    return Err(format!(
                        "item {i} has the name and the revision of an earlier item"
                    ));
                }
                Some((earlier, _)) if *earlier < revision => {
                    best.insert(name.to_string(), (revision, i));
                }
                Some(_) => {}
            }
        }
        let keep: Vec<bool> = raw
            .iter()
            .enumerate()
            .map(|(i, item)| match self.name_of(item) {
                Some(name) => best.get(name).is_some_and(|(_, at)| *at == i),
                None => true,
            })
            .collect();
        let mut keep = keep.into_iter();
        Ok(raw
            .into_iter()
            .filter(|_| keep.next().unwrap_or(false))
            .collect())
    }

    /// Canonical form of the current items: without the keys the server
    /// assigns (`strip` at the top level, the id and revision of each
    /// reference), sorted by name and then by the item's JSON text.
    pub fn canonicalize(&self, mut items: Vec<Value>) -> Vec<Value> {
        for item in &mut items {
            if let Some(fields) = item.as_object_mut() {
                for key in self.strip {
                    fields.remove(*key);
                }
            }
            for reference in self.refs {
                let _ = each_mut(item, &parts(reference.path), &mut |holder| {
                    holder.remove(reference.id_key);
                    if let Some(key) = reference.revision_key {
                        holder.remove(key);
                    }
                    Ok(())
                });
            }
        }
        items.sort_by_cached_key(|v| {
            (
                self.name_of(v).unwrap_or_default().to_string(),
                v.to_string(),
            )
        });
        items
    }

    /// The body of a create or update: the canonical object with the id and
    /// revision of every reference filled in from `known`, which answers for
    /// a collection name and an object name. A reference to a name `known`
    /// does not have is an error, because the API drops a reference that
    /// comes without an id (seen live). Messages never quote the object.
    pub fn write_body(
        &self,
        object: &Value,
        known: &dyn Fn(&str, &str) -> Option<Known>,
    ) -> Result<Value, String> {
        if object.as_object().is_none() {
            return Err("the object to write must be a JSON object".to_string());
        }
        if self.name_of(object).is_none_or(str::is_empty) {
            return Err(format!("the object has no `{}`", self.name_key));
        }
        let mut body = self
            .canonicalize(vec![object.clone()])
            .pop()
            .expect("canonicalize keeps every item");
        for reference in self.refs {
            each_mut(&mut body, &parts(reference.path), &mut |holder| {
                let Some(name) = holder.get(reference.name_key).and_then(Value::as_str) else {
                    return Err(format!(
                        "a reference under `{}` has no `{}`",
                        reference.path, reference.name_key
                    ));
                };
                let Some((id, revision)) = known(reference.to, name) else {
                    return Err(format!(
                        "a reference under `{}` names an object of `{}` whose id in the tenant \
                         is not known",
                        reference.path, reference.to
                    ));
                };
                holder.insert(reference.id_key.to_string(), Value::from(id));
                if let (Some(key), Some(revision)) = (reference.revision_key, revision) {
                    holder.insert(key.to_string(), Value::from(revision));
                }
                Ok(())
            })?;
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    fn topics() -> &'static TenantCollection {
        AIRS.collection("topics").unwrap()
    }

    fn profiles() -> &'static TenantCollection {
        AIRS.collection("profiles").unwrap()
    }

    fn profile(name: &str, revision: u64, topics: &[&str]) -> Value {
        let refs: Vec<Value> = topics
            .iter()
            .map(|t| json!({"topic_name": (*t), "topic_id": (format!("id-{t}")), "revision": 4, "severity": "medium"}))
            .collect();
        json!({
            "profile_name": name,
            "profile_id": (format!("id-{name}-{revision}")),
            "revision": revision,
            "active": true,
            "tsg_id": "1",
            "csp_id": "2",
            "created_by": "a@example.com",
            "updated_by": "a@example.com",
            "last_modified_ts": "2026-01-01T00:00:00Z",
            "policy": {
                "dlp-data-profiles": [],
                "ai-security-profiles": [{
                    "model-type": "default",
                    "model-configuration": {
                        "latency": {"max-inline-latency": 5},
                        "model-protection": [
                            {"name": "prompt-injection", "action": "block"},
                            {"name": "topic-guardrails", "action": "block",
                             "topic-list": [{"action": "block", "topic": refs}]}
                        ]
                    }
                }]
            }
        })
    }

    #[test]
    fn every_api_and_collection_has_a_plain_unique_name() {
        let plain = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        };
        for (i, a) in TENANT_APIS.iter().enumerate() {
            assert!(plain(a.name), "{}", a.name);
            assert!(a.base_url.starts_with("https://"));
            assert!(!a.base_url.ends_with('/'));
            assert!(TENANT_APIS[..i].iter().all(|b| b.name != a.name));
            for (j, c) in a.collections.iter().enumerate() {
                assert!(plain(c.name), "{}", c.name);
                assert!(a.collections[..j].iter().all(|d| d.name != c.name));
                for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                    assert!(path.starts_with('/') && !path.ends_with('/'), "{path}");
                }
            }
        }
    }

    #[test]
    fn a_collection_comes_after_the_collections_it_refers_to() {
        for a in TENANT_APIS {
            for (i, c) in a.collections.iter().enumerate() {
                for r in c.refs {
                    let at = a.collections.iter().position(|d| d.name == r.to);
                    assert!(at.is_some_and(|at| at < i), "{} -> {}", c.name, r.to);
                }
            }
        }
    }

    #[test]
    fn no_tenant_api_path_reads_or_writes_api_keys() {
        for api in TENANT_APIS {
            for c in api.collections {
                for path in [c.list_path, c.create_path, c.update_path, c.delete_path] {
                    assert!(!path.to_ascii_lowercase().contains("apikey"), "{path}");
                }
            }
        }
    }

    /// The token goes to every host named here, so the list is pinned.
    #[test]
    fn the_tenant_api_hosts_are_exactly_the_known_ones() {
        let hosts: Vec<(&str, &str)> = TENANT_APIS.iter().map(|a| (a.name, a.base_url)).collect();
        assert_eq!(hosts, [("airs", "https://api.sase.paloaltonetworks.com")]);
    }

    #[test]
    fn nameless_items_are_kept_and_sorted_by_their_json_text() {
        let a = json!({"description": "a"});
        let b = json!({"description": "b"});
        let named = json!({"topic_name": "n", "topic_id": "x", "revision": 1});
        let raw = vec![b.clone(), named.clone(), a.clone()];
        let current = topics().current(raw).unwrap();
        assert_eq!(current.len(), 3);
        let out = topics().canonicalize(current);
        assert_eq!(out, vec![a.clone(), b.clone(), json!({"topic_name": "n"})]);
        let again = topics().canonicalize(vec![a.clone(), named, b.clone()]);
        assert_eq!(out, again);
        let both = profiles().current(vec![a.clone(), b.clone()]).unwrap();
        assert_eq!(both, vec![a, b]);
    }

    #[test]
    fn two_items_with_one_name_sort_by_their_json_text() {
        let one = json!({"topic_name": "n", "description": "1"});
        let two = json!({"topic_name": "n", "description": "2"});
        let out = topics().canonicalize(vec![two.clone(), one.clone()]);
        assert_eq!(out, vec![one, two]);
    }

    #[test]
    fn a_topic_loses_every_key_the_server_assigns() {
        let raw = json!({"topic_name": "t", "topic_id": "x", "revision": 2, "active": true,
            "description": "d", "examples": ["e"], "created_ts": "2026-01-01T00:00:00Z",
            "last_modified_ts": "2026-01-01T00:00:00Z", "created_by": "a@example.com",
            "updated_by": "a@example.com", "csp_id": "1", "tsg_id": "2"});
        assert_eq!(
            topics().canonicalize(vec![raw]),
            vec![json!({"topic_name": "t", "active": true, "description": "d", "examples": ["e"]})]
        );
    }

    #[test]
    fn a_reference_without_a_name_is_not_a_reference_and_cannot_be_written() {
        let p = json!({"profile_name": "a", "policy": {"ai-security-profiles": [{
            "model-configuration": {"model-protection": [
                {"name": "topic-guardrails", "topic-list": [{"action": "block",
                    "topic": [{"severity": "medium"}]}]}
            ]}
        }]}});
        assert!(profiles().referenced(&p).is_empty());
        let e = profiles()
            .write_body(&p, &|_, _| Some((String::new(), None)))
            .unwrap_err();
        assert_eq!(
            e,
            "a reference under \
             `policy.ai-security-profiles.model-configuration.model-protection.topic-list.topic` \
             has no `topic_name`"
        );
    }

    #[test]
    fn write_body_refuses_an_empty_name() {
        let e = topics()
            .write_body(&json!({"topic_name": ""}), &|_, _| None)
            .unwrap_err();
        assert_eq!(e, "the object has no `topic_name`");
    }

    #[test]
    fn write_body_leaves_out_a_revision_the_tenant_did_not_give() {
        let stored = profiles()
            .canonicalize(vec![profile("a", 3, &["t"])])
            .pop()
            .unwrap();
        let body = profiles()
            .write_body(&stored, &|_, _| Some(("id-1".to_string(), None)))
            .unwrap();
        let topic = &body["policy"]["ai-security-profiles"][0]["model-configuration"]
            ["model-protection"][1]["topic-list"][0]["topic"][0];
        assert_eq!(
            topic.to_string(),
            r#"{"severity":"medium","topic_id":"id-1","topic_name":"t"}"#
        );
    }

    #[test]
    fn canonicalize_strips_server_keys_and_reference_ids_and_sorts_by_name() {
        let items = vec![profile("b", 2, &["t"]), profile("a", 1, &[])];
        let out = profiles().canonicalize(items);
        assert_eq!(profiles().name_of(&out[0]), Some("a"));
        let text = out[1].to_string();
        for gone in [
            "profile_id",
            "tsg_id",
            "csp_id",
            "created_by",
            "updated_by",
            "last_modified_ts",
            "topic_id",
            "revision",
        ] {
            assert!(!text.contains(gone), "{gone} in {text}");
        }
        assert!(text.contains("\"topic_name\":\"t\""));
        assert!(text.contains("\"severity\":\"medium\""));
        assert!(text.contains("\"active\":true"));
    }

    #[test]
    fn two_listing_orders_give_the_same_canonical_items() {
        let a = vec![profile("b", 2, &["t"]), profile("a", 1, &[])];
        let b = vec![profile("a", 1, &[]), profile("b", 2, &["t"])];
        assert_eq!(profiles().canonicalize(a), profiles().canonicalize(b));
    }

    #[test]
    fn a_null_topic_list_is_left_alone() {
        let p = json!({"profile_name": "a", "policy": {"ai-security-profiles": [{
            "model-configuration": {"model-protection": [
                {"name": "topic-guardrails", "topic-list": [{"action": "block", "topic": null}]}
            ]}
        }]}});
        let out = profiles().canonicalize(vec![p.clone()]);
        assert!(out[0].to_string().contains("\"topic\":null"));
        assert!(profiles().referenced(&p).is_empty());
    }

    #[test]
    fn current_keeps_the_highest_revision_of_each_name() {
        let raw = vec![
            profile("a", 3, &[]),
            profile("b", 1, &[]),
            profile("a", 1, &[]),
            profile("a", 2, &[]),
        ];
        let out = profiles().current(raw).unwrap();
        let seen: Vec<(String, u64)> = out
            .iter()
            .map(|v| {
                (
                    v["profile_name"].as_str().unwrap().to_string(),
                    v["revision"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(seen, [("a".to_string(), 3), ("b".to_string(), 1)]);
    }

    #[test]
    fn current_refuses_a_listing_that_does_not_say_which_revision_is_latest() {
        let twice = vec![profile("a", 2, &[]), profile("a", 2, &[])];
        let e = profiles().current(twice).unwrap_err();
        assert_eq!(e, "item 1 has the name and the revision of an earlier item");
        let mut bare = profile("a", 1, &[]);
        bare.as_object_mut().unwrap().remove("revision");
        let e = profiles().current(vec![bare]).unwrap_err();
        assert_eq!(e, "item 0 has no integer revision");
    }

    #[test]
    fn current_refuses_two_topics_with_one_name() {
        let t = json!({"topic_name": "t", "topic_id": "x", "revision": 1});
        let e = topics().current(vec![t.clone(), t]).unwrap_err();
        assert_eq!(e, "item 1 has the name of an earlier item");
    }

    #[test]
    fn listed_gives_the_id_the_revision_and_the_names_referred_to() {
        let l = profiles().listed(&profile("a", 3, &["t", "u"])).unwrap();
        assert_eq!(l.name, "a");
        assert_eq!(l.id, "id-a-3");
        assert_eq!(l.revision, Some(3));
        assert_eq!(
            l.names,
            [("topics", "t".to_string()), ("topics", "u".to_string())]
        );
        assert!(profiles().listed(&json!({"profile_name": "a"})).is_none());
    }

    #[test]
    fn write_body_fills_the_id_and_revision_of_each_reference() {
        let stored = profiles()
            .canonicalize(vec![profile("a", 3, &["t"])])
            .pop()
            .unwrap();
        let known = |c: &str, n: &str| {
            (c == "topics" && n == "t")
                .then(|| ("11111111-2222-3333-4444-555555555555".to_string(), Some(7)))
        };
        let body = profiles().write_body(&stored, &known).unwrap();
        let topic = &body["policy"]["ai-security-profiles"][0]["model-configuration"]
            ["model-protection"][1]["topic-list"][0]["topic"][0];
        assert_eq!(
            topic.to_string(),
            r#"{"revision":7,"severity":"medium","topic_id":"11111111-2222-3333-4444-555555555555","topic_name":"t"}"#
        );
        assert!(body.get("profile_id").is_none());
        assert!(body.get("revision").is_none());
    }

    #[test]
    fn write_body_drops_server_keys_a_hand_written_object_still_has() {
        let body = profiles()
            .write_body(&profile("a", 3, &[]), &|_, _| None)
            .unwrap();
        assert!(body.get("profile_id").is_none());
        assert!(body.get("tsg_id").is_none());
    }

    #[test]
    fn write_body_refuses_a_reference_it_cannot_fill_and_never_quotes_the_object() {
        let stored = profiles()
            .canonicalize(vec![profile("secret-name", 3, &["secret-topic"])])
            .pop()
            .unwrap();
        let e = profiles().write_body(&stored, &|_, _| None).unwrap_err();
        assert!(e.contains("whose id in the tenant is not known"), "{e}");
        assert!(!e.contains("secret"), "{e}");
        let e = profiles()
            .write_body(&json!({"policy": {}}), &|_, _| None)
            .unwrap_err();
        assert_eq!(e, "the object has no `profile_name`");
        let e = topics().write_body(&json!([1]), &|_, _| None).unwrap_err();
        assert_eq!(e, "the object to write must be a JSON object");
    }
}
