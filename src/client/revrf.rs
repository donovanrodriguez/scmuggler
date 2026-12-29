//! Review of the refactor of 2026-12-29 (`21d63cc..f3075b6`): the URLs
//! that are fetched ahead are the URLs of the requests themselves, so a
//! kept answer is taken and no second request is sent, also for a folder
//! or snippet name that needs percent-encoding.

use super::pages::{client, with_workers};
use super::*;
use crate::auth::test_support::token_body;
use crate::http::fake::FakeTransport;
use crate::json::json;
use crate::scope;

const API: &str = "https://api.strata.paloaltonetworks.com";

fn page(name: &str, key: &str, place: &str) -> String {
    let mut item = json!({"id": (format!("id-{name}")), "name": name});
    if let Some(fields) = item.as_object_mut() {
        fields.insert(key.to_string(), Value::from(place));
    }
    let mut body = json!({"limit": 200, "offset": 0, "total": 1});
    if let Some(fields) = body.as_object_mut() {
        fields.insert("data".to_string(), Value::Array(vec![item]));
    }
    crate::json::to_string(&body)
}

#[test]
fn revrf_a_listing_takes_the_answer_fetched_ahead_for_a_name_that_needs_encoding() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let (mut c, by_url) = with_workers(client(&t, 200), 3);
    let addresses = collection_named("addresses").unwrap().1;
    let tags = collection_named("tags").unwrap().1;
    let folder = "a&b=c/d \u{e9}\u{65e5}+%";
    let snippet = "s 1?#\u{fc}";
    by_url.answer(
        &format!(
            "{API}/config/objects/v1/addresses?folder=a%26b%3Dc%2Fd%20%C3%A9%E6%97%A5%2B%25\
             &limit=200&offset=0"
        ),
        200,
        &page("kept-address", "folder", folder),
    );
    by_url.answer(
        &format!("{API}/config/objects/v1/tags?snippet=s%201%3F%23%C3%BC&limit=200&offset=0"),
        200,
        &page("kept-tag", "snippet", snippet),
    );
    c.prefetch_in(&[
        (addresses, Container::Folder(folder)),
        (tags, Container::Snippet(snippet)),
    ])
    .unwrap();
    let listed = c.list_in(addresses, Container::Folder(folder)).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["name"], json!("kept-address"));
    let listed = c.list_in(tags, Container::Snippet(snippet)).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["name"], json!("kept-tag"));
    // Both answers were the kept ones: the transport of the client itself
    // saw the token request and nothing else.
    assert_eq!(t.all_requests().len(), 1, "{:?}", t.all_requests());
    assert_eq!(by_url.seen().len(), 2);
}

#[test]
fn revrf_a_read_by_id_takes_the_answer_fetched_ahead() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    let (mut c, by_url) = with_workers(client(&t, 200), 3);
    let folders = scope::SETUP.collection("folders").unwrap();
    let id = |n: u8| format!("00000000-0000-0000-0000-0000000000{n:02}");
    let mut items = vec![
        json!({"id": (id(1)), "name": "A", "parent": "All", "type": "container"}),
        json!({"id": (id(2)), "name": "B", "parent": "All", "type": "container"}),
    ];
    for (n, text) in [(1, "kept one"), (2, "kept two")] {
        by_url.answer(
            &format!("{API}/config/setup/v1/folders/{}", id(n)),
            200,
            &crate::json::to_string(&json!({"id": (id(n)), "description": text})),
        );
    }
    let partial = c
        .tenant_details(&scope::SETUP, folders, &mut items)
        .unwrap();
    assert!(partial.is_empty());
    assert_eq!(items[0]["description"], json!("kept one"));
    assert_eq!(items[1]["description"], json!("kept two"));
    assert_eq!(t.all_requests().len(), 1, "{:?}", t.all_requests());
}

/// A request without a query has no `?`, and one with a query has every
/// name and value percent-encoded, as `http::encode_pairs` writes them.
#[test]
fn revrf_the_url_of_a_request_is_the_base_the_path_and_the_encoded_query() {
    use super::send::request_url;
    assert_eq!(request_url("https://h", "/p/q", &[]), "https://h/p/q");
    assert_eq!(
        request_url(
            "https://h",
            "/p",
            &[("folder", "Prisma Access"), ("x y", "\u{e9}&=")]
        ),
        "https://h/p?folder=Prisma%20Access&x%20y=%C3%A9%26%3D"
    );
}

fn body(offset: usize, total: usize, names: &[&str]) -> String {
    let items: Vec<String> = names
        .iter()
        .map(|n| format!(r#"{{"id":"id-{n}","name":"{n}"}}"#))
        .collect();
    format!(
        r#"{{"data":[{}],"limit":200,"offset":{offset},"total":{total}}}"#,
        items.join(",")
    )
}

fn listed_from(start: usize, answers: &[String]) -> Result<Vec<Value>, ClientError> {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    for answer in answers {
        t.respond(200, answer);
    }
    let mut c = client(&t, 200);
    c.list_paged_from(
        "/config/objects/v1/tags",
        &[("folder", "Shared")],
        &|_| false,
        start,
    )
}

/// A listing that is read from an offset on must say that it holds that
/// many items: a total of exactly the offset is an empty rest and no
/// error, and a smaller total or none is a paging error.
#[test]
fn revrf_a_listing_read_from_an_offset_may_end_exactly_there() {
    let rest = listed_from(2, &[body(2, 2, &[])]).unwrap();
    assert!(rest.is_empty());
    let rest = listed_from(2, &[body(2, 3, &["c"])]).unwrap();
    assert_eq!(rest.len(), 1);
    for short in [
        body(2, 1, &[]),
        r#"{"data":[],"limit":200,"offset":2}"#.to_string(),
    ] {
        match listed_from(2, &[short]) {
            Err(ClientError::Pagination { msg, .. }) => {
                assert!(msg.starts_with("asked from offset 2 on"), "{msg}")
            }
            other => panic!("{other:?}"),
        }
    }
    // Read from the start, a listing needs no total.
    let all = listed_from(0, &[r#"{"data":[{"id":"1","name":"a"}]}"#.to_string()]).unwrap();
    assert_eq!(all.len(), 1);
}

/// The checks of a later page name the offset of that page, and an item
/// that is no object is counted from the start of the listing.
#[test]
fn revrf_the_paging_errors_of_a_later_page_name_its_offset() {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    t.respond(
        200,
        r#"{"data":[{"id":"1","name":"a"},{"id":"2","name":"b"}],"limit":2,"offset":0,"total":4}"#,
    );
    t.respond(
        200,
        r#"{"data":[{"id":"3","name":"c"},7],"limit":2,"offset":2,"total":4}"#,
    );
    let mut c = client(&t, 2);
    match c.list_paged_from(
        "/config/objects/v1/tags",
        &[("folder", "Shared")],
        &|_| false,
        0,
    ) {
        Err(ClientError::InvalidJson { msg, .. }) => {
            assert_eq!(msg, "item 3 in \"data\" is not an object")
        }
        other => panic!("{other:?}"),
    }
}

const LIST_ID: &str = "00000000-0000-4000-8000-000000000005";

fn fqdns(names: &[&str], offset: usize, total: usize) -> String {
    let data: Vec<String> = names.iter().map(|n| format!(r#""{n}""#)).collect();
    format!(
        r#"{{"item":{{"id":"{LIST_ID}","name":"example-fqdns","fqdns":{{"data":[{}],"limit":1000,"offset":{offset},"total":{total}}}}}}}"#,
        data.join(",")
    )
}

/// Reads the FQDNs of one list from the queued pages; the result is the
/// entries the item holds, the lines about a part, and the number of
/// reads by id.
fn fqdn_list(pages: &[String], max_pages: Option<usize>) -> (Vec<Value>, Vec<String>, usize) {
    let t = FakeTransport::default();
    t.respond(200, &token_body("tok-1", 900));
    for page in pages {
        t.respond_detail("adns", 200, page);
    }
    let mut c = client(&t, 200);
    if let Some(max) = max_pages {
        c.max_pages = max;
    }
    let adns = scope::api("adns").unwrap();
    let lists = adns.collection("custom-fqdns").unwrap();
    let mut items = vec![json!({"id": LIST_ID, "name": "example-fqdns"})];
    let lines = c.tenant_details(adns, lists, &mut items).unwrap();
    let data = items[0]["fqdns"]["data"].as_array().cloned().unwrap();
    (data, lines, t.detail_requests().len())
}

/// A later page is compared with the page right before it, not with the
/// first: the third page that repeats the second is not added.
#[test]
fn revrf_a_third_page_of_a_list_by_id_that_repeats_the_second_is_not_added() {
    let pages = [
        fqdns(&["a.example"], 0, 3),
        fqdns(&["b.example"], 1, 3),
        fqdns(&["b.example"], 2, 3),
    ];
    let (data, lines, asked) = fqdn_list(&pages, None);
    assert_eq!(data, [json!("a.example"), json!("b.example")]);
    assert_eq!(asked, 3);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("holds 2 of 3 entries"), "{lines:?}");
    assert!(
        lines[0].contains("a page repeats the one before it"),
        "{lines:?}"
    );
    // Three different pages are the whole list, with no line.
    let pages = [
        fqdns(&["a.example"], 0, 3),
        fqdns(&["b.example"], 1, 3),
        fqdns(&["c.example"], 2, 3),
    ];
    let (data, lines, asked) = fqdn_list(&pages, None);
    assert_eq!(data.len(), 3);
    assert!(lines.is_empty(), "{lines:?}");
    assert_eq!(asked, 3);
}

/// The pages of a list by id count against the page limit of the client
/// with the first one: with a limit of two, the third is never asked for.
#[test]
fn revrf_the_pages_of_a_list_by_id_stop_at_the_page_limit() {
    let pages = [
        fqdns(&["a.example"], 0, 3),
        fqdns(&["b.example"], 1, 3),
        fqdns(&["c.example"], 2, 3),
    ];
    let (data, lines, asked) = fqdn_list(&pages, Some(2));
    assert_eq!(data.len(), 2);
    assert_eq!(asked, 2);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("stopped after 2 pages"), "{lines:?}");
}
