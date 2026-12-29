//! Second review (2c) of the write requests of items 60 to 72.
//! A test without `ok` in its name fails as long as its finding stands.

use super::*;
use crate::auth::test_support::{authenticator, token_body, FakeClock};
use crate::http::fake::FakeTransport;

fn client(t: &FakeTransport) -> ScmClient {
    t.respond(200, &token_body("tok-1", 900));
    ScmClient::new(Box::new(t.clone()), authenticator(&FakeClock::new()))
}

const LISTED: &str = r#"{"data": [{"name": "x", "spn_name_list": ["spn-x"]}],
                         "limit": 200, "offset": 0, "total": 1}"#;

/// Finding 6 (item 72). The delete of a bandwidth allocation names the
/// SPNs the tenant lists for it now (`server_kept`). When the tenant's
/// listing holds no allocation of that name (it went away since the plan
/// was made, which a saved plan allows for a day), the request still goes
/// out, as `DELETE ...?name=<name>&spn_name_list=` with an empty list.
/// The plan showed a delete of one named allocation with its SPNs; what
/// the API does with an empty list was never seen. A delete that cannot
/// name what it deletes is refused before anything is sent everywhere
/// else in the client.
#[test]
fn rev2c_a_bandwidth_delete_without_a_listed_allocation_is_not_sent() {
    let bandwidth = collection_named("bandwidth-allocations").unwrap().1;
    let t = FakeTransport::default();
    let mut c = client(&t);
    t.respond_shaped(200, LISTED).respond_shaped(200, "");
    let result = c.delete_named(bandwidth, "Remote Networks", "gone");
    let deletes: Vec<String> = t
        .shaped_requests()
        .iter()
        .filter(|r| r.method == Method::Delete)
        .map(|r| r.url.clone())
        .collect();
    assert!(
        result.is_err() && deletes.is_empty(),
        "a delete went out for an allocation the tenant does not list: {deletes:?}"
    );
}

/// Control: an allocation the tenant lists is deleted with its SPNs.
#[test]
fn rev2c_ok_a_bandwidth_delete_names_the_listed_spns() {
    let bandwidth = collection_named("bandwidth-allocations").unwrap().1;
    let t = FakeTransport::default();
    let mut c = client(&t);
    t.respond_shaped(200, LISTED).respond_shaped(200, "");
    c.delete_named(bandwidth, "Remote Networks", "x").unwrap();
    let sent = t.shaped_requests();
    assert_eq!(sent[1].method, Method::Delete);
    assert!(sent[1].url.ends_with("?name=x&spn_name_list=spn-x"));
}

/// From the unconfirmed list of the review, pinned as it is: a stop that
/// is asked for while such a delete reads the allocation's SPNs ends the
/// operation before its request. The error says that nothing was sent,
/// and its outcome is "not applied", which is true: the tenant is
/// unchanged.
#[test]
fn rev2c_ok_a_stop_during_the_read_of_a_bandwidth_delete_sends_nothing() {
    let bandwidth = collection_named("bandwidth-allocations").unwrap().1;
    let t = FakeTransport::default();
    let interrupt = crate::interrupt::Interrupt::new();
    let mut c = client(&t).with_interrupt(interrupt.clone());
    interrupt.request();
    let err = c
        .delete_named(bandwidth, "Remote Networks", "x")
        .unwrap_err();
    assert!(matches!(err, ClientError::Interrupted { .. }), "{err:?}");
    assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
    assert!(t.all_requests().is_empty(), "{:?}", t.all_requests());
}

/// The refusal of finding 6 is a request that was never sent.
#[test]
fn rev2c_a_bandwidth_delete_that_is_refused_counts_as_not_applied() {
    let bandwidth = collection_named("bandwidth-allocations").unwrap().1;
    let t = FakeTransport::default();
    let mut c = client(&t);
    t.respond_shaped(200, LISTED);
    let err = c
        .delete_named(bandwidth, "Remote Networks", "gone\u{1b}")
        .unwrap_err();
    assert_eq!(err.write_outcome(), WriteOutcome::NotApplied);
    let text = err.to_string();
    assert!(
        text.contains("no longer lists") && !text.contains('\u{1b}'),
        "{text}"
    );
}
