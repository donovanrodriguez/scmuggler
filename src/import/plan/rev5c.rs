//! Review of the kinds of the notes about data that was not compared
//! (`rev5c`).

/// Control: what decides the kind of a note about data that was not
/// compared. Only what the tenant (side A) skipped or did not list has
/// the heading of its own; what the snapshot lacks is counted, and every
/// other reason stays among the other notes.
#[test]
fn rev5c_ok_only_what_the_tenant_did_not_list_is_under_its_heading() {
    use super::notes::not_compared_kind as kind;
    use crate::diff::{NoData, Which, Why};
    use crate::import::Quiet;
    let (a, b) = (Which::A, Which::B);
    assert_eq!(kind(&Why::FolderSkipped(a)), Some(Quiet::TenantLacks));
    assert_eq!(kind(&Why::SnippetSkipped(a)), Some(Quiet::TenantLacks));
    assert_eq!(
        kind(&Why::Collection(NoData::Refused, a)),
        Some(Quiet::TenantLacks)
    );
    assert_eq!(
        kind(&Why::Collection(NoData::Refused, b)),
        Some(Quiet::NotCompared)
    );
    assert_eq!(
        kind(&Why::Collection(NoData::NotExported, b)),
        Some(Quiet::NotCompared)
    );
    for shown in [
        Why::FolderSkipped(b),
        Why::SnippetSkipped(b),
        Why::Collection(NoData::NotExported, a),
        Why::Collection(NoData::NoFile, a),
        Why::Collection(NoData::NoFile, b),
        Why::FolderNotSelected(a),
        Why::OrderNotRecorded(None),
        Why::TenantNotExported(a),
    ] {
        assert_eq!(kind(&shown), None, "{shown:?}");
    }
}
