use crate::client::{ClientError, Collection, ScmClient, EXPORT_PATHS};
use crate::error::{bail, Result};
use crate::json::Value;

/// The items kept for one rulebase file, and how many of them were placed
/// by inference.
type Split = (Vec<Value>, usize);

/// A listing after the position split. The outer error is the client's.
pub(super) type Listed = std::result::Result<Result<Split>, ClientError>;

/// The `position` value a collection is listed with, if it has one.
pub(super) fn rulebase(c: &Collection) -> Option<&'static str> {
    c.list
        .query
        .iter()
        .find(|(k, _)| *k == "position")
        .map(|(_, v)| *v)
}

/// Lists every rulebase of `path` for one folder, in `EXPORT_PATHS` order,
/// and splits the answers with `split_listings`. `folder` is the query
/// value. It stops after the first answer that would end the export, so no
/// request follows a failure.
pub(super) fn list_rulebases(
    client: &mut ScmClient,
    path: &str,
    folder: &str,
) -> Vec<(&'static str, Listed)> {
    let mut listings = Vec::new();
    for c in EXPORT_PATHS
        .iter()
        .filter(|c| c.path == path && rulebase(c).is_some())
    {
        let answer = client.list_collection(c, folder);
        let fatal =
            matches!(&answer, Err(e) if !matches!(e, ClientError::FolderUnavailable { .. }));
        listings.push((c, answer));
        if fatal {
            break;
        }
    }
    split_listings(listings)
}

/// Splits the rule listings of one folder into its rulebase files.
///
/// Some folders (seen live for `Mobile Users`, `Remote Networks`, and
/// `Mobile Users Explicit Proxy`) ignore the `position` query and answer
/// both requests with the whole rulebase, pre rules first. When the two
/// answers are the same list and not empty, the folder is such a merged one
/// and both files come from one partition of that list (`split_merged`),
/// also when no item in it is marked. A folder that honors `position` cannot
/// give the same items twice, because a rule is in one rulebase. Otherwise
/// each answer is judged alone by `split_position`.
pub(super) fn split_listings(
    listings: Vec<(
        &'static Collection,
        std::result::Result<Vec<Value>, ClientError>,
    )>,
) -> Vec<(&'static str, Listed)> {
    let merged = match listings.as_slice() {
        [(_, Ok(a)), (_, Ok(b))] => !a.is_empty() && a == b,
        _ => false,
    };
    listings
        .into_iter()
        .map(|(c, answer)| {
            let split = answer.map(|items| match merged {
                true => split_merged(c, items),
                false => split_position(c, items),
            });
            (c.name, split)
        })
        .collect()
}

fn position_of(item: &Value) -> Option<&str> {
    item.get("position").and_then(Value::as_str)
}

/// A `position` string other than `pre` or `post` is an error, because the
/// rule would match neither request and be missing from the snapshot.
fn check_positions(c: &Collection, items: &[Value]) -> Result<()> {
    let unknown = items
        .iter()
        .filter(|i| position_of(i).is_some_and(|p| p != "pre" && p != "post"))
        .count();
    if unknown > 0 {
        bail!(
            "{unknown} of {} {} have a `position` that is neither `pre` nor `post`, so the \
             export cannot tell which rulebase they belong to",
            items.len(),
            c.name
        );
    }
    Ok(())
}

/// Keeps the items of one listing that belong to the rulebase of `c`, in
/// listed order. A listing that holds an item marked with the other
/// position is a merged list even when the other answer differs from it, and
/// is split by `split_merged`. Any other listing is kept whole.
pub(super) fn split_position(c: &Collection, items: Vec<Value>) -> Result<Split> {
    let Some(wanted) = rulebase(c) else {
        return Ok((items, 0));
    };
    check_positions(c, &items)?;
    if items
        .iter()
        .any(|i| position_of(i).is_some_and(|p| p != wanted))
    {
        return split_merged(c, items);
    }
    Ok((items, 0))
}

/// The part of a merged list that belongs to the rulebase of `c`. An item
/// keeps the rulebase its `position` field names. An item without the field
/// counts as a pre rule when it comes before the first `position: post` item
/// and as a post rule after it, so every rule lands in one file. That is an
/// inference from the list layout, so the count of such items is returned
/// and the caller warns with it.
fn split_merged(c: &Collection, items: Vec<Value>) -> Result<Split> {
    let Some(wanted) = rulebase(c) else {
        return Ok((items, 0));
    };
    check_positions(c, &items)?;
    let mut kept = Vec::new();
    let mut inferred = 0;
    let mut place = "pre";
    for item in items {
        let own = position_of(&item).map(str::to_string);
        if own.as_deref() == Some("post") {
            place = "post";
        }
        match own {
            Some(p) if p == wanted => kept.push(item),
            None if place == wanted => {
                inferred += 1;
                kept.push(item);
            }
            _ => {}
        }
    }
    Ok((kept, inferred))
}

/// How many of the `inferred` items of a split listing are rules. The items
/// a split places by inference are the kept ones without a `position`. A
/// snippet marker among them is no rule: it sits where the list has it, so
/// it is not counted and gets no warning.
pub(super) fn inferred_rules(
    kept: &[Value],
    inferred: usize,
    is_marker: &dyn Fn(&Value) -> bool,
) -> usize {
    if inferred == 0 {
        return 0;
    }
    kept.iter()
        .filter(|i| position_of(i).is_none() && !is_marker(i))
        .count()
}

/// Warns that `inferred` rules of a merged listing were put in this
/// rulebase by their place in the list, not by a `position` field.
pub(super) fn position_warning(
    collection: &str,
    folder_shown: &str,
    inferred: usize,
) -> Option<String> {
    (inferred > 0).then(|| {
        format!(
            "warning: {inferred} of the {collection} in `{folder_shown}` have no `position` \
             field in a listing that holds both rulebases; they were placed by where they sit \
             in that listing"
        )
    })
}

/// Warns about rules listed without content: no `Collection::content_key`
/// of `c`, and not one of the items `skip` names (snippet markers in a
/// folder listing, web security rules in a snippet's). `scope` goes after
/// the collection name in the text. The caller asks only for a collection
/// with `Collection::warns_without_content`.
pub(super) fn content_warning(
    c: &Collection,
    scope: &str,
    items: &[Value],
    holder: &str,
    skip: &dyn Fn(&Value) -> bool,
) -> Option<String> {
    let key = c.shape.content_key?;
    let missing = items
        .iter()
        .filter(|i| i.get(key).is_none() && !skip(i))
        .count();
    (missing > 0).then(|| {
        format!(
            "warning: {missing} of {} {}{scope} have no `{key}`, so {holder} does not hold \
             their rule content",
            items.len(),
            c.name
        )
    })
}
