use super::*;

/// The refusal for a security rule without one of the six match fields
/// is one string literal that wraps a line without a `\`, so the line
/// `convert` prints holds the source indentation: "and without it" and
/// "the rule would match" are separated by a newline-free run of 14
/// spaces.
#[test]
fn fix34d_the_missing_match_field_line_has_no_run_of_spaces() {
    let doc = "<config><shared><pre-rulebase><security><rules><entry name='R'>\
            <from><member>trust</member></from><to><member>untrust</member></to>\
            <source><member>any</member></source><service><member>any</member></service>\
            <application><member>any</member></application><action>allow</action>\
            </entry></rules></security></pre-rulebase></shared></config>";
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    let c = convert(&xml::parse(doc).unwrap(), &opts).unwrap();
    let line = c
        .report
        .not_converted
        .iter()
        .find(|l| l.contains("destination"))
        .expect("a line about the rule without a destination");
    assert!(!line.contains("  "), "{line:?}");
}
