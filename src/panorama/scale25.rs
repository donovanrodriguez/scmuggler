use super::*;

/// A generated config of the size the security review measured: 20,000
/// addresses in `shared`, and 50 device groups whose 50 stacks list the
/// same 10 templates of 200 addresses each. Each step keys its lookups
/// once, so the conversion stays well below the bound even in a debug
/// build on a slow machine (item 25 review, B1).
#[test]
fn a_large_config_converts_in_a_few_seconds() {
    let mut doc = String::from("<config><shared><address>");
    for i in 0..20_000 {
        doc.push_str(&format!(
            "<entry name='a{i}'><ip-netmask>10.{}.{}.{}</ip-netmask></entry>",
            i / 65_536 % 256,
            i / 256 % 256,
            i % 256
        ));
    }
    doc.push_str("</address></shared><devices><entry name='p'><device-group>");
    for g in 0..50 {
        doc.push_str(&format!(
            "<entry name='DG{g}'><reference-templates><member>S{g}</member>\
                 </reference-templates></entry>"
        ));
    }
    doc.push_str("</device-group><template>");
    for t in 0..10 {
        doc.push_str(&format!("<entry name='T{t}'><config><shared><address>"));
        for i in 0..200 {
            doc.push_str(&format!(
                "<entry name='t{t}a{i}'><fqdn>h{i}.example.com</fqdn></entry>"
            ));
        }
        doc.push_str("</address></shared></config></entry>");
    }
    doc.push_str("</template><template-stack>");
    for s in 0..50 {
        doc.push_str(&format!("<entry name='S{s}'><templates>"));
        for t in 0..10 {
            doc.push_str(&format!("<member>T{t}</member>"));
        }
        doc.push_str("</templates></entry>");
    }
    doc.push_str("</template-stack></entry></devices></config>");
    let root = xml::parse(&doc).unwrap();
    let opts = Options {
        shared_folder: "ngfw-shared".to_string(),
        ..Options::default()
    };
    let start = std::time::Instant::now();
    let c = convert(&root, &opts).unwrap();
    let took = start.elapsed();
    assert_eq!(
        c.report.counts[&("ngfw-shared".to_string(), "addresses")],
        20_000
    );
    assert_eq!(c.report.counts[&("DG7".to_string(), "addresses")], 2_000);
    assert!(took.as_secs() < 60, "took {took:?}");
}
