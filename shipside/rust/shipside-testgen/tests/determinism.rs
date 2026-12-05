//! Regenerating the vectors must reproduce the committed files byte for byte.

use std::collections::BTreeSet;
use std::path::PathBuf;

#[test]
fn committed_vectors_match_generator() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1");
    let generated = shipside_testgen::generate();
    let again = shipside_testgen::generate();
    assert_eq!(generated, again, "generator is not deterministic");

    let mut on_disk = BTreeSet::new();
    for sub in ["", "bundles"] {
        for entry in std::fs::read_dir(dir.join(sub)).expect("vectors directory") {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|e| e == "json") {
                let name = path.file_name().unwrap().to_string_lossy().to_string();
                on_disk.insert(if sub.is_empty() { name } else { format!("{sub}/{name}") });
            }
        }
    }
    let expected: BTreeSet<String> = generated.keys().cloned().collect();
    assert_eq!(on_disk, expected, "vector file set differs; rerun shipside-testgen");
    for (rel, bytes) in &generated {
        let committed = std::fs::read(dir.join(rel)).expect("read vector");
        assert!(committed == *bytes, "{rel} differs from the generator output; rerun shipside-testgen");
    }
}
