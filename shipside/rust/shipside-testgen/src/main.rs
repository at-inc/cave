//! `shipside-testgen OUT_DIR`: write the shared test vectors into OUT_DIR
//! (normally `vectors/v1`). Stale `bundles/*.json` files are removed.

use std::path::PathBuf;

fn main() {
    let Some(out) = std::env::args().nth(1).map(PathBuf::from) else {
        eprintln!("usage: shipside-testgen OUT_DIR   (for example: cargo run -p shipside-testgen -- ../vectors/v1)");
        std::process::exit(2);
    };
    let files = shipside_testgen::generate();
    std::fs::create_dir_all(out.join("bundles")).expect("create output directory");
    for entry in std::fs::read_dir(out.join("bundles")).expect("read bundles directory") {
        let path = entry.expect("directory entry").path();
        let rel = format!("bundles/{}", path.file_name().unwrap().to_string_lossy());
        if path.extension().is_some_and(|e| e == "json") && !files.contains_key(&rel) {
            std::fs::remove_file(&path).expect("remove stale vector");
        }
    }
    for (rel, bytes) in &files {
        std::fs::write(out.join(rel), bytes).expect("write vector");
    }
    println!("wrote {} files to {}", files.len(), out.display());
}
