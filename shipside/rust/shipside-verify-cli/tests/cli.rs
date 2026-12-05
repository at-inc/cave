//! Runs the CLI binary over every bundle vector and checks its JSON line and exit code.

use std::path::PathBuf;
use std::process::Command;

use shipside_verify::primitives::base64_decode;
use shipside_verify::primitives::json::{parse, Value};

#[test]
fn cli_matches_vectors() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1/bundles");
    let tmp = std::env::temp_dir().join(format!("shipside-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let v = parse(&std::fs::read(&path).unwrap()).unwrap();
        let input = v.get("input").unwrap();
        let expect = v.get("expect").unwrap();
        let text = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).unwrap().to_string();
        let num = |o: &Value, k: &str| o.get(k).and_then(Value::as_u64).unwrap();
        let bundle = tmp.join("bundle.json");
        let root = tmp.join("root.json");
        std::fs::write(&bundle, base64_decode(&text(input, "bundle")).unwrap()).unwrap();
        std::fs::write(&root, base64_decode(&text(input, "trustedRoot")).unwrap()).unwrap();
        let state = input.get("state").unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_shipside-verify"))
            .arg("--bundle")
            .arg(&bundle)
            .arg("--trusted-root")
            .arg(&root)
            .args(["--product", &text(input, "product"), "--channel", &text(input, "channel")])
            .args(["--now", &num(input, "now").to_string()])
            .args(["--root-version", &num(state, "rootVersion").to_string()])
            .args(["--targets-version", &num(state, "targetsVersion").to_string()])
            .args(["--floor", &num(state, "floor").to_string()])
            .output()
            .unwrap();
        let line = String::from_utf8(out.stdout).unwrap();
        let ok = expect.get("ok").and_then(Value::as_bool).unwrap();
        let want = if ok {
            let ns = expect.get("newState").unwrap();
            format!(
                "{{\"ok\":true,\"releaseId\":\"{}\",\"sequence\":{},\"newState\":{{\"rootVersion\":{},\"targetsVersion\":{},\"floor\":{}}}}}\n",
                text(expect, "releaseId"),
                num(expect, "sequence"),
                num(ns, "rootVersion"),
                num(ns, "targetsVersion"),
                num(ns, "floor")
            )
        } else {
            format!("{{\"ok\":false,\"error\":\"{}\"}}\n", text(expect, "error"))
        };
        assert_eq!(line, want, "{}", path.display());
        assert_eq!(out.status.code(), Some(if ok { 0 } else { 1 }), "{}", path.display());
        count += 1;
    }
    std::fs::remove_dir_all(&tmp).ok();
    assert!(count >= 100);
}

#[test]
fn cli_usage_error_exits_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_shipside-verify")).arg("--bogus").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}
