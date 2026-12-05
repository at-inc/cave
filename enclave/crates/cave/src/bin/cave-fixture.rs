//! Dev tool: makes a user with a pinned key, a live lease and one login item with a passkey on a running dev vault
//! node, prints the fixture JSON other lanes use for real releases, and optionally benchmarks reveal / passkeySign.
//!
//!   cave-fixture [--url http://127.0.0.1:8790] [--user <id>] [--bench <n>]
//!
//! Every call is signed with the public dev caller key and release methods carry a dev capability, so it works
//! against dev mode and staging enclaves only.

use std::io::{Read, Write};
use std::time::Instant;

use serde_json::{json, Value};
use cave_core::b64;
use cave_core::testing::{default_policy, Device};

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// The caller headers for one call of `method` with exactly these body bytes (dev caller key, fresh nonce).
fn caller_headers(method: &str, payload: &[u8]) -> Vec<(&'static str, String)> {
    cave_core::auth::sign_call(&cave_core::auth::dev::caller_for(method), method, payload, now_ms(), &cave_core::keys::random::<16>()).pairs()
}

/// HTTPS (a deployed enclave behind the NLB): through curl, so this dev tool needs no TLS stack.
fn post_https(base: &str, method: &str, body: &Value) -> Value {
    let payload = body.to_string();
    let out = std::process::Command::new("curl")
        .args(["-sS", "-m", "30", "-X", "POST", "-H", "content-type: application/json", "--data-binary", "@-", "-w", "\n%{http_code}"])
        .args(caller_headers(method, payload.as_bytes()).into_iter().flat_map(|(n, v)| ["-H".to_string(), format!("{n}: {v}")]))
        .arg(format!("{}/v1/{method}", base.trim_end_matches('/')))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write as _;
            c.stdin.take().unwrap().write_all(payload.as_bytes())?;
            c.wait_with_output()
        })
        .expect("curl");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (json, status) = text.rsplit_once('\n').unwrap_or((&text, ""));
    let value: Value = serde_json::from_str(json.trim()).unwrap_or(Value::Null);
    if status.trim() != "200" {
        panic!("{method}: HTTP {} {value}", status.trim());
    }
    value
}

/// Times `n` sequential calls of one method over one keep-alive connection (one curl process, `--next`).
fn bench_https(base: &str, method: &str, body: &Value, n: usize) -> Vec<f64> {
    let dir = std::env::temp_dir().join(format!("cave-fixture-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let body_path = dir.join("body.json");
    let payload = body.to_string();
    std::fs::write(&body_path, &payload).unwrap();
    let url = format!("{}/v1/{method}", base.trim_end_matches('/'));
    let mut args: Vec<String> = Vec::new();
    for i in 0..n {
        if i > 0 {
            args.push("--next".into());
        }
        args.extend(["-sS", "-o", "/dev/null", "-w", "%{time_total} %{http_code}\n", "-X", "POST", "-H", "content-type: application/json"].map(String::from));
        // A fresh nonce per call; the timestamps are taken now, so keep a benchmark well under a minute.
        args.extend(caller_headers(method, payload.as_bytes()).into_iter().flat_map(|(n, v)| ["-H".to_string(), format!("{n}: {v}")]));
        args.push("--data-binary".into());
        args.push(format!("@{}", body_path.display()));
        args.push(url.clone());
    }
    let out = std::process::Command::new("curl").args(&args).output().expect("curl");
    let _ = std::fs::remove_dir_all(&dir);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let (t, code) = l.split_once(' ')?;
            assert_eq!(code, "200", "{method} failed during the benchmark");
            t.parse::<f64>().ok().map(|s| s * 1000.0)
        })
        .collect()
}

fn post(base: &str, method: &str, body: &Value) -> Value {
    if base.starts_with("https://") {
        return post_https(base, method, body);
    }
    let hostport = base.trim_start_matches("http://").trim_end_matches('/');
    let mut s = std::net::TcpStream::connect(hostport).expect("connect to CAVE");
    s.set_nodelay(true).ok();
    let payload = body.to_string();
    let signed: String = caller_headers(method, payload.as_bytes()).into_iter().map(|(n, v)| format!("{n}: {v}\r\n")).collect();
    write!(s, "POST /v1/{method} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\n{signed}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").expect("http response");
    let value: Value = serde_json::from_str(body.trim()).unwrap_or(Value::Null);
    if !head.starts_with("HTTP/1.1 200") {
        panic!("{method}: {} {value}", head.lines().next().unwrap_or(""));
    }
    value
}

fn pct(mut v: Vec<f64>, p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let url = arg("--url").unwrap_or_else(|| "http://127.0.0.1:8790".into());
    let user = arg("--user").unwrap_or_else(|| format!("fixture-{}", std::process::id()));
    let bench: usize = arg("--bench").and_then(|n| n.parse().ok()).unwrap_or(0);
    let seed = cave_core::keys::sha256(user.as_bytes())[0] | 1;
    let dev = Device::new(&user, seed);
    let nonce = || json!(b64::encode(cave_core::keys::random::<16>()));

    let ch = post(&url, "challenge", &json!({"userId": user, "deviceNonce": nonce()}))["challenge"].clone();
    if ch["logHead"].as_u64() == Some(0) {
        let pin = dev.pin(&ch);
        if url.starts_with("https://") {
            // A deployed enclave takes only the sealed pin: HPKE to the current epoch, info "aside.pin.v1".
            let epoch = &ch["epochs"][0];
            let epub = b64::decode_n::<32>(epoch["pub"].as_str().unwrap()).unwrap();
            let sealed = cave_core::keys::hpke_seal(&epub, b"aside.pin.v1", &[], &cave_core::jcs::to_vec(&pin).unwrap()).unwrap();
            post(&url, "pin", &json!({"userId": user, "epoch": epoch["id"], "sealed": b64::encode(sealed)}));
        } else {
            post(&url, "pin", &json!({"userId": user, "pin": pin}));
        }
    }
    let ch = post(&url, "challenge", &json!({"userId": user, "deviceNonce": nonce()}))["challenge"].clone();
    let mut policy = default_policy("personal-vault-1");
    policy["maxReleasesPerHour"] = json!(1_000_000);
    policy["maxReleasesPerDay"] = json!(1_000_000);
    let not_after = ch["at"].as_u64().unwrap() + 7 * 86_400_000 - 60_000;
    let lease_id = format!("lease-{}", b64::encode(cave_core::keys::random::<8>()));
    post(&url, "grant", &json!({"userId": user, "lease": dev.lease(&ch, &lease_id, "chain-fixture", not_after, policy)}));

    let sk = p256::SecretKey::from_slice(&cave_core::keys::sha256(format!("{user}/passkey").as_bytes())).unwrap();
    let payload = json!({
        "title": "Example", "subtitle": "alice", "urls": [{"label": "", "url": "https://example.com", "primary": true}],
        "loginFields": [
            {"id": "u", "name": "username", "fieldType": "text", "designation": "username", "value": "alice@example.com"},
            {"id": "p", "name": "password", "fieldType": "password", "designation": "password", "value": "fixture-password"}],
        "sections": [{"id": "credentials", "label": "Credentials", "fields": [{"id": "otp", "label": "one-time password",
            "guarded": true, "value": {"type": "totp", "totp": "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}}]}],
        "notes": "", "tags": [], "passkeys": [{"credentialId": "cred-fixture", "rpId": "example.com", "rpName": "Example",
            "userHandle": "dXNlcg", "userName": "alice", "counter": 0, "keyType": "public-key", "keyAlgorithm": "ES256",
            "keyValue": json!({"kty": "EC", "crv": "P-256", "d": b64::encode(sk.to_bytes())}).to_string(), "creationDate": 0}],
    });
    let (item_row, access_row) = dev.item("item-fixture", "personal-vault-1", "001", payload);
    let fixture = json!({
        "userId": user, "session": "fixture-session", "itemRow": item_row, "accessRow": access_row,
        "field": "password", "origin": "https://example.com/login",
        "passkey": {"credentialId": "cred-fixture", "rpId": "example.com", "origin": "https://example.com",
                    "clientDataHash": b64::encode([7u8; 32])},
    });
    println!("{}", serde_json::to_string_pretty(&fixture).unwrap());

    let bench_grant: usize = arg("--bench-grant").and_then(|n| n.parse().ok()).unwrap_or(0);
    if bench_grant > 0 {
        // Each grant needs its own fresh challenge; only the grant call is timed (new connection per call over HTTPS).
        let mut ms = Vec::new();
        for i in 0..bench_grant {
            let ch = post(&url, "challenge", &json!({"userId": user, "deviceNonce": nonce()}))["challenge"].clone();
            let not_after = ch["at"].as_u64().unwrap() + 86_400_000;
            let lease = dev.lease(&ch, &format!("bench-{i}-{}", b64::encode(cave_core::keys::random::<6>())), "chain-fixture", not_after, default_policy("personal-vault-1"));
            let t = Instant::now();
            post(&url, "grant", &json!({"userId": user, "lease": lease}));
            ms.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        eprintln!("grant: n={bench_grant} p50={:.2} ms p95={:.2} ms max={:.2} ms", pct(ms.clone(), 0.5), pct(ms.clone(), 0.95), pct(ms, 1.0));
    }
    if bench > 0 {
        let cap = cave_core::testing::dev_capability(&user, now_ms());
        let reveal = json!({"session": "bench", "capability": cap, "userId": user, "itemRow": item_row, "accessRow": access_row,
            "field": "password", "origin": "https://example.com/login"});
        let sign = json!({"session": "bench", "capability": cap, "userId": user, "itemRow": item_row, "accessRow": access_row,
            "rpId": "example.com", "credentialId": "cred-fixture", "origin": "https://example.com",
            "clientDataHash": b64::encode([7u8; 32])});
        for (name, method, body) in [("reveal", "reveal", &reveal), ("passkeySign", "passkeySign", &sign), ("challenge", "challenge", &json!({"userId": user, "deviceNonce": b64::encode([1u8; 16])}))] {
            let ms = if url.starts_with("https://") {
                // One keep-alive TLS connection; the first call pays the handshake and is dropped as warm-up.
                let mut ms = bench_https(&url, method, body, bench + 1);
                ms.remove(0);
                ms
            } else {
                for _ in 0..5 {
                    post(&url, method, body); // warm
                }
                let mut ms = Vec::with_capacity(bench);
                for _ in 0..bench {
                    let t = Instant::now();
                    post(&url, method, body);
                    ms.push(t.elapsed().as_secs_f64() * 1000.0);
                }
                ms
            };
            eprintln!("{name}: n={bench} p50={:.2} ms p95={:.2} ms max={:.2} ms", pct(ms.clone(), 0.5), pct(ms.clone(), 0.95), pct(ms, 1.0));
        }
    }
}
