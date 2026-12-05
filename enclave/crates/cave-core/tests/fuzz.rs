//! F9: no input shape panics the node (release builds abort on panic, which would stop every user). Random JSON
//! goes into every method and into validly encrypted item payloads.

use serde_json::{json, Map, Value};
use std::sync::Arc;
use cave_core::node::{Boot, Config, Node};
use cave_core::testing::*;
use cave_core::{attest, b64, types};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<'a>(&mut self, xs: &'a [&'a str]) -> &'a str {
        xs[(self.next() % xs.len() as u64) as usize]
    }
    fn value(&mut self, depth: u32) -> Value {
        const KEYS: &[&str] = &["value", "type", "id", "url", "urls", "passkeys", "sections", "fields", "loginFields",
            "designation", "totp", "concealed", "string", "rpId", "credentialId", "keyValue", "counter", "counterMode",
            "category", "title", "matchStrategy", "sshKey", "passwordHistory", "label", "guarded", "creditCardNumber"];
        match if depth == 0 { self.next() % 4 } else { self.next() % 7 } {
            0 => Value::Null,
            1 => Value::Bool(self.next() % 2 == 0),
            2 => json!(self.next() % 1000),
            3 => Value::String(self.pick(&["", "password", "totp", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "https://example.com", "example.com", "{}", "concealed"]).into()),
            4 | 5 => {
                let mut m = Map::new();
                for _ in 0..(self.next() % 5) {
                    m.insert(self.pick(KEYS).into(), self.value(depth - 1));
                }
                Value::Object(m)
            }
            _ => Value::Array((0..(self.next() % 4)).map(|_| self.value(depth - 1)).collect()),
        }
    }
}

#[tokio::test]
async fn f9_no_panic_on_random_inputs() {
    let clock = TestClock::new(1_795_608_000_000);
    let store = Arc::new(MemStore::default());
    let env = cave_core::node::Env {
        store: store.clone(),
        clock: clock.clone(),
        attestor: Arc::new(TestAttestor::new(1, clock.clone())),
        kms: Arc::new(TestKms { master: [1; 32], image: cave_core::traits::hex(&dev_pcrs(1)[0]) }),
        egress: Arc::new(TestEgress::default()),
    };
    let cfg = Config {
        log_bucket: "log".into(),
        sealed_bucket: "sealed".into(),
        kms_key_id: "k".into(),
        trust: cave_core::release::dev::staging_trust(),
        release: dev_release(1, &[], 1_795_608_000_000),
        attestation_root: attest::pem_to_der(DEV_ROOT_CRT).unwrap(),
        auth: cave_core::auth::AuthKeys::dev(),
        dev: true,
    };
    let node = Node::boot(env, cfg, Boot::Genesis).await.unwrap();
    let user = "fuzz-user";
    let dev = Device::new(user, 3);
    let ch = signed_call(&node, "challenge", json!({"userId": user, "deviceNonce": b64::encode([1u8; 16])})).await.unwrap()["challenge"].clone();
    signed_call(&node, "pin", json!({"userId": user, "pin": dev.pin(&ch)})).await.unwrap();
    let ch = signed_call(&node, "challenge", json!({"userId": user, "deviceNonce": b64::encode([1u8; 16])})).await.unwrap()["challenge"].clone();
    let mut policy = default_policy("v");
    policy["maxReleasesPerHour"] = json!(100000);
    policy["maxReleasesPerDay"] = json!(100000);
    signed_call(&node, "grant", json!({"userId": user, "lease": dev.lease(&ch, "l", "c", 1_795_608_000_000 + types::DAY_MS, policy)})).await.unwrap();

    let methods = ["challenge", "grant", "revoke", "pin", "reset", "approve", "overview", "reveal", "totp", "passkeySign",
        "secretFetch", "cookies", "sealCookies", "profileKey", "connectorConnect", "connectorForward", "readLog",
        "passwordRecovery", "forwardKeys"];
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for i in 0..400 {
        // Random payload, validly encrypted for a real row: exercises every item accessor.
        let payload = rng.value(4);
        let (row, access) = dev.item("item-f", "v", "001", payload);
        let field = rng.pick(&["password", "username", "loginField:p", "s.f", "f", "credentials.otp"]).to_string();
        for m in ["overview", "reveal", "totp", "passkeySign", "secretFetch"] {
            let body = json!({"userId": user, "itemRow": row, "accessRow": access, "field": field, "origin": "https://example.com",
                "rows": [{"itemRow": row, "accessRow": access}], "rpId": "example.com", "clientDataHash": b64::encode([0u8; 32]),
                "request": {"url": "https://example.com/x", "init": rng.value(2)}});
            let _ = signed_call(&node, m, body).await;
        }
        // Random bodies into every method.
        let mut body = rng.value(3);
        if let Some(o) = body.as_object_mut() {
            if i % 2 == 0 {
                o.insert("userId".into(), json!(user));
            }
        }
        let _ = signed_call(&node, methods[i % methods.len()], body).await;
    }
}
