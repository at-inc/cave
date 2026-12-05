//! Checks a challenge from a deployed enclave: COSE signature and chain to the AWS Nitro root (pinned by SHA-256),
//! PCR0, user_data = SHA-256(JCS(challenge without attestation)), public_key = the enclave signing key.
//!   cargo run -p cave --example verify-challenge -- <challenge-response.json>
use sha2::{Digest, Sha256};
use cave_core::{attest, b64, jcs, traits::hex};

fn main() {
    let path = std::env::args().nth(1).expect("challenge response JSON path");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let ch = v.get("challenge").unwrap_or(&v);
    let cose = b64::decode(ch["attestation"].as_str().unwrap()).unwrap();
    let doc = attest::decode_doc(&{
        let c: ciborium::value::Value = ciborium::from_reader(cose.as_slice()).unwrap();
        let c = match c { ciborium::value::Value::Tag(_, i) => *i, o => o };
        match c { ciborium::value::Value::Array(p) => match &p[2] { ciborium::value::Value::Bytes(b) => b.clone(), _ => panic!() }, _ => panic!() }
    })
    .unwrap();
    let root = doc.cabundle[0].clone();
    let root_sha = hex(&Sha256::digest(&root));
    let verified = attest::verify(&cose, &root).expect("COSE signature and certificate chain");
    let ud = cave_core::keys::sha256(&jcs::without(ch, &["attestation"]).unwrap());
    println!("root sha256 {root_sha} (AWS Nitro G1 pin {})", root_sha == cave::nitro::AWS_NITRO_ROOT_G1_SHA256);
    println!("pcr0 {}", hex(verified.pcr(0).unwrap()));
    println!("user_data matches challenge: {}", verified.user_data.as_deref() == Some(&ud[..]));
    println!("public_key (enclave signing key) {} bytes, timestamp {} (challenge at {})", verified.public_key.map_or(0, |k| k.len()), verified.timestamp, ch["at"]);
}
