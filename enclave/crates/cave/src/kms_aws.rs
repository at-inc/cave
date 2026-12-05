//! AWS KMS with recipient attestation (Nitro mode). `GenerateDataKey` and `Decrypt` carry
//! `Recipient {RSAES_OAEP_SHA_256, AttestationDocument}` whose `public_key` is a fresh RSA-2048 key, so KMS returns
//! the plaintext only as `CiphertextForRecipient` (CMS) that this enclave alone can open. Before the first
//! `GenerateDataKey` the key policy is checked against the release template (E1).

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use rsa::pkcs8::EncodePublicKey;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use cave_core::error::{Result, VaultError};
use cave_core::traits::{hex, AttestRequest, Attestor, HttpRequest, Kms};

use crate::creds::{wall_ms, CredsProvider};
use crate::net::HttpClient;
use crate::policy;
use crate::sigv4::{self, sha256_hex, SignInput};

pub struct AwsKms {
    pub client: Arc<HttpClient>,
    pub creds: Arc<dyn CredsProvider>,
    pub region: String,
    pub attestor: Arc<dyn Attestor>,
    policy_ok: tokio::sync::OnceCell<()>,
}

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

impl AwsKms {
    pub fn new(client: Arc<HttpClient>, creds: Arc<dyn CredsProvider>, region: &str, attestor: Arc<dyn Attestor>) -> Self {
        Self { client, creds, region: region.into(), attestor, policy_ok: tokio::sync::OnceCell::new() }
    }

    async fn call(&self, target: &str, body: Value) -> Result<Value> {
        let host = format!("kms.{}.amazonaws.com", self.region);
        let body = serde_json::to_vec(&body).map_err(|_| VaultError::internal("KMS request"))?;
        let mut headers = vec![
            ("content-type".to_string(), "application/x-amz-json-1.1".to_string()),
            ("x-amz-target".to_string(), format!("TrentService.{target}")),
        ];
        let creds = self.creds.get().await?;
        let payload = sha256_hex(&body);
        let input = SignInput {
            method: "POST",
            host: &host,
            path: "/",
            query: "",
            payload_sha256: &payload,
            region: &self.region,
            service: "kms",
            now_ms: wall_ms(),
        };
        sigv4::sign(&input, &mut headers, &creds);
        let r = self
            .client
            .send(HttpRequest { method: "POST".into(), url: format!("https://{host}/"), headers, body }, false)
            .await?;
        let v: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        if r.status == 200 {
            return Ok(v);
        }
        // `__type` is AWS's fixed error vocabulary (e.g. "AccessDeniedException"); never echo `message`.
        let kind = v["__type"].as_str().unwrap_or("").rsplit('#').next().unwrap_or("").to_string();
        let kind: String = kind.chars().filter(|c| c.is_ascii_alphanumeric()).take(64).collect();
        Err(match (r.status, kind.as_str()) {
            (s, _) if s >= 500 => VaultError::unavailable(format!("KMS {target}: HTTP {s}")),
            (_, "ThrottlingException" | "KMSInternalException" | "DependencyTimeoutException") => {
                VaultError::unavailable(format!("KMS {target}: {kind}"))
            }
            (_, "AccessDeniedException" | "KMSInvalidStateException" | "DisabledException") => {
                VaultError::forbidden(format!("KMS refused {target}: {kind}"))
            }
            (s, _) => VaultError::internal(format!("KMS {target}: HTTP {s} {kind}")),
        })
    }

    /// A fresh RSA-2048 recipient key and an NSM attestation over its SPKI.
    async fn recipient(&self) -> Result<(RsaPrivateKey, Value)> {
        let key = tokio::task::spawn_blocking(|| RsaPrivateKey::new(&mut rand_core::OsRng, 2048))
            .await
            .map_err(|_| VaultError::internal("RSA keygen"))?
            .map_err(|_| VaultError::internal("RSA keygen"))?;
        let spki = key.to_public_key().to_public_key_der().map_err(|_| VaultError::internal("RSA SPKI"))?;
        let doc = self.attestor.attest(AttestRequest { user_data: None, nonce: None, public_key: Some(spki.as_bytes()) }).await?;
        Ok((key, json!({"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": B64.encode(doc)})))
    }

    fn open(&self, resp: &Value, key: &RsaPrivateKey) -> Result<Zeroizing<[u8; 32]>> {
        let ct = resp["CiphertextForRecipient"].as_str().ok_or_else(|| VaultError::internal("KMS: no CiphertextForRecipient"))?;
        if resp.get("Plaintext").is_some_and(|p| !p.is_null()) {
            // With a Recipient, KMS must not return the plaintext in the clear.
            return Err(VaultError::internal("KMS returned a plaintext"));
        }
        let ct = B64.decode(ct).map_err(|_| VaultError::internal("KMS: bad CiphertextForRecipient"))?;
        let pt = crate::cms::open_enveloped(&ct, key)?;
        let dk: [u8; 32] = pt.as_slice().try_into().map_err(|_| VaultError::internal("KMS: data key is not 32 bytes"))?;
        Ok(Zeroizing::new(dk))
    }

    /// E1, once per process, before any Decrypt or GenerateDataKey:
    /// - `DescribeKey`: AWS_KMS origin, no custom key store, not multi-Region, SYMMETRIC_DEFAULT, ENCRYPT_DECRYPT, Enabled;
    /// - `ListGrants`: no grants at all (a grant could hand Decrypt to someone the policy does not name);
    /// - `GetKeyPolicy`: equal to the template rendered for this image's PCR0.
    async fn verify_policy_once(&self, key_id: &str) -> Result<()> {
        self.policy_ok
            .get_or_try_init(|| async {
                let d = self.call("DescribeKey", json!({"KeyId": key_id})).await?;
                let m = &d["KeyMetadata"];
                let ok = m["Origin"] == "AWS_KMS"
                    && m.get("CustomKeyStoreId").is_none_or(Value::is_null)
                    && m["MultiRegion"] == false
                    && m["KeySpec"] == "SYMMETRIC_DEFAULT"
                    && m["KeyUsage"] == "ENCRYPT_DECRYPT"
                    && m["Enabled"] == true
                    && m["KeyState"] == "Enabled";
                if !ok {
                    return Err(VaultError::forbidden("KMS key is not a plain enabled single-Region AWS_KMS symmetric key"));
                }
                let g = self.call("ListGrants", json!({"KeyId": key_id, "Limit": 10})).await?;
                if g["Grants"].as_array().is_none_or(|a| !a.is_empty()) || g["Truncated"] == true {
                    return Err(VaultError::forbidden("KMS key has grants; refusing to use it"));
                }
                let r = self.call("GetKeyPolicy", json!({"KeyId": key_id, "PolicyName": "default"})).await?;
                let actual = r["Policy"].as_str().ok_or_else(|| VaultError::unavailable("KMS GetKeyPolicy: no policy"))?;
                let pcr0 = hex(&self.attestor.pcrs()[0]);
                policy::check(actual, &policy::Vars::production(&pcr0))
            })
            .await
            .map(|_| ())
    }
}

#[async_trait]
impl Kms for AwsKms {
    async fn verify_key(&self, key_id: &str) -> Result<()> {
        self.verify_policy_once(key_id).await
    }

    async fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        self.verify_policy_once(key_id).await?;
        let (key, recipient) = self.recipient().await?;
        let r = self.call("GenerateDataKey", json!({"KeyId": key_id, "KeySpec": "AES_256", "Recipient": recipient})).await?;
        let blob = r["CiphertextBlob"].as_str().and_then(|b| B64.decode(b).ok()).ok_or_else(|| VaultError::internal("KMS: no CiphertextBlob"))?;
        let dk = self.open(&r, &key)?;
        Ok((blob, dk))
    }

    async fn decrypt(&self, key_id: &str, blob: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        self.verify_policy_once(key_id).await?;
        let (key, recipient) = self.recipient().await?;
        let r = self.call("Decrypt", json!({"KeyId": key_id, "CiphertextBlob": B64.encode(blob), "Recipient": recipient})).await?;
        self.open(&r, &key)
    }
}
