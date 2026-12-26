//! The only ways the core reaches the outside world. Every implementation is operator-controlled except the clock
//! and the attestor, which come from the Nitro hypervisor (or their dev mocks).

use async_trait::async_trait;
use zeroize::Zeroizing;

use crate::error::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectVersion {
    pub key: String,
    pub version_id: String,
    pub is_delete_marker: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutOutcome {
    Created,
    /// `If-None-Match: *` failed: the key already has a current object.
    Exists,
}

/// S3 semantics: versioned buckets, `If-None-Match: *` puts, delete markers.
#[async_trait]
pub trait ObjectStore: Send + Sync {
    /// Conditional put (`If-None-Match: *`). The implementation pins the bucket owner (`x-amz-expected-bucket-owner`).
    async fn put_if_absent(&self, bucket: &str, key: &str, body: Vec<u8>) -> Result<PutOutcome>;
    /// Every version and delete marker under `prefix` (all pages), in key order.
    async fn list_versions(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectVersion>>;
    /// Versions and delete markers of keys under `prefix` that sort after `after` (S3 `key-marker`).
    async fn list_versions_after(&self, bucket: &str, prefix: &str, after: &str) -> Result<Vec<ObjectVersion>> {
        Ok(self.list_versions(bucket, prefix).await?.into_iter().filter(|v| v.key.as_str() > after).collect())
    }
    /// One object version (or the current object). `Ok(None)` when S3 says it does not exist.
    async fn get(&self, bucket: &str, key: &str, version_id: Option<&str>) -> Result<Option<Vec<u8>>>;
    /// Deletes the current object (sealed-key store only; never used on the log).
    async fn delete(&self, bucket: &str, key: &str) -> Result<()>;
}

/// Enclave time in milliseconds since the Unix epoch (L2). Never from the parent, the Worker or a request.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> Result<u64>;
}

pub struct AttestRequest<'a> {
    pub user_data: Option<&'a [u8]>,
    pub nonce: Option<&'a [u8]>,
    pub public_key: Option<&'a [u8]>,
}

/// The NSM (or the dev mock): signed attestation documents and this image's measurements.
#[async_trait]
pub trait Attestor: Send + Sync {
    async fn attest(&self, req: AttestRequest<'_>) -> Result<Vec<u8>>;
    /// PCR0, PCR1, PCR2 of the running image.
    fn pcrs(&self) -> [[u8; 48]; 3];
    fn release_id(&self) -> String {
        hex(&self.pcrs()[0])
    }
}

/// KMS with recipient attestation: plaintexts come back encrypted to the enclave and are opened inside it.
#[async_trait]
pub trait Kms: Send + Sync {
    /// E1, before anything is opened or sealed with `key_id`: the key's policy is exactly the release template for
    /// this image's PCR0, and the key is a plain AWS_KMS symmetric key with no grants (no custom key store, not
    /// multi-Region, enabled). Implementations cache a success for the process.
    async fn verify_key(&self, key_id: &str) -> Result<()>;
    /// `GenerateDataKey` (AES_256). Returns the ciphertext blob to store and the plaintext data key.
    async fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)>;
    /// `Decrypt` of a blob from `generate_data_key`.
    async fn decrypt(&self, key_id: &str, blob: &[u8]) -> Result<Zeroizing<[u8; 32]>>;
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// HTTPS from inside the enclave (TLS terminates in the enclave). The core checks hosts before calling. Redirects come
/// back as they are. An error is for the agent: it names the host and carries nothing else of the request.
#[async_trait]
pub trait Egress: Send + Sync {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse>;
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}
