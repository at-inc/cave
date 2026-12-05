//! Dev mode pieces (spec §12 "Dev mode"): the mock NSM signed by the dev root and the system clock with a test
//! offset. Dev releases are Shipside bundles from `cave_core::release::dev` (public dev keys, staging root). The dev
//! fixtures are public; dev clients accept them only with dev attestation enabled.

use std::sync::Arc;

use async_trait::async_trait;
use p384::pkcs8::DecodePrivateKey as _;
use sha2::{Digest, Sha384};

use cave_core::attest::{pem_to_der, DevNsm};
use cave_core::error::{Result, VaultError};
use cave_core::traits::{AttestRequest, Attestor, Clock};

pub const DEV_LEAF_KEY: &str = include_str!("../../../dev/dev-leaf.pem");
pub const DEV_LEAF_CRT: &str = include_str!("../../../dev/dev-leaf.crt");
pub const DEV_INTERMEDIATE_CRT: &str = include_str!("../../../dev/dev-intermediate.crt");
pub const DEV_ROOT_CRT: &str = include_str!("../../../dev/dev-root.crt");

pub const DEV_LOG_BUCKET: &str = "aside-vault-log-dev";
pub const DEV_SEALED_BUCKET: &str = "aside-vault-sealed-dev";
pub const DEV_KMS_KEY_ID: &str = "dev";
/// Fixed MinIO credentials from `enclave/dev/docker-compose.yml` (local only).
pub const DEV_S3_ACCESS_KEY: &str = "aside-vault-dev";
pub const DEV_S3_SECRET_KEY: &str = "aside-vault-dev-secret";
pub const DEV_LOCK_DAYS: u32 = 1;

/// System time plus a fixed offset (`--dev-clock-offset-ms`, tests only).
pub struct SystemClock {
    pub offset_ms: i64,
}

impl Clock for SystemClock {
    fn now_ms(&self) -> Result<u64> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| VaultError::unavailable("clock before 1970"))?
            .as_millis() as i64;
        u64::try_from(now + self.offset_ms).map_err(|_| VaultError::unavailable("clock offset out of range"))
    }
}

/// `SHA-384("aside-vault-dev-pcr<i>-v<version>")` for PCR0-2.
pub fn dev_pcrs(version: u64) -> [[u8; 48]; 3] {
    let pcr = |i: u32| -> [u8; 48] { Sha384::digest(format!("aside-vault-dev-pcr{i}-v{version}").as_bytes()).into() };
    [pcr(0), pcr(1), pcr(2)]
}

fn sec1_or_pkcs8_p384(pem: &str) -> Result<p384::ecdsa::SigningKey> {
    let sk = p384::SecretKey::from_sec1_pem(pem)
        .or_else(|_| p384::SecretKey::from_pkcs8_pem(pem))
        .map_err(|_| VaultError::internal("dev leaf key does not parse"))?;
    Ok(p384::ecdsa::SigningKey::from(sk))
}

pub struct DevAttestor {
    pub nsm: DevNsm,
    pub clock: Arc<dyn Clock>,
}

impl DevAttestor {
    pub fn new(version: u64, clock: Arc<dyn Clock>) -> Result<Self> {
        let nsm = DevNsm {
            leaf_key: sec1_or_pkcs8_p384(DEV_LEAF_KEY)?,
            leaf_der: pem_to_der(DEV_LEAF_CRT)?,
            cabundle: vec![pem_to_der(DEV_ROOT_CRT)?, pem_to_der(DEV_INTERMEDIATE_CRT)?],
            pcrs: dev_pcrs(version),
        };
        Ok(Self { nsm, clock })
    }
}

#[async_trait]
impl Attestor for DevAttestor {
    async fn attest(&self, req: AttestRequest<'_>) -> Result<Vec<u8>> {
        Ok(self.nsm.document(self.clock.now_ms()?, req.user_data, req.nonce, req.public_key))
    }

    fn pcrs(&self) -> [[u8; 48]; 3] {
        self.nsm.pcrs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;
    impl Clock for Fixed {
        fn now_ms(&self) -> Result<u64> {
            Ok(1_764_072_000_000)
        }
    }

    #[tokio::test]
    async fn dev_documents_verify_under_the_dev_root() {
        let a = DevAttestor::new(3, Arc::new(Fixed)).unwrap();
        let doc = a.attest(AttestRequest { user_data: Some(b"u"), nonce: None, public_key: Some(b"pk") }).await.unwrap();
        let d = cave_core::attest::verify(&doc, &pem_to_der(DEV_ROOT_CRT).unwrap()).unwrap();
        assert_eq!(d.pcr(0).unwrap(), &dev_pcrs(3)[0]);
        assert_eq!(d.timestamp, 1_764_072_000_000);
        assert_eq!(d.public_key.as_deref(), Some(&b"pk"[..]));
        assert_ne!(dev_pcrs(1)[0], dev_pcrs(2)[0]);
    }

    #[test]
    fn clock_offset() {
        let a = SystemClock { offset_ms: 0 }.now_ms().unwrap();
        let b = SystemClock { offset_ms: 3_600_000 }.now_ms().unwrap();
        assert!(b >= a + 3_600_000 && b < a + 3_700_000);
    }
}
