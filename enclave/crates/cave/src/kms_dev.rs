//! Dev KMS: a 32-byte master key in a local file. Blobs record the PCR0 of the release that created them and
//! `decrypt` refuses any other PCR0, mirroring the production key policy (`kms:RecipientAttestation:ImageSha384`).

use std::io::Write;
use std::path::Path;

use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use cave_core::error::{Result, VaultError};
use cave_core::traits::Kms;

const MAGIC: &[u8; 4] = b"ADK1";

pub struct FileKms {
    master: Zeroizing<[u8; 32]>,
    pcr0: [u8; 48],
}

fn random<const N: usize>() -> [u8; N] {
    use rand_core::RngCore;
    let mut b = [0u8; N];
    rand_core::OsRng.fill_bytes(&mut b);
    b
}

/// Reads the master key, creating it (0600, parent 0700) when missing.
pub fn load_or_create_master(path: &Path) -> std::io::Result<Zeroizing<[u8; 32]>> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    match std::fs::read(path) {
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "dev KMS key file must hold exactly 32 bytes")
            })?;
            Ok(Zeroizing::new(key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = Zeroizing::new(random::<32>());
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(path)?;
            f.write_all(&*key)?;
            f.sync_all()?;
            Ok(key)
        }
        Err(e) => Err(e),
    }
}

impl FileKms {
    pub fn new(master: Zeroizing<[u8; 32]>, pcr0: [u8; 48]) -> Self {
        Self { master, pcr0 }
    }

    fn aad(key_id: &str, pcr0: &[u8]) -> Vec<u8> {
        let mut aad = key_id.as_bytes().to_vec();
        aad.push(0);
        aad.extend_from_slice(pcr0);
        aad
    }
}

fn refused() -> VaultError {
    // What AWS answers when the attestation does not satisfy the key policy.
    VaultError::forbidden("KMS refused: AccessDeniedException")
}

#[async_trait]
impl Kms for FileKms {
    /// Dev: the file key stands in for a release key whose policy admits only this PCR0 (checked in `decrypt`).
    async fn verify_key(&self, _key_id: &str) -> Result<()> {
        Ok(())
    }

    async fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let dk = Zeroizing::new(random::<32>());
        let nonce = random::<24>();
        let ct = XChaCha20Poly1305::new((&*self.master).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &dk[..], aad: &Self::aad(key_id, &self.pcr0) })
            .map_err(|_| VaultError::internal("dev KMS seal failed"))?;
        let mut blob = Vec::with_capacity(4 + 48 + 24 + ct.len());
        blob.extend_from_slice(MAGIC);
        blob.extend_from_slice(&self.pcr0);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        Ok((blob, dk))
    }

    async fn decrypt(&self, key_id: &str, blob: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if blob.len() != 4 + 48 + 24 + 48 || &blob[..4] != MAGIC {
            return Err(VaultError::invalid("KMS: InvalidCiphertextException"));
        }
        let (pcr0, rest) = blob[4..].split_at(48);
        if pcr0 != self.pcr0 {
            return Err(refused());
        }
        let (nonce, ct) = rest.split_at(24);
        let pt = Zeroizing::new(
            XChaCha20Poly1305::new((&*self.master).into())
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &Self::aad(key_id, pcr0) })
                .map_err(|_| VaultError::invalid("KMS: InvalidCiphertextException"))?,
        );
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&pt);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trip_and_release_binding() {
        let master = Zeroizing::new([7u8; 32]);
        let a = FileKms::new(master.clone(), [1u8; 48]);
        let (blob, dk) = a.generate_data_key("dev").await.unwrap();
        assert_eq!(*a.decrypt("dev", &blob).await.unwrap(), *dk);
        assert!(a.decrypt("other", &blob).await.is_err());
        let b = FileKms::new(master, [2u8; 48]);
        assert_eq!(b.decrypt("dev", &blob).await.unwrap_err().code_str(), "FORBIDDEN");
        let mut t = blob.clone();
        t[60] ^= 1;
        assert!(a.decrypt("dev", &t).await.is_err());
    }

    #[test]
    fn master_file() {
        let dir = std::env::temp_dir().join(format!("cave-kms-{}", std::process::id()));
        let p = dir.join("kms.key");
        let k1 = load_or_create_master(&p).unwrap();
        let k2 = load_or_create_master(&p).unwrap();
        assert_eq!(*k1, *k2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
