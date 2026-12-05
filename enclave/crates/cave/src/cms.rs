//! Opens KMS `CiphertextForRecipient`: CMS EnvelopedData (RFC 5652) with one KeyTransRecipientInfo
//! (RSAES-OAEP, SHA-256, MGF1-SHA-256) and AES-256-CBC content. KMS emits BER (indefinite lengths, chunked
//! OCTET STRINGs), so this parses BER, not just DER. Anything else is refused.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use rsa::{Oaep, RsaPrivateKey};
use sha2::Sha256;
use zeroize::Zeroizing;

use cave_core::error::{Result, VaultError};

const OID_ENVELOPED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03];
const OID_RSAES_OAEP: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const OCTET_STRING: u8 = 0x04;
const INTEGER: u8 = 0x02;
const NULL: u8 = 0x05;

fn bad() -> VaultError {
    VaultError::internal("KMS recipient ciphertext does not open")
}

/// A BER node. `tag` is the identifier octet (low tag numbers only); constructed nodes carry children.
#[derive(Debug)]
pub struct Node {
    pub tag: u8,
    pub value: Vec<u8>,
    pub children: Vec<Node>,
}

impl Node {
    fn constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }

    /// Primitive content, or the concatenation of a constructed string's chunks (BER).
    fn bytes(&self) -> Result<Vec<u8>> {
        if !self.constructed() {
            return Ok(self.value.clone());
        }
        let mut out = Vec::new();
        for c in &self.children {
            if c.tag & 0x1f != self.tag & 0x1f && c.tag != OCTET_STRING {
                return Err(bad());
            }
            out.extend(c.bytes()?);
        }
        Ok(out)
    }

    fn expect(&self, tag: u8) -> Result<&Node> {
        if self.tag == tag {
            Ok(self)
        } else {
            Err(bad())
        }
    }

    fn child(&self, i: usize) -> Result<&Node> {
        self.children.get(i).ok_or_else(bad)
    }
}

const MAX_DEPTH: usize = 16;

fn parse_one(input: &[u8], depth: usize) -> Result<(Node, &[u8])> {
    if depth > MAX_DEPTH {
        return Err(bad());
    }
    let (&tag, rest) = input.split_first().ok_or_else(bad)?;
    if tag & 0x1f == 0x1f {
        return Err(bad()); // high tag numbers never appear in CMS EnvelopedData
    }
    let (&first, mut rest) = rest.split_first().ok_or_else(bad)?;
    let len = match first {
        0x80 => None,
        n if n & 0x80 == 0 => Some(n as usize),
        n => {
            let count = (n & 0x7f) as usize;
            if count > 4 || rest.len() < count {
                return Err(bad());
            }
            let mut len = 0usize;
            for &b in &rest[..count] {
                len = (len << 8) | b as usize;
            }
            rest = &rest[count..];
            Some(len)
        }
    };
    let constructed = tag & 0x20 != 0;
    match len {
        Some(len) => {
            if rest.len() < len {
                return Err(bad());
            }
            let (content, after) = rest.split_at(len);
            if constructed {
                let mut children = Vec::new();
                let mut c = content;
                while !c.is_empty() {
                    let (node, r) = parse_one(c, depth + 1)?;
                    children.push(node);
                    c = r;
                }
                Ok((Node { tag, value: vec![], children }, after))
            } else {
                Ok((Node { tag, value: content.to_vec(), children: vec![] }, after))
            }
        }
        None => {
            if !constructed {
                return Err(bad());
            }
            let mut children = Vec::new();
            let mut c = rest;
            loop {
                if c.len() >= 2 && c[0] == 0 && c[1] == 0 {
                    return Ok((Node { tag, value: vec![], children }, &c[2..]));
                }
                let (node, r) = parse_one(c, depth + 1)?;
                children.push(node);
                c = r;
            }
        }
    }
}

pub fn parse_ber(input: &[u8]) -> Result<Node> {
    let (node, rest) = parse_one(input, 0)?;
    if !rest.is_empty() {
        return Err(bad());
    }
    Ok(node)
}

fn oid_is(node: &Node, oid: &[u8]) -> bool {
    node.tag == OID && node.value == oid
}

/// AlgorithmIdentifier `{sha256 [, NULL]}`.
fn is_sha256(alg: &Node) -> bool {
    alg.tag == SEQUENCE
        && alg.children.first().is_some_and(|o| oid_is(o, OID_SHA256))
        && alg.children.get(1).is_none_or(|p| p.tag == NULL)
}

/// RSAES-OAEP-params with SHA-256 and MGF1(SHA-256). The defaults (SHA-1) are refused.
fn check_oaep_params(params: &Node) -> Result<()> {
    let params = params.expect(SEQUENCE)?;
    let mut hash_ok = false;
    let mut mgf_ok = false;
    for p in &params.children {
        match p.tag {
            0xa0 => hash_ok = p.children.first().is_some_and(is_sha256),
            0xa1 => {
                let mgf = p.child(0)?;
                mgf_ok = mgf.tag == SEQUENCE
                    && mgf.children.first().is_some_and(|o| oid_is(o, OID_MGF1))
                    && mgf.children.get(1).is_some_and(is_sha256);
            }
            0xa2 => {} // pSourceFunc: the empty label is the only one KMS uses; decryption fails otherwise.
            _ => return Err(bad()),
        }
    }
    if hash_ok && mgf_ok {
        Ok(())
    } else {
        Err(bad())
    }
}

/// Opens a CiphertextForRecipient with the enclave's ephemeral RSA key.
pub fn open_enveloped(ber: &[u8], key: &RsaPrivateKey) -> Result<Zeroizing<Vec<u8>>> {
    let ci = parse_ber(ber)?;
    let ci = ci.expect(SEQUENCE)?;
    if !oid_is(ci.child(0)?, OID_ENVELOPED_DATA) {
        return Err(bad());
    }
    let explicit = ci.child(1)?.expect(0xa0)?;
    let env = explicit.child(0)?.expect(SEQUENCE)?;
    env.child(0)?.expect(INTEGER)?;
    // Optional originatorInfo [0], then recipientInfos SET.
    let mut i = 1;
    if env.child(i)?.tag == 0xa0 {
        i += 1;
    }
    let recipients = env.child(i)?.expect(SET)?;
    let eci = env.child(i + 1)?.expect(SEQUENCE)?;

    let [ktri] = recipients.children.as_slice() else { return Err(bad()) };
    let ktri = ktri.expect(SEQUENCE)?;
    ktri.child(0)?.expect(INTEGER)?;
    let alg = ktri.child(2)?.expect(SEQUENCE)?;
    if !oid_is(alg.child(0)?, OID_RSAES_OAEP) {
        return Err(bad());
    }
    check_oaep_params(alg.child(1)?)?;
    let wrapped = ktri.child(3)?;
    if wrapped.tag & 0x1f != OCTET_STRING {
        return Err(bad());
    }
    let cek = Zeroizing::new(key.decrypt(Oaep::new::<Sha256>(), &wrapped.bytes()?).map_err(|_| bad())?);
    if cek.len() != 32 {
        return Err(bad());
    }

    let calg = eci.child(1)?.expect(SEQUENCE)?;
    if !oid_is(calg.child(0)?, OID_AES256_CBC) {
        return Err(bad());
    }
    let iv = calg.child(1)?.expect(OCTET_STRING)?.bytes()?;
    if iv.len() != 16 {
        return Err(bad());
    }
    // encryptedContent [0] IMPLICIT OCTET STRING: primitive 0x80 or constructed 0xa0 (chunks).
    let content = eci.child(2)?;
    if content.tag != 0x80 && content.tag != 0xa0 {
        return Err(bad());
    }
    let ct = content.bytes()?;
    let dec = cbc::Decryptor::<aes::Aes256>::new_from_slices(&cek, &iv).map_err(|_| bad())?;
    dec.decrypt_padded_vec_mut::<Pkcs7>(&ct).map(Zeroizing::new).map_err(|_| bad())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::DecodePrivateKey;

    fn key() -> RsaPrivateKey {
        RsaPrivateKey::from_pkcs8_pem(include_str!("../tests/fixtures/cms-recipient.key")).unwrap()
    }

    fn plaintext() -> Vec<u8> {
        cave_core::traits::unhex(include_str!("../tests/fixtures/cms-plaintext.hex").trim()).unwrap()
    }

    /// `openssl cms -encrypt -binary -recip cert -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256
    /// -aes-256-cbc -outform DER` (and `-stream` for the BER, indefinite-length variant).
    #[test]
    fn opens_openssl_fixtures() {
        let k = key();
        for f in [&include_bytes!("../tests/fixtures/cms-oaep-sha256.der")[..], &include_bytes!("../tests/fixtures/cms-oaep-sha256.ber")[..]] {
            assert_eq!(&*open_enveloped(f, &k).unwrap(), &plaintext());
        }
    }

    #[test]
    fn refuses_pkcs1_and_tampering() {
        let k = key();
        assert!(open_enveloped(include_bytes!("../tests/fixtures/cms-pkcs1.der"), &k).is_err());
        let mut t = include_bytes!("../tests/fixtures/cms-oaep-sha256.der").to_vec();
        let n = t.len();
        t[n - 3] ^= 1;
        assert!(open_enveloped(&t, &k).is_err());
        assert!(open_enveloped(&t[..n - 1], &k).is_err());
        assert!(open_enveloped(&[0x30, 0x80, 0x30, 0x80], &k).is_err());
        let other = RsaPrivateKey::new(&mut rand_core::OsRng, 1024).unwrap();
        assert!(open_enveloped(include_bytes!("../tests/fixtures/cms-oaep-sha256.der"), &other).is_err());
    }
}
