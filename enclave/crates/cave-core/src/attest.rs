//! NSM attestation documents: COSE_Sign1 (ES384) over a CBOR document, with a certificate chain to a pinned root
//! (the AWS Nitro root in production, `enclave/dev/dev-root.crt` in dev). Used to verify a successor release (E2)
//! and, in dev, to produce documents with the same structure as the NSM's.

use std::collections::BTreeMap;

use ciborium::value::{Integer, Value as Cbor};
use der::{Decode, Encode};
use p384::ecdsa::signature::{Signer, Verifier};
use x509_cert::Certificate;

use crate::error::{Result, VaultError};

#[derive(Debug, Clone, Default)]
pub struct AttestationDoc {
    pub module_id: String,
    pub timestamp: u64,
    pub pcrs: BTreeMap<u64, Vec<u8>>,
    pub certificate: Vec<u8>,
    pub cabundle: Vec<Vec<u8>>,
    pub public_key: Option<Vec<u8>>,
    pub user_data: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
}

impl AttestationDoc {
    pub fn pcr(&self, i: u64) -> Option<&[u8]> {
        self.pcrs.get(&i).map(Vec::as_slice)
    }
}

fn bad() -> VaultError {
    VaultError::forbidden("attestation does not verify")
}

fn cbor_bytes(v: Option<&[u8]>) -> Cbor {
    v.map(|b| Cbor::Bytes(b.to_vec())).unwrap_or(Cbor::Null)
}

/// Encodes like the real NSM: the document is an indefinite-length CBOR map (0xbf … 0xff).
pub fn encode_doc(doc: &AttestationDoc) -> Vec<u8> {
    let pcrs = Cbor::Map(doc.pcrs.iter().map(|(k, v)| (Cbor::Integer((*k).into()), Cbor::Bytes(v.clone()))).collect());
    let fields = vec![
        (Cbor::Text("module_id".into()), Cbor::Text(doc.module_id.clone())),
        (Cbor::Text("digest".into()), Cbor::Text("SHA384".into())),
        (Cbor::Text("timestamp".into()), Cbor::Integer(doc.timestamp.into())),
        (Cbor::Text("pcrs".into()), pcrs),
        (Cbor::Text("certificate".into()), Cbor::Bytes(doc.certificate.clone())),
        (Cbor::Text("cabundle".into()), Cbor::Array(doc.cabundle.iter().map(|c| Cbor::Bytes(c.clone())).collect())),
        (Cbor::Text("public_key".into()), cbor_bytes(doc.public_key.as_deref())),
        (Cbor::Text("user_data".into()), cbor_bytes(doc.user_data.as_deref())),
        (Cbor::Text("nonce".into()), cbor_bytes(doc.nonce.as_deref())),
    ];
    let mut out = vec![0xbf];
    for (k, v) in fields {
        ciborium::into_writer(&k, &mut out).expect("CBOR to a Vec");
        ciborium::into_writer(&v, &mut out).expect("CBOR to a Vec");
    }
    out.push(0xff);
    out
}

fn protected_header() -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(&Cbor::Map(vec![(Cbor::Integer(1.into()), Cbor::Integer((-35).into()))]), &mut out)
        .expect("CBOR to a Vec");
    out
}

fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(
        &Cbor::Array(vec![
            Cbor::Text("Signature1".into()),
            Cbor::Bytes(protected.to_vec()),
            Cbor::Bytes(vec![]),
            Cbor::Bytes(payload.to_vec()),
        ]),
        &mut out,
    )
    .expect("CBOR to a Vec");
    out
}

/// COSE_Sign1, ES384, untagged, as the real NSM emits it.
pub fn sign_cose(payload: &[u8], key: &p384::ecdsa::SigningKey) -> Vec<u8> {
    let protected = protected_header();
    let sig: p384::ecdsa::Signature = key.sign(&sig_structure(&protected, payload));
    let mut out = Vec::new();
    ciborium::into_writer(
        &Cbor::Array(vec![
            Cbor::Bytes(protected),
            Cbor::Map(vec![]),
            Cbor::Bytes(payload.to_vec()),
            Cbor::Bytes(sig.to_bytes().to_vec()),
        ]),
        &mut out,
    )
    .expect("CBOR to a Vec");
    out
}

fn get<'a>(map: &'a [(Cbor, Cbor)], key: &str) -> Option<&'a Cbor> {
    map.iter().find(|(k, _)| matches!(k, Cbor::Text(t) if t == key)).map(|(_, v)| v)
}

fn opt_bytes(v: Option<&Cbor>) -> Option<Vec<u8>> {
    match v {
        Some(Cbor::Bytes(b)) => Some(b.clone()),
        _ => None,
    }
}

pub fn decode_doc(payload: &[u8]) -> Result<AttestationDoc> {
    let v: Cbor = ciborium::from_reader(payload).map_err(|_| bad())?;
    let Cbor::Map(map) = v else { return Err(bad()) };
    let mut pcrs = BTreeMap::new();
    if let Some(Cbor::Map(p)) = get(&map, "pcrs") {
        for (k, v) in p {
            if let (Cbor::Integer(i), Cbor::Bytes(b)) = (k, v) {
                pcrs.insert(u64::try_from(i128::from(*i)).map_err(|_| bad())?, b.clone());
            }
        }
    }
    let timestamp = match get(&map, "timestamp") {
        Some(Cbor::Integer(i)) => u64::try_from(i128::from(*i)).map_err(|_| bad())?,
        _ => return Err(bad()),
    };
    let cabundle = match get(&map, "cabundle") {
        Some(Cbor::Array(a)) => a.iter().filter_map(|c| opt_bytes(Some(c))).collect(),
        _ => return Err(bad()),
    };
    Ok(AttestationDoc {
        module_id: match get(&map, "module_id") {
            Some(Cbor::Text(t)) => t.clone(),
            _ => String::new(),
        },
        timestamp,
        pcrs,
        certificate: opt_bytes(get(&map, "certificate")).ok_or_else(bad)?,
        cabundle,
        public_key: opt_bytes(get(&map, "public_key")),
        user_data: opt_bytes(get(&map, "user_data")),
        nonce: opt_bytes(get(&map, "nonce")),
    })
}

fn p384_key(cert: &Certificate) -> Result<p384::ecdsa::VerifyingKey> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    p384::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes()).map_err(|_| bad())
}

/// ecdsa-with-SHA384, the only signature algorithm in the Nitro chain.
const ECDSA_SHA384: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

fn check_signed_by(cert: &Certificate, issuer: &Certificate, at_ms: u64) -> Result<()> {
    if cert.signature_algorithm.oid != ECDSA_SHA384 || cert.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err(bad());
    }
    let tbs = cert.tbs_certificate.to_der().map_err(|_| bad())?;
    let sig = p384::ecdsa::Signature::from_der(cert.signature.raw_bytes()).map_err(|_| bad())?;
    p384_key(issuer)?.verify(&tbs, &sig).map_err(|_| bad())?;
    let v = &cert.tbs_certificate.validity;
    let (nb, na) = (v.not_before.to_unix_duration().as_millis() as u64, v.not_after.to_unix_duration().as_millis() as u64);
    if at_ms < nb || at_ms > na {
        return Err(bad());
    }
    Ok(())
}

/// Verifies a COSE_Sign1 attestation against `root_der` and returns the document.
/// The chain is `cabundle[0] = root, …, certificate`; every link is checked at the document's timestamp.
pub fn verify(cose: &[u8], root_der: &[u8]) -> Result<AttestationDoc> {
    let v: Cbor = ciborium::from_reader(cose).map_err(|_| bad())?;
    let v = match v {
        Cbor::Tag(18, inner) => *inner,
        other => other,
    };
    let Cbor::Array(parts) = v else { return Err(bad()) };
    let [Cbor::Bytes(protected), _, Cbor::Bytes(payload), Cbor::Bytes(sig)] = parts.as_slice() else { return Err(bad()) };
    let header: Cbor = ciborium::from_reader(protected.as_slice()).map_err(|_| bad())?;
    let alg_ok = matches!(&header, Cbor::Map(m) if m.iter().any(|(k, v)|
        matches!(k, Cbor::Integer(i) if *i == Integer::from(1)) && matches!(v, Cbor::Integer(a) if *a == Integer::from(-35))));
    if !alg_ok {
        return Err(bad());
    }
    let doc = decode_doc(payload)?;
    if doc.cabundle.first().map(Vec::as_slice) != Some(root_der) {
        return Err(bad());
    }
    let mut chain: Vec<Certificate> = Vec::new();
    for der in doc.cabundle.iter().chain(std::iter::once(&doc.certificate)) {
        chain.push(Certificate::from_der(der).map_err(|_| bad())?);
    }
    for i in 1..chain.len() {
        check_signed_by(&chain[i], &chain[i - 1], doc.timestamp)?;
    }
    let leaf = chain.last().ok_or_else(bad)?;
    let sig = p384::ecdsa::Signature::from_slice(sig).map_err(|_| bad())?;
    p384_key(leaf)?.verify(&sig_structure(protected, payload), &sig).map_err(|_| bad())?;
    Ok(doc)
}

/// Dev-mode NSM: documents shaped like the NSM's, signed by the dev leaf under the dev root. Dev clients accept the
/// dev root only with `ASIDE_VAULT_DEV_ATTESTATION=1`.
pub struct DevNsm {
    pub leaf_key: p384::ecdsa::SigningKey,
    pub leaf_der: Vec<u8>,
    /// Root first, then intermediates (the dev root is `enclave/dev/dev-root.crt`, secret SHA-384 of
    /// "aside-vault-dev-nitro-root-v1", shared with the TS mock).
    pub cabundle: Vec<Vec<u8>>,
    pub pcrs: [[u8; 48]; 3],
}

impl DevNsm {
    pub fn document(&self, timestamp: u64, user_data: Option<&[u8]>, nonce: Option<&[u8]>, public_key: Option<&[u8]>) -> Vec<u8> {
        let mut pcrs = BTreeMap::new();
        for i in 0..16u64 {
            pcrs.insert(i, if i < 3 { self.pcrs[i as usize].to_vec() } else { vec![0u8; 48] });
        }
        let doc = AttestationDoc {
            module_id: "i-dev-enclave-dev".into(),
            timestamp,
            pcrs,
            certificate: self.leaf_der.clone(),
            cabundle: self.cabundle.clone(),
            public_key: public_key.map(<[u8]>::to_vec),
            user_data: user_data.map(<[u8]>::to_vec),
            nonce: nonce.map(<[u8]>::to_vec),
        };
        sign_cose(&encode_doc(&doc), &self.leaf_key)
    }
}

/// PEM → DER for certificates.
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    crate::b64::decode_any(&body)
}
