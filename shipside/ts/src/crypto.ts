// Hashing, DSSE PAE, key ids, DER signatures and P-256 verification (FORMAT.md §3, §4).

import { p256 } from '@noble/curves/nist.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { bytesEqual, concatBytes, hexEncode, utf8Encode } from './encoding.js';
import { canonicalize, type JsonObject } from './json.js';

export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data);
}

const ascii = (s: string): Uint8Array => utf8Encode(s);

/** DSSE pre-authentication encoding: "DSSEv1" SP len(type) SP type SP len(payload) SP payload. */
export function pae(payloadType: string, payload: Uint8Array): Uint8Array {
  const t = utf8Encode(payloadType);
  return concatBytes(ascii(`DSSEv1 ${t.length} `), t, ascii(` ${payload.length} `), payload);
}

/** SHA-256(PAE(payloadType, payload)): what signers sign and Rekor records. */
export function signingDigest(payloadType: string, payload: Uint8Array): Uint8Array {
  return sha256(pae(payloadType, payload));
}

/** Key id: hex(SHA-256(canonical(key object))). */
export function keyId(keyObject: JsonObject): string {
  return hexEncode(sha256(canonicalize(keyObject)));
}

/** P-256 group order n, big-endian. */
const P256_N = Uint8Array.from([
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
]);

/** Parses one DER INTEGER body into 32 big-endian bytes in [1, n-1]; null when invalid. */
function scalar(x: Uint8Array): Uint8Array | null {
  if (x.length < 1 || x.length > 33) return null;
  if ((x[0]! & 0x80) !== 0) return null; // negative
  if (x[0] === 0 && x.length > 1 && x[1]! < 0x80) return null; // non-minimal
  let v = x;
  if (v[0] === 0 && v.length > 1) v = v.subarray(1);
  if (v.length > 32) return null;
  const out = new Uint8Array(32);
  out.set(v, 32 - v.length);
  let zero = true;
  for (const b of out) if (b !== 0) zero = false;
  if (zero) return null;
  for (let i = 0; i < 32; i++) {
    if (out[i]! < P256_N[i]!) return out;
    if (out[i]! > P256_N[i]!) return null;
  }
  return null; // equal to n
}

/**
 * Parses a DER ECDSA-Sig-Value with exactly the grammar of FORMAT §3 and returns the
 * 64-byte compact r || s, or null when the encoding deviates in any way.
 */
export function parseDerSignature(der: Uint8Array): Uint8Array | null {
  if (!(der instanceof Uint8Array) || der.length < 8 || der.length > 72) return null;
  if (der[0] !== 0x30) return null;
  const L = der[1]!;
  if (L >= 0x80 || der.length !== L + 2) return null;
  if (der[2] !== 0x02) return null;
  const lr = der[3]!;
  if (lr < 1 || lr > 33) return null;
  if (6 + lr > der.length) return null;
  if (der[4 + lr] !== 0x02) return null;
  const ls = der[5 + lr]!;
  if (ls < 1 || ls > 33) return null;
  if (6 + lr + ls !== der.length) return null; // nothing after s; implies L = Lr + Ls + 4
  const r = scalar(der.subarray(4, 4 + lr));
  const s = scalar(der.subarray(6 + lr, 6 + lr + ls));
  if (r === null || s === null) return null;
  return concatBytes(r, s);
}

function derInt(x: Uint8Array): Uint8Array {
  let i = 0;
  while (i < x.length - 1 && x[i] === 0) i++;
  let v = x.subarray(i);
  if ((v[0]! & 0x80) !== 0) v = concatBytes(Uint8Array.of(0), v);
  return concatBytes(Uint8Array.of(0x02, v.length), v);
}

/** Encodes a 64-byte compact r || s signature as minimal DER (for signer tooling). */
export function encodeDerSignature(compact: Uint8Array): Uint8Array {
  if (compact.length !== 64) throw new Error('compact signature must be 64 bytes');
  const body = concatBytes(derInt(compact.subarray(0, 32)), derInt(compact.subarray(32)));
  return concatBytes(Uint8Array.of(0x30, body.length), body);
}

/** True if `point` is a 65-byte uncompressed SEC1 P-256 point on the curve (not the identity). */
export function isValidPoint(point: Uint8Array): boolean {
  if (!(point instanceof Uint8Array) || point.length !== 65 || point[0] !== 0x04) return false;
  try {
    const P = p256.Point.fromBytes(point);
    P.assertValidity();
    return !P.is0();
  } catch {
    return false;
  }
}

/**
 * Verifies a compact r || s signature by `point` over a 32-byte digest used directly as the
 * message hash (no second hashing). High-S signatures are accepted.
 */
export function verifyDigest(compact: Uint8Array, digest: Uint8Array, point: Uint8Array): boolean {
  try {
    if (compact.length !== 64 || digest.length !== 32 || point.length !== 65) return false;
    return p256.verify(compact, digest, point, { prehash: false, lowS: false, format: 'compact' });
  } catch {
    return false;
  }
}

/** Verifies a DER signature (FORMAT §3 grammar) by `point` over `digest`. */
export function verifyDerOverDigest(der: Uint8Array, digest: Uint8Array, point: Uint8Array): boolean {
  const compact = parseDerSignature(der);
  return compact !== null && verifyDigest(compact, digest, point);
}

export const SPKI_PREFIX = Uint8Array.from([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]);

/** 91-byte P-256 SubjectPublicKeyInfo DER for an uncompressed point. */
export function spkiFromPoint(point: Uint8Array): Uint8Array {
  if (point.length !== 65) throw new Error('point must be 65 bytes');
  return concatBytes(SPKI_PREFIX, point);
}

/** The point inside a 91-byte P-256 SPKI, or null. */
export function pointFromSpki(spki: Uint8Array): Uint8Array | null {
  if (spki.length !== 91) return null;
  if (!bytesEqual(spki.subarray(0, SPKI_PREFIX.length), SPKI_PREFIX)) return null;
  return spki.slice(SPKI_PREFIX.length);
}

/** Checkpoint key hint of a log key: first 4 bytes of SHA-256(SPKI DER). */
export function logKeyHint(point: Uint8Array): Uint8Array {
  return sha256(spkiFromPoint(point)).slice(0, 4);
}
