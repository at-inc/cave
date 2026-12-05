// Key objects (FORMAT §3) and the DEV ONLY software keys.
//
// Dev keys are PUBLIC TEST KEYS: the secret of label L is SHA-256("shipside-dev/" + L), so anyone
// can recompute it. They exist so the whole chain runs offline in tests and in the dev e2e. A dev
// root lists only such keys (x-shipside-hardware "dev"); production roots never contain them, so a
// dev signature can never count for a production release. Documented labels:
//   signer-1, signer-2, signer-3   dev signers (root, targets and product roles)
//   log                            the dev log's checkpoint key (origin "shipside-dev-log - 0")
//   builder                        a dev dsse-key builder

import { p256 } from '@noble/curves/nist.js';
import {
  b64Encode,
  hexDecode,
  hexEncode,
  isValidPoint,
  keyId,
  logKeyHint,
  pemFromSpki,
  sha256,
  spkiFromPoint,
  type JsonObject,
} from '@shipside/verify';
import { die, utf8 } from './util.js';

export const DEV_LABEL_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
export const DEV_LOG_ORIGIN = 'shipside-dev-log - 0';

export type KeyObject = {
  keytype: 'ecdsa';
  keyval: { public: string };
  scheme: 'ecdsa-sha2-nistp256';
  'x-shipside-hardware'?: 'yubikey-piv' | 'secure-enclave' | 'dev';
};

export function keyObject(point: Uint8Array, hardware?: KeyObject['x-shipside-hardware']): KeyObject {
  if (!isValidPoint(point)) die('not a P-256 point');
  const k: KeyObject = { keytype: 'ecdsa', keyval: { public: hexEncode(point) }, scheme: 'ecdsa-sha2-nistp256' };
  if (hardware !== undefined) k['x-shipside-hardware'] = hardware;
  return k;
}

export function keyIdOf(k: KeyObject | JsonObject): string {
  return keyId(k as unknown as JsonObject);
}

export function pointOf(k: KeyObject | JsonObject): Uint8Array {
  const kv = (k as KeyObject).keyval;
  const p = kv && typeof kv.public === 'string' ? hexDecode(kv.public) : new Uint8Array();
  if (!isValidPoint(p)) die('key object has no valid P-256 point');
  return p;
}

/** PEM SPKI of a point, as Rekor wants it. */
export function pemOf(point: Uint8Array): string {
  return pemFromSpki(spkiFromPoint(point));
}

/** The dev secret of a public label. */
export function devSecret(label: string): Uint8Array {
  if (!DEV_LABEL_RE.test(label)) die(`dev key label ${JSON.stringify(label)} must match ${DEV_LABEL_RE}`);
  const s = sha256(utf8(`shipside-dev/${label}`));
  if (!p256.utils.isValidSecretKey(s)) die(`dev label ${label} does not give a valid scalar; pick another label`);
  return s;
}

export function devPoint(label: string): Uint8Array {
  return p256.getPublicKey(devSecret(label), false);
}

export function devKeyObject(label: string): KeyObject {
  return keyObject(devPoint(label), 'dev');
}

/** True if `point` is the dev key of some label in `labels`. */
export function devLabelOf(point: Uint8Array, labels: readonly string[]): string | undefined {
  const h = hexEncode(point);
  return labels.find((l) => hexEncode(devPoint(l)) === h);
}

/** DER ECDSA signature over a 32-byte digest (the digest is the message hash, no re-hashing). */
export function signDigest(secret: Uint8Array, digest: Uint8Array): Uint8Array {
  if (digest.length !== 32) die('digest must be 32 bytes');
  return p256.sign(digest, secret, { prehash: false, lowS: false, format: 'der' });
}

export function signDigestB64(secret: Uint8Array, digest: Uint8Array): string {
  return b64Encode(signDigest(secret, digest));
}

/** Signs a checkpoint note text with a log key: returns the C2SP signature line. */
export function signNoteLine(secret: Uint8Array, name: string, textBytes: Uint8Array): string {
  if (!/^[\x21-\x7e]+$/.test(name)) die('note key name must be printable ASCII without spaces');
  const point = p256.getPublicKey(secret, false);
  const sig = signDigest(secret, sha256(textBytes));
  const blob = new Uint8Array(4 + sig.length);
  blob.set(logKeyHint(point), 0);
  blob.set(sig, 4);
  return `— ${name} ${b64Encode(blob)}\n`;
}
