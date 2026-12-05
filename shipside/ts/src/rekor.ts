// Rekor entry and proof checks (FORMAT.md §4.1, §7.5).

import { fail } from './errors.js';
import { b64DecodeOrNull, b64Encode, bytesEqual, bytesToBinary, hexEncode } from './encoding.js';
import { getMember, isJsonObject, parseShipsideJson, type JsonObject, type JsonValue } from './json.js';
import { pointFromSpki, verifyDerOverDigest } from './crypto.js';
import { leafHash, verifyInclusion } from './merkle.js';
import { verifyCheckpoint, type TrustedLog } from './checkpoint.js';
import { parseRekorProof } from './schema.js';

const PEM_BEGIN = '-----BEGIN PUBLIC KEY-----\n';
const PEM_END = '\n-----END PUBLIC KEY-----';

/** The P-256 point of a PEM SPKI document in the exact §4.1 layout, or null. */
export function pointFromPem(pem: Uint8Array): Uint8Array | null {
  let s = bytesToBinary(pem);
  if (!s.startsWith(PEM_BEGIN)) return null;
  if (s.endsWith(PEM_END + '\n')) s = s.slice(0, -1);
  if (!s.endsWith(PEM_END)) return null;
  if (s.length < PEM_BEGIN.length + PEM_END.length) return null;
  const middle = s.slice(PEM_BEGIN.length, s.length - PEM_END.length);
  const lines = middle.split('\n');
  if (lines.some((l) => l.length === 0)) return null;
  const der = b64DecodeOrNull(lines.join(''));
  if (der === null) return null;
  return pointFromSpki(der);
}

/** Formats a P-256 SPKI as PEM with 64-character lines and a final newline (for tooling). */
export function pemFromSpki(spki: Uint8Array): string {
  const all = b64Encode(spki);
  const lines: string[] = [];
  for (let i = 0; i < all.length; i += 64) lines.push(all.slice(i, i + 64));
  return PEM_BEGIN + lines.join('\n') + PEM_END + '\n';
}

function path(o: JsonValue | undefined, ...keys: string[]): JsonValue | undefined {
  let cur: JsonValue | undefined = o;
  for (const k of keys) {
    if (!isJsonObject(cur)) return undefined;
    cur = getMember(cur, k);
  }
  return cur;
}

/** True if `body` is Shipside JSON for a hashedrekord v0.0.1 entry recording `digest`. */
export function isEntryFor(entry: JsonObject, digest: Uint8Array): boolean {
  return (
    getMember(entry, 'kind') === 'hashedrekord' &&
    getMember(entry, 'apiVersion') === '0.0.1' &&
    path(entry, 'spec', 'data', 'hash', 'algorithm') === 'sha256' &&
    path(entry, 'spec', 'data', 'hash', 'value') === hexEncode(digest)
  );
}

/** The key the entry is under, if it carries a valid signature by it over `digest`. */
export function entrySigner(entry: JsonObject, digest: Uint8Array): Uint8Array | null {
  const content = path(entry, 'spec', 'signature', 'content');
  const pk = path(entry, 'spec', 'signature', 'publicKey', 'content');
  if (typeof content !== 'string' || typeof pk !== 'string') return null;
  const der = b64DecodeOrNull(content);
  const pem = b64DecodeOrNull(pk);
  if (der === null || pem === null) return null;
  const point = pointFromPem(pem);
  if (point === null) return null;
  return verifyDerOverDigest(der, digest, point) ? point : null;
}

/** §7.5: checks an envelope's `rekor` object. Throws the step's error code. */
export function checkRekor(
  rekor: JsonObject,
  digest: Uint8Array,
  countedKeys: readonly Uint8Array[],
  logs: readonly TrustedLog[],
): void {
  const proof = parseRekorProof(rekor);
  let entry: JsonObject;
  try {
    entry = parseShipsideJson(proof.body);
  } catch {
    return fail('E_REKOR_ENTRY', 'body is not Shipside JSON');
  }
  if (!isEntryFor(entry, digest)) fail('E_REKOR_ENTRY', 'entry is not for this digest');
  const signer = entrySigner(entry, digest);
  if (signer === null || !countedKeys.some((k) => bytesEqual(k, signer))) {
    fail('E_REKOR_SIGNER', 'entry is not under a counted key');
  }
  if (!verifyInclusion(proof.leafIndex, proof.treeSize, leafHash(proof.body), proof.hashes, proof.rootHash)) {
    fail('E_REKOR_INCLUSION');
  }
  if (!verifyCheckpoint(proof.checkpoint, logs, proof.treeSize, proof.rootHash)) fail('E_REKOR_CHECKPOINT');
}
