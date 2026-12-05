// RFC 9162 Merkle tree hashing and inclusion proofs (FORMAT.md §4.2).

import { bytesEqual, concatBytes } from './encoding.js';
import { sha256 } from './crypto.js';

export const MAX_PROOF_HASHES = 64;

/** Leaf hash: SHA-256(0x00 || body bytes). */
export function leafHash(body: Uint8Array): Uint8Array {
  return sha256(concatBytes(Uint8Array.of(0), body));
}

/** Node hash: SHA-256(0x01 || left || right). */
export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concatBytes(Uint8Array.of(1), left, right));
}

/**
 * RFC 9162 §2.1.3.2 inclusion proof check. Indices are safe integers (no 32-bit shifts).
 */
export function verifyInclusion(
  leafIndex: number,
  treeSize: number,
  leaf: Uint8Array,
  hashes: readonly Uint8Array[],
  rootHash: Uint8Array,
): boolean {
  if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(treeSize) || leafIndex < 0) return false;
  if (hashes.length > MAX_PROOF_HASHES) return false;
  if (leafIndex >= treeSize) return false;
  const half = (x: number): number => Math.floor(x / 2);
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = leaf;
  for (const p of hashes) {
    if (p.length !== 32) return false;
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = half(fn);
          sn = half(sn);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && bytesEqual(r, rootHash);
}
