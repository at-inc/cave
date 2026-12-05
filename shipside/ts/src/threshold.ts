// Threshold counting by distinct holders (FORMAT.md §3, §3.1; DESIGN.md D7).

import { b64DecodeOrNull, hexEncode } from './encoding.js';
import { parseDerSignature, verifyDigest } from './crypto.js';
import type { HolderRegistry, KeyMap, SignatureEntry } from './schema.js';

export type ThresholdResult = {
  /** Number of distinct holders of the signed role keys (the value compared with the threshold). */
  count: number;
  /** The counted keys (§3): every signed role key, as distinct 65-byte points. */
  points: Uint8Array[];
  /** Role key ids that signed (at least one signature naming the id verifies). */
  signedKeyids: string[];
  /** Distinct holders counted: holder ids with a registry, point hex without one. */
  holders: string[];
};

/**
 * Counts the role's signed keys by holder. A role key (an id in `keyids`, resolved in `keys`)
 * signed when some signature names that id and verifies over `digest`. With a registry the
 * holder of a key is the holder its point is listed under (a point without a holder counts for
 * nobody); without one (`holders` null or omitted) every point is its own holder. Signatures
 * that are not valid base64 or DER, name another key, or do not verify contribute nothing.
 */
export function countThreshold(
  signatures: readonly SignatureEntry[],
  keyids: readonly string[],
  keys: KeyMap,
  digest: Uint8Array,
  holders?: HolderRegistry | null,
): ThresholdResult {
  const decoded = signatures.map((s) => {
    const der = b64DecodeOrNull(s.sig);
    return { keyid: s.keyid, compact: der === null ? null : parseDerSignature(der) };
  });
  const seenPoints = new Set<string>();
  const points: Uint8Array[] = [];
  const signedKeyids: string[] = [];
  const counted = new Set<string>();
  for (const kid of keyids) {
    const key = keys.get(kid);
    if (key === undefined) continue;
    const ok = decoded.some((d) => d.keyid === kid && d.compact !== null && verifyDigest(d.compact, digest, key.public));
    if (!ok) continue;
    signedKeyids.push(kid);
    const ph = hexEncode(key.public);
    if (!seenPoints.has(ph)) {
      seenPoints.add(ph);
      points.push(key.public);
    }
    const holder = holders ? holders.byPoint.get(ph) : ph;
    if (holder !== undefined) counted.add(holder);
  }
  return { count: counted.size, points, signedKeyids, holders: [...counted] };
}
