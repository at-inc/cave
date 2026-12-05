// Holder rules for a new root (FORMAT.md §7.3 step 2.5, code E_HOLDERS).

import { fail } from './errors.js';
import { b64DecodeOrNull, hexEncode } from './encoding.js';
import { parseDerSignature, verifyDigest } from './crypto.js';
import type { Root, SignatureEntry } from './schema.js';

export type HolderRule =
  | 'registry-dropped'
  | 'proof-of-possession'
  | 'first-registry'
  | 'no-moves'
  | 'no-renames'
  | 'root-only-removed'
  | 'consent'
  | 'history';
export type HolderRulesResult = { ok: true } | { ok: false; rule: HolderRule; detail: string };

/** What §7.3 step 2.5 "History" remembers over every root walked so far. */
export type HolderHistory = {
  /** Point (hex) to the one holder id it was ever under. */
  byPoint: Map<string, string>;
  /** Holder ids that existed in a walked root and were removed later; they never reappear. */
  removedIds: Set<string>;
};

/** Starts a history from the trusted root (empty when it has no registry). */
export function newHolderHistory(root: Root): HolderHistory {
  return { byPoint: new Map(root.holders === null ? [] : root.holders.byPoint), removedIds: new Set() };
}

/**
 * Points (hex) by which some signature on the envelope is valid: the signature names a key id
 * of that point in `R.keys` or `P.keys` and verifies over `digest`.
 */
export function validSignerPoints(
  signatures: readonly SignatureEntry[],
  R: Root,
  P: Root,
  digest: Uint8Array,
): Set<string> {
  const out = new Set<string>();
  for (const s of signatures) {
    const der = b64DecodeOrNull(s.sig);
    const compact = der === null ? null : parseDerSignature(der);
    if (compact === null) continue;
    for (const key of [R.keys.get(s.keyid), P.keys.get(s.keyid)]) {
      if (key === undefined) continue;
      const ph = hexEncode(key.public);
      if (!out.has(ph) && verifyDigest(compact, digest, key.public)) out.add(ph);
    }
  }
  return out;
}

/**
 * Checks the holder rules of §7.3 step 2.5 for new root `P` signed by `signatures` over
 * `digest`, given the current root `R`. Once `R` has a registry `P` must have one (B.19);
 * otherwise the rules apply only when `P` has a registry. With `history` (from
 * newHolderHistory, carried along the chain) a point must stay under one holder id across every
 * walked root; on success the history is extended with `P`'s registry. Does not throw.
 */
export function checkHolderRules(
  R: Root,
  P: Root,
  signatures: readonly SignatureEntry[],
  digest: Uint8Array,
  history?: HolderHistory,
): HolderRulesResult {
  if (P.holders === null) {
    if (R.holders !== null) return { ok: false, rule: 'registry-dropped', detail: 'new root drops the holder registry' };
    return { ok: true };
  }
  const valid = validSignerPoints(signatures, R, P, digest);
  const rPoints = new Set([...R.keys.values()].map((k) => hexEncode(k.public)));
  const pPoints = new Set([...P.keys.values()].map((k) => hexEncode(k.public)));
  const bad = (rule: HolderRule, detail: string): HolderRulesResult => ({ ok: false, rule, detail });

  // Proof of possession.
  for (const ph of pPoints) {
    if (!rPoints.has(ph) && !valid.has(ph)) return bad('proof-of-possession', `new key ${ph} did not sign`);
  }

  if (R.holders === null) {
    // First root with holders: a naming of the existing signers that must not change who they
    // are. Every legacy point stays, no holder holds two legacy points, and every legacy point
    // signs (its consent to the holder it is named under). Recovery does not apply.
    for (const ph of rPoints) {
      if (!pPoints.has(ph)) return bad('first-registry', `legacy key ${ph} dropped by the first registry`);
      if (!valid.has(ph)) return bad('first-registry', `legacy key ${ph} did not sign the first registry`);
    }
    for (const H of P.holders.holders.values()) {
      if (H.points.filter((ph) => rPoints.has(ph)).length > 1) {
        return bad('first-registry', `holder ${H.id} groups two legacy keys`);
      }
    }
  } else {
    const RH = R.holders;
    // No moves.
    for (const ph of pPoints) {
      if (rPoints.has(ph) && RH.byPoint.get(ph) !== P.holders.byPoint.get(ph)) {
        return bad('no-moves', `key ${ph} moved to another holder`);
      }
    }
    // No renames: removing a holder and adding another in the same version.
    const removed = [...RH.holders.keys()].some((id) => !P.holders!.holders.has(id));
    const added = [...P.holders.holders.keys()].some((id) => !RH.holders.has(id));
    if (removed && added) return bad('no-renames', 'a holder is removed and another added in one version');
    // B.20: a rootOnly holder stays rootOnly.
    for (const H of RH.holders.values()) {
      const next = P.holders.holders.get(H.id);
      if (H.rootOnly && next !== undefined && !next.rootOnly) {
        return bad('root-only-removed', `holder ${H.id} lost its rootOnly flag`);
      }
    }
    // Holder consent, or a fresh recovery marker with disjoint key sets. Consent may come from
    // any point of the holder in R, including one that P removes.
    for (const H of P.holders.holders.values()) {
      const old = RH.holders.get(H.id);
      if (old === undefined) continue;
      if (!H.points.some((ph) => !old.points.includes(ph))) continue; // only lost keys, or unchanged
      const consent = old.points.some((ph) => valid.has(ph));
      const recovery = H.recovery && !old.recovery && !H.points.some((ph) => old.points.includes(ph));
      if (!consent && !recovery) return bad('consent', `holder ${H.id} changed keys without consent or a fresh recovery`);
    }
  }

  // History over the walked roots: a point is only ever under one holder id, and a holder id
  // once removed never reappears.
  if (history !== undefined) {
    for (const [ph, hid] of P.holders.byPoint) {
      const prev = history.byPoint.get(ph);
      if (prev !== undefined && prev !== hid) return bad('history', `key ${ph} was under holder ${prev} earlier`);
    }
    for (const hid of P.holders.holders.keys()) {
      if (history.removedIds.has(hid)) return bad('history', `holder ${hid} was removed earlier and reappears`);
    }
    for (const [ph, hid] of P.holders.byPoint) history.byPoint.set(ph, hid);
    if (R.holders !== null) {
      for (const hid of R.holders.holders.keys()) if (!P.holders.holders.has(hid)) history.removedIds.add(hid);
    }
  }
  return { ok: true };
}

/** Throwing form used by verifyBundle. */
export function assertHolderRules(
  R: Root,
  P: Root,
  signatures: readonly SignatureEntry[],
  digest: Uint8Array,
  history: HolderHistory,
): void {
  const r = checkHolderRules(R, P, signatures, digest, history);
  if (!r.ok) fail('E_HOLDERS', r.detail);
}
