// Holders (FORMAT §3.1, §7.3 step 2.5; DESIGN D16): a holder is one person with one or two keys,
// and thresholds count distinct holders. These helpers work on parsed root/targets payload values
// (plain objects) for the tooling: writing registries, counting, and saying which signatures a
// root change still needs. Verifiers do their own checks; nothing here is trusted by them.

import { b64DecodeOrNull, hexEncode, keyId, verifyDerOverDigest, type JsonObject } from '@shipside/verify';
import { pointOf } from './keys.js';

export type HolderEntry = { keys: string[]; rootOnly?: boolean; recovery?: boolean; [k: string]: unknown };
export type Registry = Record<string, HolderEntry>;

export const registryOf = (root: any): Registry | undefined => {
  const h = root?.['x-shipside']?.holders;
  return h && typeof h === 'object' ? (h as Registry) : undefined;
};

/** point hex -> holder id. Without a registry every point is its own holder ("point:<hex>"). */
export function holderMap(root: any): Map<string, string> {
  const out = new Map<string, string>();
  const reg = registryOf(root);
  const keys: Record<string, any> = root?.keys ?? {};
  if (!reg) {
    for (const k of Object.values(keys)) {
      const p = hexEncode(pointOf(k));
      out.set(p, `point:${p}`);
    }
    return out;
  }
  for (const [id, h] of Object.entries(reg)) for (const kid of h.keys ?? []) if (keys[kid]) out.set(hexEncode(pointOf(keys[kid])), id);
  return out;
}

/** Points of a holder in a root (empty when unknown). */
export function holderPoints(root: any, holder: string): Set<string> {
  const out = new Set<string>();
  const hm = holderMap(root);
  for (const [p, h] of hm) if (h === holder) out.add(p);
  return out;
}

/** FORMAT §3.1 registry checks, for what the tools write. Returns the first problem. */
export function registryProblem(root: any): string | undefined {
  const reg = registryOf(root);
  if (!reg) return 'no x-shipside.holders (signer tools always write it)';
  const keys: Record<string, any> = root.keys ?? {};
  const seenPoint = new Map<string, string>();
  const listed = new Set<string>();
  for (const [id, h] of Object.entries(reg)) {
    if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(id)) return `holder id ${JSON.stringify(id)} is not an id`;
    if (!Array.isArray(h?.keys) || h.keys.length < 1 || h.keys.length > 2) return `holder ${id} must have 1 or 2 keys`;
    const pts = new Set<string>();
    for (const kid of h.keys) {
      if (!keys[kid]) return `holder ${id} lists key ${kid.slice(0, 16)}... that is not in keys`;
      const p = hexEncode(pointOf(keys[kid]));
      const other = seenPoint.get(p);
      if (other !== undefined && other !== id) return `a key is under two holders (${other}, ${id})`;
      seenPoint.set(p, id);
      pts.add(p);
      listed.add(kid);
    }
    if (pts.size > 2) return `holder ${id} has more than 2 keys`;
  }
  for (const kid of Object.keys(keys)) if (!listed.has(kid)) return `key ${kid.slice(0, 16)}... is under no holder`;
  const rootOnly = new Set(Object.entries(reg).filter(([, h]) => h.rootOnly === true).flatMap(([, h]) => h.keys));
  for (const kid of root.roles?.targets?.keyids ?? []) if (rootOnly.has(kid)) return 'a rootOnly holder key is in roles.targets';
  return undefined;
}

/** Holders and points of a role with a valid signature over `digest`. Holders resolve by point. */
export function signedHolders(
  sigs: { keyid: string; sig: string }[],
  roleKeyids: string[],
  keys: Record<string, any>,
  digest: Uint8Array,
  hm: Map<string, string>,
): { holders: Set<string>; points: Set<string> } {
  const holders = new Set<string>();
  const points = new Set<string>();
  for (const kid of roleKeyids) {
    const k = keys[kid];
    if (!k) continue;
    const p = hexEncode(pointOf(k));
    if (points.has(p)) continue;
    for (const s of sigs) {
      if (s.keyid !== kid) continue;
      const der = b64DecodeOrNull(s.sig);
      if (der && verifyDerOverDigest(der, digest, pointOf(k))) {
        points.add(p);
        holders.add(hm.get(p) ?? `point:${p}`);
        break;
      }
    }
  }
  return { holders, points };
}

/** Points with a valid signature on the envelope, through key ids of R or P (FORMAT §7.3 step 2.5). */
function validBy(sigs: { keyid: string; sig: string }[], digest: Uint8Array, R: any, P: any): Set<string> {
  const out = new Set<string>();
  const all: Record<string, any> = { ...(R?.keys ?? {}), ...(P?.keys ?? {}) };
  for (const s of sigs) {
    const k = all[s.keyid];
    const der = b64DecodeOrNull(s.sig);
    if (k && der && verifyDerOverDigest(der, digest, pointOf(k))) out.add(hexEncode(pointOf(k)));
  }
  return out;
}

export type HolderChange = { holder: string; added: string[]; removed: string[]; recovery: boolean; rootOnly: boolean; newHolder: boolean; gone: boolean };

/** Per holder: keys (key ids) added and removed from R to P, and markers. */
export function holderChanges(R: any, P: any): HolderChange[] {
  const out: HolderChange[] = [];
  const rr = registryOf(R) ?? {};
  const pr = registryOf(P) ?? {};
  const idsOf = (root: any, h: string) => new Set([...holderPoints(root, h)].map((p) => keyId(keyObjFor(root, p) as unknown as JsonObject)));
  for (const h of new Set([...Object.keys(rr), ...Object.keys(pr)])) {
    const before = rr[h] ? idsOf(R, h) : new Set<string>();
    const after = pr[h] ? idsOf(P, h) : new Set<string>();
    const added = [...after].filter((x) => !before.has(x));
    const removed = [...before].filter((x) => !after.has(x));
    const recovery = pr[h]?.recovery === true;
    if (added.length || removed.length || recovery || (pr[h]?.rootOnly === true) !== (rr[h]?.rootOnly === true)) {
      out.push({ holder: h, added, removed, recovery, rootOnly: pr[h]?.rootOnly === true, newHolder: !rr[h] && !!pr[h], gone: !!rr[h] && !pr[h] });
    }
  }
  return out;
}

function keyObjFor(root: any, pointHex: string): any {
  for (const k of Object.values(root.keys ?? {})) if (hexEncode(pointOf(k as any)) === pointHex) return k;
  return undefined;
}

/**
 * FORMAT §7.3 step 2.5 for a new root P over the previous root R (R may be undefined for root 1):
 * `needed` lists signatures still missing (proof of possession, holder consent), `problems` lists
 * violations no signature can fix (a key moved between holders, a recovery that keeps old keys).
 */
/**
 * Point -> holder over a sequence of roots (oldest first), and the points seen under two holders.
 * Without a registry every point is its own (virtual) holder and is not recorded.
 */
export function holderHistory(roots: any[]): { byPoint: Map<string, string>; conflicts: string[]; ids: Set<string>; reused: string[]; removedIds: Set<string> } {
  const byPoint = new Map<string, string>();
  const conflicts: string[] = [];
  // Holder ids ever used, and ids that come back after being removed (another person, same name).
  const ids = new Set<string>();
  const reused: string[] = [];
  const removedIds = new Set<string>();
  let prev = new Set<string>();
  for (const r of roots) {
    if (!registryOf(r)) continue;
    const cur = new Set(Object.keys(registryOf(r)!));
    for (const h of prev) if (!cur.has(h)) removedIds.add(h);
    for (const h of cur) if (!prev.has(h) && ids.has(h)) reused.push(`root ${r.version}: holder id ${h} reused after it was removed`);
    for (const h of cur) ids.add(h);
    prev = cur;
    for (const [p, h] of holderMap(r)) {
      const was = byPoint.get(p);
      if (was !== undefined && was !== h) conflicts.push(`root ${r.version}: a key that was under holder ${was} is now under ${h}`);
      if (was === undefined) byPoint.set(p, h);
    }
  }
  return { byPoint, conflicts, ids, reused, removedIds };
}

export function holderRules(
  R: any,
  P: any,
  sigs: { keyid: string; sig: string }[],
  digest: Uint8Array,
  history?: Map<string, string>,
  usedIds?: Set<string>,
): { needed: string[]; problems: string[] } {
  const needed: string[] = [];
  const problems: string[] = [];
  // Root 1 is pinned from the ceremony record; the rules apply to each root after it.
  if (R && registryOf(R) && !registryOf(P)) return { needed, problems: ['the new root drops the holder registry (FORMAT B.18)'] };
  if (!registryOf(P) || !R) return { needed, problems };
  for (const [h, entry] of Object.entries(registryOf(R) ?? {})) {
    const now = registryOf(P)![h];
    if (entry.rootOnly === true && now && now.rootOnly !== true) problems.push(`holder ${h} is root-only in root ${R.version} and may not stop being root-only (FORMAT B.20)`);
  }
  const valid = validBy(sigs, digest, R, P);
  const rPoints = new Set(Object.values(R?.keys ?? {}).map((k) => hexEncode(pointOf(k as any))));
  const kidOf = (root: any, p: string) => keyId(keyObjFor(root, p) as unknown as JsonObject);
  // Proof of possession: every new point signs the root that adds it.
  for (const [kid, k] of Object.entries(P.keys ?? {})) {
    const p = hexEncode(pointOf(k as any));
    if (!rPoints.has(p) && !valid.has(p)) needed.push(`proof of possession: a signature by the new key ${kid} itself`);
  }
  // A holder id that appeared in an earlier root and was removed is never given to anyone again.
  if (usedIds) for (const h of Object.keys(registryOf(P)!)) if (!registryOf(R)?.[h] && usedIds.has(h)) problems.push(`holder id ${h} was used in an earlier root and removed: holder ids are never reused`);
  // History: a key is only ever under one holder id, over every root (FORMAT §7.3 step 2.5).
  if (history) for (const [p, h] of holderMap(P)) if (history.has(p) && history.get(p) !== h) problems.push(`a key that was under holder ${history.get(p)} would be under ${h} (keys never move between holders)`);
  if (!registryOf(R)) {
    // The first registry names the existing signers and must not change who they are: every
    // legacy key stays, each under its own holder, and every legacy key signs; new keys prove
    // possession; recovery does not apply.
    const pm = holderMap(P);
    for (const p of rPoints) {
      if (!pm.has(p)) problems.push(`the first registry drops legacy key ${kidOf(R, p)}`);
      else if (!valid.has(p)) needed.push(`consent of holder ${pm.get(p)}: legacy key ${kidOf(R, p)} must sign (the first registry names every existing signer)`);
    }
    for (const h of Object.keys(registryOf(P)!)) {
      const inR = [...holderPoints(P, h)].filter((p) => rPoints.has(p));
      if (inR.length > 1) problems.push(`holder ${h} would hold two legacy keys (${inR.map((p) => kidOf(R, p).slice(0, 16)).join(', ')}): legacy keys are separate signers`);
    }
    return { needed: [...new Set(needed)], problems };
  }
  const rm = holderMap(R);
  const pm = holderMap(P);
  // No moves.
  for (const [p, h] of pm) if (rm.has(p) && rm.get(p) !== h) problems.push(`a key moves from holder ${rm.get(p)} to ${h}`);
  // No renames: removing a holder and adding another in the same root.
  const removed = Object.keys(registryOf(R)!).filter((h) => !registryOf(P)![h]);
  const added = Object.keys(registryOf(P)!).filter((h) => !registryOf(R)![h]);
  if (removed.length && added.length) problems.push(`root ${P.version} removes holder ${removed.join(', ')} and adds ${added.join(', ')}: adding and removing a person take separate root versions`);
  // Holder consent (or a fresh recovery).
  for (const [h, entry] of Object.entries(registryOf(P)!)) {
    if (!registryOf(R)![h]) continue;
    const before = holderPoints(R, h);
    const after = holderPoints(P, h);
    if (![...after].some((p) => !before.has(p))) continue; // only loses keys: no consent needed
    if ([...before].some((p) => valid.has(p))) continue;
    if (entry.recovery === true && registryOf(R)![h]!.recovery !== true) {
      if ([...after].some((p) => before.has(p))) problems.push(`holder ${h} is marked recovery but keeps an old key`);
      continue;
    }
    const ids = [...before].map((p) => kidOf(R, p));
    const why = entry.recovery === true ? ' (its recovery marker was already used in the previous root)' : '';
    needed.push(`consent of holder ${h}: a signature by one of its current keys (${ids.join(', ')})${why}`);
  }
  return { needed: [...new Set(needed)], problems };
}
