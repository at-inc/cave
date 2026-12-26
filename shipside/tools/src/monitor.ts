// `shipside monitor`: the transparency monitor (FORMAT §9, DESIGN D4).
//
// It pins the root (--trusted-root or SHIPSIDE_TRUSTED_ROOT; never the ledger's), walks the chain
// of root and targets envelopes stored at their own §9 paths in tagged commits, and watches every
// key that appears in a verified root or targets version (root, targets and every delegated role).
// A log entry under a watched key is explained exactly when its digest is the signing digest of an
// envelope that (a) is stored at its own path (trust/<kind>/<version>.json or
// releases/<p>/<c>/<n>/bundle.json, never in `attachments`) in a commit a shipside/* tag points at,
// and (b) verifies under the chain (root/targets: thresholds; a release bundle: FORMAT §7.3 from
// the pinned root with expiry ignored, using only roots and targets that are themselves explained).
// Findings: unexplained entries, entries from a log no verified root lists, tags whose envelope
// is missing or does not verify, conflicting versions, and release forks (a release whose
// predecessors miss the previous published release of its product and channel). Exit 1 on any.
//
// Meant to run in an account the release operators do not control (see monitor.yml).
//
//   shipside monitor --ledger DIR --trusted-root FILE [--rekor-url URL...] [--devlog DIR...] [--out F.md] [--json F]

import { spawnSync } from 'node:child_process';
import {
  b64Decode,
  b64DecodeOrNull,
  checkHolderRules,
  newHolderHistory,
  countThreshold,
  entrySigner,
  hexEncode,
  parseCanonicalPayload,
  parseRoot,
  parseShipsideJson,
  parseTargets,
  RELEASE_PAYLOAD_TYPE,
  sha256,
  signingDigest,
  spkiFromPoint,
  TUF_PAYLOAD_TYPE,
  verifyBundle,
  type Root,
  type Targets,
} from '@shipside/verify';
import { trustedRootBytes } from './assemble.js';
import { DevLog } from './devlog.js';
import { codeOf, delegationProblem, metadataChannel, readShipside } from './ledger.js';
import { holderChanges, holderHistory } from './holders.js';
import { devPoint, DEV_LOG_ORIGIN } from './keys.js';
import { RekorClient } from './rekor.js';
import { die, need, note, opts, str, text, ToolError, writeFile } from './util.js';

export type Finding = { kind: string; detail: string; log?: string; logIndex?: number; uuid?: string; digest?: string; key?: string };

function gitBytes(dir: string, args: string[]): Buffer | undefined {
  const r = spawnSync('git', ['-C', dir, ...args], { maxBuffer: 256 << 20 });
  return r.status === 0 ? (r.stdout as Buffer) : undefined;
}
function git(dir: string, args: string[]): string | undefined {
  return gitBytes(dir, args)?.toString('utf8');
}

const ROOT_PATH = /^trust\/root\/([1-9][0-9]{0,8})\.json$/;
const TARGETS_PATH = /^trust\/targets\/([1-9][0-9]{0,8})\.json$/;
const BUNDLE_PATH = /^releases\/([a-z0-9][a-z0-9-]{0,63})\/([a-z0-9][a-z0-9-]{0,63})\/([1-9][0-9]{0,15})\/bundle\.json$/;
const TAG_RE = /^shipside\/(?:(root|targets)\/([1-9][0-9]{0,8})|([a-z0-9][a-z0-9-]{0,63})\/([a-z0-9][a-z0-9-]{0,63})\/([1-9][0-9]{0,15}))$/;

type Opened = { payload: Uint8Array; digest: string; sigs: { keyid: string; sig: string }[]; value: unknown };

function openEnv(bytes: Uint8Array, type: string): Opened | string {
  try {
    parseShipsideJson(bytes);
    const v = JSON.parse(text(bytes));
    if (v.payloadType !== type) return 'wrong payload type';
    const payload = typeof v.payload === 'string' ? b64DecodeOrNull(v.payload) : null;
    if (!payload) return 'payload is not base64';
    const value = parseCanonicalPayload(payload);
    const sigs = Array.isArray(v.signatures) ? v.signatures.filter((s: any) => typeof s?.keyid === 'string' && typeof s?.sig === 'string') : [];
    return { payload, digest: hexEncode(signingDigest(type, payload)), sigs, value };
  } catch (e) {
    return codeOf(e);
  }
}

/** Envelopes stored at their own §9 paths in tagged commits. */
type Stored = { path: string; commit: string; commits: string[]; tags: string[]; bytes: Uint8Array };

export type LedgerView = {
  /** path -> distinct contents found in tagged commits */
  stored: Map<string, Stored[]>;
  /** tag -> commit, and the path its name points at */
  tags: { tag: string; commit: string; path?: string }[];
};

/** Reads every shipside/* tag of a git ledger (DIR may be a subdirectory of the repository). */
export function readTags(dir: string): LedgerView {
  const prefix = (git(dir, ['rev-parse', '--show-prefix']) ?? '').trim();
  const tags: LedgerView['tags'] = [];
  const stored = new Map<string, Stored[]>();
  const seenCommit = new Map<string, string[]>();
  for (const tag of (git(dir, ['tag', '-l', 'shipside/*']) ?? '').split('\n').filter(Boolean)) {
    const commit = (git(dir, ['rev-list', '-n', '1', `refs/tags/${tag}`]) ?? '').trim();
    const m = TAG_RE.exec(tag);
    const path = !m ? undefined : m[1] ? `trust/${m[1]}/${m[2]}.json` : `releases/${m[3]}/${m[4]}/${m[5]}/bundle.json`;
    tags.push({ tag, commit, ...(path ? { path } : {}) });
    if (!commit) continue;
    const list = seenCommit.get(commit) ?? [];
    list.push(tag);
    seenCommit.set(commit, list);
  }
  for (const [commit, ctags] of seenCommit) {
    const files = (git(dir, ['ls-tree', '-r', '--name-only', commit, '--', prefix || '.']) ?? '').split('\n').filter(Boolean);
    for (const f of files) {
      const rel = prefix && f.startsWith(prefix) ? f.slice(prefix.length) : f;
      if (!ROOT_PATH.test(rel) && !TARGETS_PATH.test(rel) && !BUNDLE_PATH.test(rel)) continue;
      const bytes = gitBytes(dir, ['show', `${commit}:${f}`]);
      if (!bytes) continue;
      const arr = stored.get(rel) ?? [];
      const same = arr.find((s) => Buffer.compare(Buffer.from(s.bytes), bytes) === 0);
      if (same) {
        same.tags.push(...ctags);
        same.commits.push(commit);
      } else arr.push({ path: rel, commit, commits: [commit], tags: [...ctags], bytes: new Uint8Array(bytes) });
      stored.set(rel, arr);
    }
  }
  return { stored, tags };
}

export type Chain = {
  roots: Root[];
  targets: Targets[];
  explained: Map<string, string>;
  rootDigests: Set<string>;
  targetsDigests: Set<string>;
  keys: Map<string, string>;
  findings: Finding[];
  releases: { product: string; channel: string; sequence: number; releaseId: string; predecessors: string[]; path: string }[];
  warnings: string[];
  holderNotes: string[];
};

/** Where an envelope's digest first appears in a log the monitor searched. */
export type Pos = { log: string; logIndex: number; time: number };

/** Log order: same log by index, different logs by integrated time (then log name, for determinism). */
export function before(a: Pos, b: Pos): boolean {
  if (a.log === b.log) return a.logIndex < b.logIndex;
  if (a.time !== b.time) return a.time < b.time;
  return a.log < b.log;
}

/**
 * Walks and verifies the chain from the pinned root over the envelopes stored in tagged commits.
 * With `positions` (digest -> first log position), targets and releases are ordered by the LOG, not
 * by git history (which the operator controls): the governing root of an envelope is the newest
 * verified root logged before it, and a release must use the newest root and targets logged before
 * it. Without positions (the first pass, which only gathers keys to watch), a targets version is
 * accepted under any verified root.
 */
/** Log entries per digest: where, and under which (signature-verified) key. */
export type Logged = Map<string, { pos: Pos; point: string }[]>;

/**
 * The position at which an envelope first meets a threshold: per distinct counted key its earliest
 * entry, then the k-th of those (k = threshold). An earlier entry by one key cannot move it earlier,
 * so a key that logs a signature before a rotation does not make an envelope completed afterwards
 * by a revoked key look old. Undefined when fewer than k counted keys logged a signature.
 */
export function thresholdPos(entries: { pos: Pos; point: string }[] | undefined, points: Set<string>, k: number, holderOf?: Map<string, string>): Pos | undefined {
  // Per HOLDER (thresholds count holders; without a registry each point is its own holder): its
  // earliest entry; a point with no holder under a registry counts for nobody.
  const first = new Map<string, Pos>();
  for (const e of entries ?? []) {
    if (!points.has(e.point)) continue;
    const h = holderOf ? holderOf.get(e.point) : e.point;
    if (h === undefined) continue;
    const cur = first.get(h);
    if (!cur || before(e.pos, cur)) first.set(h, e.pos);
  }
  const sorted = [...first.values()].sort((a, b) => (before(a, b) ? -1 : before(b, a) ? 1 : 0));
  return k >= 1 && sorted.length >= k ? sorted[k - 1] : undefined;
}

const rolePoints = (keyids: string[], keys: Root['keys']) => new Set(keyids.flatMap((id) => (keys.get(id) ? [hexEncode(keys.get(id)!.public)] : [])));

export function verifyChain(view: LedgerView, pinned: Uint8Array, logged?: Logged): Chain {
  const positions = logged;
  const findings: Finding[] = [];
  const explained = new Map<string, string>();
  const rootDigests = new Set<string>();
  const targetsDigests = new Set<string>();
  const keys = new Map<string, string>();
  const watch = (point: Uint8Array, label: string) => {
    const h = hexEncode(point);
    if (!keys.has(h)) keys.set(h, label);
  };
  let R: Root;
  try {
    R = parseRoot(parseCanonicalPayload(pinned));
  } catch (e) {
    return die(`the pinned root is not a valid root payload: ${codeOf(e)}`);
  }
  const roots: Root[] = [R];
  const holderNotes: string[] = [];
  /** Point -> holder over the verified chain (the verifier's own history, FORMAT §7.3 step 2.5). */
  const holderHist = newHolderHistory(R);
  /** Verified root versions: the contents' commits and the commit of their shipside/root/<v> tag. */
  const pinnedDigestHex = hexEncode(signingDigest(TUF_PAYLOAD_TYPE, pinned));
  const rootInfo: { R: Root; digest: string }[] = [{ R, digest: pinnedDigestHex }];
  /** -Infinity for the pinned root (trusted before anything else), undefined when not logged. */
  /** A root's position: its earliest entry (a newer root governs as early as possible). */
  const posOf = (digest: string): Pos | undefined => {
    let best: Pos | undefined;
    for (const e of logged?.get(digest) ?? []) if (!best || before(e.pos, best)) best = e.pos;
    return best;
  };
  for (const [id, k] of R.keys) watch(k.public, `root ${R.version} key ${id.slice(0, 16)}`);
  const pinnedDigest = hexEncode(signingDigest(TUF_PAYLOAD_TYPE, pinned));

  const byVersion = (re: RegExp) => {
    const out = new Map<number, Stored[]>();
    for (const [path, arr] of view.stored) {
      const m = re.exec(path);
      if (m) out.set(Number(m[1]), arr);
    }
    return out;
  };
  const storedRoots = byVersion(ROOT_PATH);
  const storedTargets = byVersion(TARGETS_PATH);

  // Root chain: the pinned version itself, then each next version that meets both thresholds.
  for (const [v, arr] of [...storedRoots].sort((a, b) => a[0] - b[0])) {
    if (v > R.version) continue;
    for (const s of arr) {
      const o = openEnv(s.bytes, TUF_PAYLOAD_TYPE);
      if (typeof o === 'string') continue;
      if (v === roots[0]!.version && o.digest === pinnedDigest) {
        rootDigests.add(o.digest);
        explained.set(o.digest, `${s.tags[0]}:${s.path}`);
      }
    }
  }
  for (let v = R.version + 1; storedRoots.has(v); v++) {
    const ok: { P: Root; digest: string; s: Stored; sigs: { keyid: string; sig: string }[] }[] = [];
    for (const s of storedRoots.get(v)!) {
      const o = openEnv(s.bytes, TUF_PAYLOAD_TYPE);
      if (typeof o === 'string') {
        findings.push({ kind: 'bad-envelope', detail: `${s.path} at ${s.tags.join(', ')}: ${o}` });
        continue;
      }
      let P: Root;
      try {
        P = parseRoot(o.value as never);
      } catch (e) {
        findings.push({ kind: 'bad-envelope', detail: `${s.path}: ${codeOf(e)}` });
        continue;
      }
      // Thresholds count holders (FORMAT §3.1); then the holder rules of §7.3 step 2.5.
      const old = countThreshold(o.sigs, R.roles.root.keyids, R.keys, b64Digest(o.digest), R.holders);
      const own = countThreshold(o.sigs, P.roles.root.keyids, P.keys, b64Digest(o.digest), P.holders);
      if (P.version !== v || old.count < R.roles.root.threshold || own.count < P.roles.root.threshold) {
        findings.push({ kind: 'unverified-envelope', digest: o.digest, detail: `${s.path} at ${s.tags.join(', ')} does not meet the root holder thresholds of root ${R.version} and its own` });
        continue;
      }
      // A copy of the history, so a rejected candidate does not record its registry.
      const hr = checkHolderRules(R, P, o.sigs, b64Digest(o.digest), { byPoint: new Map(holderHist.byPoint), removedIds: new Set(holderHist.removedIds) });
      if (!hr.ok) {
        findings.push({ kind: 'unverified-envelope', digest: o.digest, detail: `${s.path} at ${s.tags.join(', ')} breaks the holder rules (${hr.rule}: ${hr.detail})` });
        continue;
      }
      ok.push({ P, digest: o.digest, s, sigs: o.sigs });
    }
    if (ok.length === 0) break;
    if (ok.length > 1) findings.push({ kind: 'conflict', detail: `${ok.length} different verified envelopes for root ${v}` });
    for (const x of ok) {
      rootDigests.add(x.digest);
      explained.set(x.digest, `${x.s.tags[0]}:${x.s.path}`);
    }
    // Any change to the log list is a finding (FORMAT §9): a new log is where a hidden release goes.
    const name = (l: Root['logs'][number]) => (l.isRekorV1 ? 'rekorV1 ' : '') + JSON.stringify(l.origin);
    const logKey = (x: Root) => x.logs.map((l) => `${name(l)}|${hexEncode(l.public)}`).sort().join('\n');
    if (logKey(ok[0]!.P) !== logKey(R)) {
      findings.push({ kind: 'log-change', detail: `root ${v} changes the log list: ${ok[0]!.P.logs.map(name).join(', ')} (was ${R.logs.map(name).join(', ')})` });
    }
    // Holder changes are reported (FORMAT §8.3 item 4, §9): keys added or removed per holder,
    // recovery markers, root-only holders.
    for (const c of holderChanges(R.raw, ok[0]!.P.raw)) {
      const parts = [
        c.newHolder ? 'new holder' : '',
        c.gone ? 'holder removed' : '',
        c.added.length ? `keys added ${c.added.map((k) => k.slice(0, 16)).join(', ')}` : '',
        c.removed.length ? `keys removed ${c.removed.map((k) => k.slice(0, 16)).join(', ')}` : '',
        c.recovery ? 'RECOVERY marker (every key replaced without the holder\'s consent)' : '',
        c.rootOnly ? 'root-only' : '',
      ].filter(Boolean);
      holderNotes.push(`root ${v}: holder ${c.holder}: ${parts.join('; ')}`);
      // Every holder change a person must confirm is a finding, so it opens an issue (FORMAT §9):
      // a recovery marker, a holder added or removed, a key added to a holder.
      // In the first registry a holder made only of legacy keys just names an existing signer.
      const legacyNaming = !R.holders && c.newHolder && c.added.every((kid) => R.keys.has(kid) || [...R.keys.values()].some((k) => hexEncode(k.public) === hexEncode(ok[0]!.P.keys.get(kid)?.public ?? new Uint8Array())));
      if (!legacyNaming && (c.recovery || c.newHolder || c.gone || (c.added.length && !c.newHolder))) {
        findings.push({ kind: 'holder-change', digest: ok[0]!.digest, detail: `root ${v}: holder ${c.holder}: ${parts.join('; ')}` });
      }
    }
    if (!R.holders && ok[0]!.P.holders) findings.push({ kind: 'holder-change', digest: ok[0]!.digest, detail: `root ${v} introduces the first holder registry` });
    checkHolderRules(R, ok[0]!.P, ok[0]!.sigs, b64Digest(ok[0]!.digest), holderHist);
    R = ok[0]!.P;
    roots.push(R);
    rootInfo.push({ R, digest: ok[0]!.digest });
    if (positions && !posOf(ok[0]!.digest)) findings.push({ kind: 'unlogged', digest: ok[0]!.digest, detail: `root ${v} was not found in any searched log under a watched key` });
    for (const [id, k] of R.keys) watch(k.public, `root ${R.version} key ${id.slice(0, 16)}`);
  }

  /** The newest verified root logged before `p` (the pinned root if none is). */
  const governingRoot = (p: Pos) => {
    let g = rootInfo[0]!;
    for (const ri of rootInfo.slice(1)) {
      const rp = posOf(ri.digest);
      if (rp && before(rp, p)) g = ri;
    }
    return g.R;
  };

  // Targets: each version must meet the targets threshold of its governing root (log order).
  const targets: Targets[] = [];
  const targetsInfo: { T: Targets; digest: string; pos?: Pos; governing: number }[] = [];
  for (const [v, arr] of [...storedTargets].sort((a, b) => a[0] - b[0])) {
    const ok: string[] = [];
    for (const s of arr) {
      const o = openEnv(s.bytes, TUF_PAYLOAD_TYPE);
      if (typeof o === 'string') {
        findings.push({ kind: 'bad-envelope', detail: `${s.path} at ${s.tags.join(', ')}: ${o}` });
        continue;
      }
      let T: Targets;
      try {
        T = parseTargets(o.value as never);
        const dp = delegationProblem(T.delegations.roles);
        if (dp) throw new Error(`E_SCHEMA: ${dp}`);
      } catch (e) {
        findings.push({ kind: 'bad-envelope', detail: `${s.path}: ${codeOf(e)}` });
        continue;
      }
      const d = b64Digest(o.digest);
      const meets = (Rv: Root) => countThreshold(o.sigs, Rv.roles.targets.keyids, Rv.keys, d, Rv.holders).count >= Rv.roles.targets.threshold;
      if (T.version !== v) {
        findings.push({ kind: 'unverified-envelope', digest: o.digest, detail: `${s.path} holds version ${T.version}` });
        continue;
      }
      let governing = 0;
      if (positions) {
        // For each verified root (newest first): the position where its targets role's threshold
        // of logged signatures is reached; accept only if that root governs at that position.
        let hit: { Rv: Root; p: Pos } | undefined;
        let anyPos: Pos | undefined;
        for (const ri of [...rootInfo].reverse()) {
          const Rv = ri.R;
          const p = thresholdPos(logged!.get(o.digest), rolePoints(Rv.roles.targets.keyids, Rv.keys), Rv.roles.targets.threshold, Rv.holders?.byPoint);
          if (!p) continue;
          anyPos ??= p;
          if (governingRoot(p).version === Rv.version && meets(Rv)) {
            hit = { Rv, p };
            break;
          }
        }
        if (!hit) {
          const entries = logged!.get(o.digest) ?? [];
          if (!entries.length) {
            findings.push({ kind: 'unlogged', digest: o.digest, detail: `${s.path} at ${s.tags.join(', ')} was not found in any searched log under a watched key` });
            continue;
          }
          let last = entries[0]!.pos;
          for (const e of entries) if (before(last, e.pos)) last = e.pos;
          const g = governingRoot(anyPos ?? last);
          const older = rootInfo.find((ri) => meets(ri.R));
          findings.push({
            kind: 'unverified-envelope',
            digest: o.digest,
            detail: `${s.path} at ${s.tags.join(', ')} does not reach the targets threshold of root ${g.version}, which governed when its signatures were logged${older ? ` (its signatures meet only root ${older.R.version}'s)` : ''}`,
          });
          continue;
        }
        governing = hit.Rv.version;
        targetsInfo.push({ T, digest: o.digest, pos: hit.p, governing });
      } else if (!rootInfo.some((ri) => meets(ri.R))) {
        findings.push({ kind: 'unverified-envelope', digest: o.digest, detail: `${s.path} at ${s.tags.join(', ')} does not meet the targets threshold of any verified root` });
        continue;
      }
      ok.push(o.digest);
      targetsDigests.add(o.digest);
      explained.set(o.digest, `${s.tags[0]}:${s.path}`);
      targets.push(T);
      for (const [id, k] of T.delegations.keys) watch(k.public, `targets ${T.version} delegated key ${id.slice(0, 16)}`);
    }
    if (ok.length > 1) findings.push({ kind: 'conflict', detail: `${ok.length} different verified envelopes for targets ${v}` });
  }
  // The governing root never decreases as targets versions increase.
  const tsorted = [...targetsInfo].sort((a, b) => a.T.version - b.T.version);
  for (let i = 1; i < tsorted.length; i++) {
    if (tsorted[i]!.governing < tsorted[i - 1]!.governing) {
      findings.push({ kind: 'trust-order', digest: tsorted[i]!.digest, detail: `targets ${tsorted[i]!.T.version} is governed by root ${tsorted[i]!.governing}, older than root ${tsorted[i - 1]!.governing} governing targets ${tsorted[i - 1]!.T.version}` });
    }
  }
  /** The newest verified targets logged before `p`. */
  const governingTargets = (p: Pos) => {
    let g: (typeof targetsInfo)[number] | undefined;
    for (const ti of targetsInfo) if (ti.pos && before(ti.pos, p) && (!g || ti.T.version > g.T.version)) g = ti;
    return g;
  };

  // Releases: §7.3 from the pinned root with expiry ignored, over explained roots and targets only.
  const releases: Chain['releases'] = [];
  for (const [path, arr] of view.stored) {
    const m = BUNDLE_PATH.exec(path);
    if (!m) continue;
    const [product, channel, seq] = [m[1]!, m[2]!, Number(m[3])];
    for (const s of arr) {
      const where = `${path} at ${s.tags.join(', ')}`;
      let b: any;
      try {
        parseShipsideJson(s.bytes);
        b = JSON.parse(text(s.bytes));
      } catch (e) {
        findings.push({ kind: 'bad-envelope', detail: `${where}: ${codeOf(e)}` });
        continue;
      }
      const v = verifyBundle(s.bytes, { trustedRoot: pinned, state: { rootVersion: 0, targetsVersion: 0, floor: 0 }, now: 0, product, channel });
      const rel = openEnv(Buffer.from(JSON.stringify(b.release ?? {})), RELEASE_PAYLOAD_TYPE);
      if (!v.ok) {
        findings.push({ kind: 'unverified-envelope', ...(typeof rel === 'string' ? {} : { digest: rel.digest }), detail: `${where} does not verify from the pinned root (${v.error})` });
        continue;
      }
      if (v.value.statement.sequence !== seq) {
        findings.push({ kind: 'unverified-envelope', detail: `${where} holds sequence ${v.value.statement.sequence}` });
        continue;
      }
      // Every root and the targets the bundle relies on must themselves be explained.
      const t = openEnv(Buffer.from(JSON.stringify(b.targets)), TUF_PAYLOAD_TYPE);
      const rootsUsed = (Array.isArray(b.root) ? b.root : []).map((e: unknown) => openEnv(Buffer.from(JSON.stringify(e)), TUF_PAYLOAD_TYPE));
      if (typeof t === 'string' || !targetsDigests.has(t.digest)) {
        findings.push({ kind: 'unverified-envelope', digest: v.value.releaseId, detail: `${where} relies on targets not published at trust/targets/<version>.json in a tagged commit` });
        continue;
      }
      if (rootsUsed.some((o: Opened | string) => typeof o === 'string' || !rootDigests.has(o.digest))) {
        findings.push({ kind: 'unverified-envelope', digest: v.value.releaseId, detail: `${where} carries a root not published at trust/root/<version>.json in a tagged commit` });
        continue;
      }
      if (positions) {
        // The release must use the newest root and targets logged before the point where its
        // product role's threshold of logged signatures is reached.
        const tinfo = targetsInfo.find((ti) => typeof t !== 'string' && ti.digest === t.digest);
        const role = tinfo?.T.delegations.roles.find((r) => r.paths.includes(product));
        const relRoot = roots.find((x) => x.version === v.value.newState.rootVersion);
        const p = role ? thresholdPos(logged!.get(v.value.releaseId), rolePoints(role.keyids, tinfo!.T.delegations.keys), role.threshold, relRoot?.holders?.byPoint) : undefined;
        if (!p) {
          findings.push({ kind: 'unlogged', digest: v.value.releaseId, detail: `${where}: fewer signatures than the product role's threshold were found in the searched logs` });
          continue;
        }
        const gR = governingRoot(p).version;
        const gT = governingTargets(p)?.T.version;
        if (v.value.newState.rootVersion !== gR || v.value.newState.targetsVersion !== gT) {
          findings.push({ kind: 'stale-trust', digest: v.value.releaseId, detail: `${where} uses root ${v.value.newState.rootVersion} and targets ${v.value.newState.targetsVersion}, but root ${gR} and targets ${gT ?? 'none'} were logged before it` });
          continue;
        }
      }
      // A release counted with fewer than 2 distinct holders is a finding (FORMAT §9), whatever
      // its role's threshold says: one person must never ship alone.
      {
        const relRoot = roots.find((x) => x.version === v.value.newState.rootVersion);
        const T = targets.find((x) => x.version === v.value.newState.targetsVersion);
        const role = T?.delegations.roles.find((r) => r.paths.includes(product));
        const relOpened = typeof rel === 'string' ? undefined : rel;
        if (relRoot && T && role && relOpened) {
          const c = countThreshold(relOpened.sigs, role.keyids, T.delegations.keys, b64Digest(relOpened.digest), relRoot.holders);
          if (c.count < 2) findings.push({ kind: 'few-holders', digest: v.value.releaseId, detail: `${where}: release counted with fewer than 2 distinct holders (${c.count}, from ${c.points.length} key${c.points.length === 1 ? '' : 's'})` });
        }
      }
      explained.set(v.value.releaseId, `${s.tags[0]}:${path}`);
      releases.push({ product, channel, sequence: seq, releaseId: v.value.releaseId, predecessors: v.value.statement.predecessors, path });
    }
  }

  // History: a key is only ever under one holder id over the whole chain (the two-step move).
  const hh = holderHistory(roots.map((x) => x.raw));
  for (const c of hh.conflicts) findings.push({ kind: 'holder-change', detail: c });
  for (const c of hh.reused) findings.push({ kind: 'holder-change', detail: c.replace('reused after it was removed', 'reused after it was removed (holder id reused)') });

  // Channel binding (FORMAT §8.1): every root and targets version and every release carry the
  // pinned root's channel. A missing member is a warning (verifiers ignore it); a different one is
  // a finding (one payload must never collect signatures under two channels).
  const warnings: string[] = [];
  const bound = metadataChannel(roots[0]!.raw);
  if (bound === undefined) warnings.push(`the pinned root ${roots[0]!.version} has no x-shipside.channel`);
  for (const [what, list] of [['root', roots.map((x) => x.raw)], ['targets', targets.map((x) => x.raw)]] as const) {
    for (const raw of list) {
      const c = metadataChannel(raw);
      if (c === undefined) warnings.push(`${what} ${(raw as any).version} has no x-shipside.channel`);
      else if (bound !== undefined && c !== bound) findings.push({ kind: 'channel-mismatch', detail: `${what} ${(raw as any).version} is bound to channel ${c}, the pinned root to ${bound}` });
    }
  }
  if (bound !== undefined) {
    for (const r of releases) if (r.channel !== bound) findings.push({ kind: 'channel-mismatch', digest: r.releaseId, detail: `${r.path} is a ${r.channel} release under trust bound to ${bound}` });
  }

  // Forks: each published release names the previous published release of its product/channel.
  const groups = new Map<string, Chain['releases']>();
  for (const r of releases) {
    const k = `${r.product}/${r.channel}`;
    groups.set(k, [...(groups.get(k) ?? []), r]);
  }
  for (const [k, rs] of groups) {
    rs.sort((a, b) => a.sequence - b.sequence);
    for (let i = 1; i < rs.length; i++) {
      const prev = rs.filter((x) => x.sequence < rs[i]!.sequence).pop();
      if (rs[i]!.sequence === rs[i - 1]!.sequence) {
        findings.push({ kind: 'fork', digest: rs[i]!.releaseId, detail: `two published releases of ${k} with sequence ${rs[i]!.sequence}` });
        continue;
      }
      if (prev && !rs[i]!.predecessors.includes(prev.releaseId)) {
        findings.push({ kind: 'fork', digest: rs[i]!.releaseId, detail: `${k} ${rs[i]!.sequence} does not name the previous published release ${prev.sequence} (${prev.releaseId.slice(0, 16)}...) as a predecessor` });
      }
    }
  }

  // Tags whose own envelope is missing or does not verify.
  for (const t of view.tags) {
    if (!t.path) {
      findings.push({ kind: 'bad-tag', detail: `tag ${t.tag} is not shipside/root/<v>, shipside/targets/<v> or shipside/<product>/<channel>/<sequence>` });
      continue;
    }
    const s = (view.stored.get(t.path) ?? []).find((x) => x.tags.includes(t.tag));
    if (!s) {
      findings.push({ kind: 'bad-tag', detail: `tag ${t.tag}: no ${t.path} in its commit` });
      continue;
    }
    if (!isExplainedContent(s, explained)) findings.push({ kind: 'bad-tag', detail: `tag ${t.tag}: ${t.path} does not verify under the chain` });
  }
  return { roots, targets, explained, rootDigests, targetsDigests, keys, findings, releases, warnings: [...new Set(warnings)], holderNotes };
}

function isExplainedContent(s: Stored, explained: Map<string, string>): boolean {
  const BUNDLE = BUNDLE_PATH.test(s.path);
  if (BUNDLE) {
    try {
      const b = JSON.parse(text(s.bytes));
      const o = openEnv(Buffer.from(JSON.stringify(b.release)), RELEASE_PAYLOAD_TYPE);
      return typeof o !== 'string' && explained.has(o.digest);
    } catch {
      return false;
    }
  }
  const o = openEnv(s.bytes, TUF_PAYLOAD_TYPE);
  return typeof o !== 'string' && explained.has(o.digest);
}

function b64Digest(hex: string): Uint8Array {
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

function judge(body: Uint8Array): { digest: string; reason?: string } {
  try {
    parseShipsideJson(body);
    const v = JSON.parse(text(body));
    if (v.kind !== 'hashedrekord') return { digest: '', reason: `entry kind ${String(v.kind).slice(0, 32)}` };
    const d = v?.spec?.data?.hash;
    if (d?.algorithm !== 'sha256' || typeof d.value !== 'string' || !/^[0-9a-f]{64}$/.test(d.value)) return { digest: '', reason: 'hashedrekord without a sha256 digest' };
    return { digest: d.value };
  } catch {
    return { digest: '', reason: 'entry body is not Shipside JSON' };
  }
}

/** A log the monitor can search: its identity (origin and key) and where to reach it. */
export type Endpoint = { origin: string; public: string; url?: string; devlog?: string };

export type Source = { name: string; search: (p: Uint8Array) => Promise<{ uuid: string; logIndex: number; logID: string; time: number; body: Uint8Array }[]> };

export function rekorSource(url: string): Source {
  const c = new RekorClient(url);
  return {
    name: url,
    search: async (p) => (await c.entries(await c.searchKey(p))).map((e) => ({ uuid: e.uuid, logIndex: e.entry.logIndex, logID: String(e.entry.logID ?? ''), time: Number(e.entry.integratedTime ?? 0), body: b64Decode(e.entry.body) })),
  };
}

export function devlogSource(dir: string): Source {
  const log = new DevLog(dir);
  return {
    name: `devlog ${log.origin}`,
    search: async (p) => log.searchByKey(p).map((i) => { const e = log.logEntry(i); return { uuid: log.uuidOf(i), logIndex: i, logID: log.logID(), time: e.integratedTime, body: b64Decode(e.body) }; }),
  };
}

const logId = (pointHex: string) => hexEncode(sha256(spkiFromPoint(Uint8Array.from(Buffer.from(pointHex, 'hex')))));

/**
 * Monitors a git ledger. `endpoints` maps logs (origin AND key) to where to search them; a log a
 * verified root lists without an endpoint is a finding, never silently skipped.
 */
export async function monitor(dir: string, pinned: Uint8Array, endpoints: Endpoint[]) {
  const view = readTags(dir);
  // Pass 1: every key worth watching (a superset: targets accepted under any verified root).
  const chain1 = verifyChain(view, pinned);
  const findings: Finding[] = [];
  const listed = new Map<string, { origin: string; public: string }>();
  for (const R of chain1.roots) for (const l of R.logs) listed.set(`${l.origin}|${hexEncode(l.public)}`, { origin: l.origin, public: hexEncode(l.public) });
  const sources: { src: Source; logID: string; origin: string }[] = [];
  for (const l of listed.values()) {
    const ep = endpoints.find((e) => e.origin === l.origin && e.public === l.public);
    if (!ep) {
      findings.push({ kind: 'no-endpoint', detail: `log ${JSON.stringify(l.origin)} with key ${l.public.slice(0, 18)}... is listed by a verified root but has no endpoint in the monitor's configuration` });
      continue;
    }
    try {
      sources.push({ src: ep.url ? rekorSource(ep.url) : devlogSource(ep.devlog!), logID: logId(l.public), origin: l.origin });
    } catch (e) {
      throw new ToolError(`log ${JSON.stringify(l.origin)}: ${codeOf(e)}`, 2);
    }
  }
  // Every entry under every watched key, with its log position.
  const seen = new Map<string, { base: { log: string; logIndex: number; uuid: string; key: string }; body: Uint8Array; logOk: boolean; origin: string; digest: string; reason?: string }>();
  const logged: Logged = new Map();
  for (const [point, label] of chain1.keys) {
    const p = Uint8Array.from(Buffer.from(point, 'hex'));
    for (const { src, logID, origin } of sources) {
      for (const e of await src.search(p)) {
        const k = `${src.name}#${e.uuid}`;
        if (seen.has(k)) continue;
        const j = judge(e.body);
        const logOk = e.logID === logID;
        seen.set(k, { base: { log: src.name, logIndex: e.logIndex, uuid: e.uuid, key: label }, body: e.body, logOk, origin, digest: j.digest, ...(j.reason ? { reason: j.reason } : {}) });
        if (logOk && j.digest) {
          // The key the entry is under, only if its signature over the digest verifies.
          let signer: Uint8Array | null = null;
          try {
            signer = entrySigner(parseShipsideJson(e.body), Uint8Array.from(Buffer.from(j.digest, 'hex')));
          } catch {
            signer = null;
          }
          if (signer) {
            const list = logged.get(j.digest) ?? [];
            list.push({ pos: { log: src.name, logIndex: e.logIndex, time: e.time }, point: hexEncode(signer) });
            logged.set(j.digest, list);
          }
        }
      }
    }
  }
  // Pass 2: the chain in log order.
  const chain = verifyChain(view, pinned, logged);
  findings.push(...chain.findings);
  for (const x of seen.values()) {
    if (!x.logOk) findings.push({ kind: 'unlisted-log', ...x.base, detail: `entry from a log id that is not the key of ${JSON.stringify(x.origin)}` });
    if (x.reason) findings.push({ kind: 'unexplained', ...x.base, detail: x.reason });
    else if (!chain.explained.has(x.digest)) findings.push({ kind: 'unexplained', ...x.base, digest: x.digest, detail: 'digest is not the signing digest of a verified envelope stored at its own path in a tagged commit' });
  }
  return { findings, warnings: chain.warnings, holderChanges: chain.holderNotes, entries: seen.size, logs: sources.map((x) => x.src.name), keys: chain1.keys.size, roots: chain.roots.length, targets: chain.targets.length, explained: chain.explained.size, releases: chain.releases.length };
}

/** Endpoint configuration: --logs FILE ({"logs":[{origin, public, url | devlog}]}) plus the dev log default. */
export function loadEndpoints(ledger: string, logsFile: string | undefined, devlogDir: string | undefined): Endpoint[] {
  const out: Endpoint[] = [];
  if (logsFile) {
    const cfg = readShipside<any>(logsFile);
    for (const e of Array.isArray(cfg?.logs) ? cfg.logs : die(`${logsFile}: expected {"logs": [...]}`)) {
      if (typeof e?.origin !== 'string' || typeof e?.public !== 'string' || !/^04[0-9a-f]{128}$/.test(e.public)) die(`${logsFile}: each log needs origin and a 130-hex public key`);
      if (typeof e.url === 'string') {
        if (!/^https:\/\//.test(e.url) && !/^http:\/\/(127\.0\.0\.1|localhost)(:[0-9]+)?(\/|$)/.test(e.url)) die(`${logsFile}: url must be https (or http on localhost)`);
        out.push({ origin: e.origin, public: e.public, url: e.url.replace(/\/+$/, '') });
      } else if (typeof e.devlog === 'string') out.push({ origin: e.origin, public: e.public, devlog: e.devlog });
      else die(`${logsFile}: each log needs url or devlog`);
    }
  }
  // The standard dev log (origin and the public dev key "log") lives in the ledger.
  out.push({ origin: DEV_LOG_ORIGIN, public: hexEncode(devPoint('log')), devlog: devlogDir ?? `${ledger}/devlog` });
  return out;
}

export function reportMarkdown(r: Awaited<ReturnType<typeof monitor>>, logs: string[]): string {
  const lines = [
    '# Shipside monitor report',
    '',
    `Logs: ${logs.join(', ') || 'none'}. Verified roots: ${r.roots}, targets: ${r.targets}, published releases: ${r.releases}. Keys watched: ${r.keys}. Explained envelopes: ${r.explained}. Log entries under watched keys: ${r.entries}.`,
    '',
  ];
  for (const w of r.warnings ?? []) lines.push(`Warning: ${w} (FORMAT §8.1 channel binding).`);
  if (r.warnings?.length) lines.push('');
  if (r.holderChanges?.length) {
    lines.push('Holder changes:');
    for (const h of r.holderChanges) lines.push(`- ${h}`);
    lines.push('');
  }
  if (!r.findings.length) lines.push('No findings.');
  else {
    lines.push(`**${r.findings.length} FINDING${r.findings.length === 1 ? '' : 'S'}.** A log entry nobody published through the ledger, an envelope that does not verify, a fork, or a holder change a person must confirm. Investigate before the next release.`, '');
    lines.push('| kind | log | log index | key | digest | detail |', '| --- | --- | --- | --- | --- | --- |');
    for (const f of r.findings) lines.push(`| ${f.kind} | ${f.log ?? '-'} | ${f.logIndex ?? '-'} | ${f.key ?? '-'} | \`${f.digest ?? '-'}\` | ${f.detail.replace(/\|/g, '/')} |`);
  }
  return lines.join('\n') + '\n';
}

export async function monitorMain(argv: string[]): Promise<void> {
  // Exit codes: 0 no findings, 1 findings, 2 the monitor could not run (never a findings issue).
  try {
    const { values: o } = opts(argv, {
      ledger: { type: 'string' },
      'trusted-root': { type: 'string' },
      logs: { type: 'string' },
      devlog: { type: 'string' },
      out: { type: 'string' },
      json: { type: 'string' },
    });
    const ledger = need(o, 'ledger');
    const pinned = trustedRootBytes(str(o, 'trusted-root'));
    const r = await monitor(ledger, pinned, loadEndpoints(ledger, str(o, 'logs'), str(o, 'devlog')));
    const md = reportMarkdown(r, r.logs);
    if (str(o, 'out')) writeFile(str(o, 'out')!, md);
    if (str(o, 'json')) writeFile(str(o, 'json')!, JSON.stringify(r, null, 2) + '\n');
    process.stdout.write(md);
    if (r.findings.length) {
      note(`monitor: ${r.findings.length} finding${r.findings.length === 1 ? '' : 's'}`);
      process.exitCode = 1;
    }
  } catch (e) {
    throw new ToolError(e instanceof ToolError ? e.message : `internal error: ${(e as Error)?.stack ?? String(e)}`, 2);
  }
}
