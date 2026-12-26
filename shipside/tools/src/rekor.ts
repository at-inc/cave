// `shipside rekor upload|proof`: records an envelope's signing digest in a transparency log as a
// hashedrekord v0.0.1 entry under one of its counted signers (DESIGN D4), and turns the log's
// answer into the FORMAT §4 `rekor` object. Which log is decided by the PARSED statement's channel
// (or, for root and targets, by whether the root is a dev root), never by a repository variable:
// production goes to the public Rekor, dev/staging to the file-backed dev log.

import { join } from 'node:path';
import {
  b64Encode,
  checkRekor,
  hexDecode,
  hexEncode,
  leafHash,
  parseTrustedRoot,
  RELEASE_PAYLOAD_TYPE,
  type JsonObject,
  type Root,
  type TrustedLog,
} from '@shipside/verify';
import { DevLog, type LogEntryJson } from './devlog.js';
import { pemOf } from './keys.js';
import { canonicalText, codeOf, delegationFor, Ledger, readShipside, validSignatures, writeJson } from './ledger.js';
import { trustSubject } from './trust.js';
import { die, flag, int, isDevChannel, need, needInt, note, opts, str, usage, utf8 } from './util.js';

export const PUBLIC_REKOR = 'https://rekor.sigstore.dev';
const UA = { 'user-agent': 'shipside-tools' };

export type RekorObject = {
  logIndex: number;
  leafIndex: number;
  treeSize: number;
  rootHash: string;
  hashes: string[];
  body: string;
  checkpoint: string;
};

export function hashedRekord(digestHex: string, sigB64: string, point: Uint8Array): JsonObject {
  return {
    apiVersion: '0.0.1',
    kind: 'hashedrekord',
    spec: {
      data: { hash: { algorithm: 'sha256', value: digestHex } },
      signature: { content: sigB64, publicKey: { content: b64Encode(utf8(pemOf(point))) } },
    },
  } as unknown as JsonObject;
}

export function isPublicRekor(url: string): boolean {
  try {
    const h = new URL(url).hostname;
    return h === 'rekor.sigstore.dev' || h.endsWith('.sigstore.dev');
  } catch {
    return false;
  }
}

/** Converts a Rekor v1 LogEntry into the §4 rekor object. */
export function toRekorObject(e: LogEntryJson): RekorObject {
  const p = e.verification?.inclusionProof;
  if (!p) die('log entry has no inclusion proof');
  if (typeof p.checkpoint !== 'string') die('log entry has no checkpoint');
  return {
    logIndex: e.logIndex,
    leafIndex: p.logIndex,
    treeSize: p.treeSize,
    rootHash: p.rootHash,
    hashes: p.hashes,
    body: e.body,
    checkpoint: b64Encode(utf8(p.checkpoint)),
  };
}

function firstEntry(v: unknown): { uuid: string; entry: LogEntryJson } {
  const obj = Array.isArray(v) ? v[0] : v;
  if (typeof obj !== 'object' || obj === null) die('unexpected log response');
  const [uuid, entry] = Object.entries(obj as Record<string, LogEntryJson>)[0] ?? die('empty log response');
  return { uuid, entry };
}

async function http(url: string, init: RequestInit = {}): Promise<{ status: number; json: any; headers: Headers }> {
  const res = await fetch(url, { ...init, headers: { ...UA, ...(init.headers ?? {}) }, signal: AbortSignal.timeout(60_000) });
  const body = await res.text();
  let json: any;
  try {
    json = JSON.parse(body);
  } catch {
    json = body;
  }
  return { status: res.status, json, headers: res.headers };
}

export class RekorClient {
  constructor(readonly url: string) {}

  async upload(entry: JsonObject): Promise<{ uuid: string; entry: LogEntryJson }> {
    const r = await http(`${this.url}/api/v1/log/entries`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: canonicalText(entry),
    });
    if (r.status === 201) {
      const got = firstEntry(r.json);
      return got.entry.verification?.inclusionProof ? got : this.byUuid(got.uuid);
    }
    if (r.status === 409) {
      const loc = r.headers.get('location') ?? '';
      const m = /\/api\/v1\/log\/entries\/([0-9a-f]{64,80})$/.exec(loc);
      if (!m) die('log says the entry exists but gave no location');
      note(`entry already in the log (${m[1]})`);
      return this.byUuid(m[1]!);
    }
    return die(`log upload failed: http ${r.status} ${typeof r.json === 'object' ? r.json?.message ?? '' : ''}`);
  }

  async byUuid(uuid: string): Promise<{ uuid: string; entry: LogEntryJson }> {
    if (!/^[0-9a-f]{64,80}$/.test(uuid)) usage('bad uuid');
    const r = await http(`${this.url}/api/v1/log/entries/${uuid}`);
    if (r.status !== 200) die(`log entry ${uuid}: http ${r.status}`);
    return firstEntry(r.json);
  }

  async byIndex(index: number): Promise<{ uuid: string; entry: LogEntryJson }> {
    const r = await http(`${this.url}/api/v1/log/entries?logIndex=${index}`);
    if (r.status !== 200) die(`log index ${index}: http ${r.status}`);
    return firstEntry(r.json);
  }

  /** uuids of entries under a public key (Rekor's search index). */
  async searchKey(point: Uint8Array): Promise<string[]> {
    const r = await http(`${this.url}/api/v1/index/retrieve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ publicKey: { format: 'x509', content: b64Encode(utf8(pemOf(point))) } }),
    });
    if (r.status !== 200 || !Array.isArray(r.json)) die(`index search: http ${r.status}`);
    return r.json.filter((u: unknown) => typeof u === 'string' && /^[0-9a-f]{64,80}$/.test(u));
  }

  async entries(uuids: string[]): Promise<{ uuid: string; entry: LogEntryJson }[]> {
    const out: { uuid: string; entry: LogEntryJson }[] = [];
    for (let i = 0; i < uuids.length; i += 10) {
      const r = await http(`${this.url}/api/v1/log/entries/retrieve`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ entryUUIDs: uuids.slice(i, i + 10) }),
      });
      if (r.status !== 200 || !Array.isArray(r.json)) die(`entries retrieve: http ${r.status}`);
      for (const m of r.json) for (const [uuid, entry] of Object.entries(m as Record<string, LogEntryJson>)) out.push({ uuid, entry });
    }
    return out;
  }
}

/** What to record: one envelope's digest, the role(s) that sign it, and where the proof goes. */
export type Subject = {
  what: string;
  digest: Uint8Array;
  sigs: { keyid: string; sig: string }[];
  roles: { role: { keyids: string[]; threshold: number }; keys: Root['keys'] }[];
  logs: TrustedLog[];
  dev: boolean;
  out: string;
};

export function subjectFor(o: Record<string, unknown>): Subject {
  const ledgerDir = need(o as never, 'ledger');
  const l = new Ledger(ledgerDir);
  const kind = str(o as never, 'kind') ?? 'release';
  if (kind === 'release') {
    const product = need(o as never, 'product');
    const channel = need(o as never, 'channel');
    const sequence = needInt(o as never, 'sequence', 1);
    const r = l.release(product, channel, sequence);
    const T = l.newestTargets().targets;
    const role = delegationFor(T, r.statement.product) ?? die(`targets delegates no role for ${r.statement.product}`);
    const sigs = l.sigFiles(r.dir).flatMap((f) => (f.entry ? [f.entry] : []));
    return {
      what: `release ${product}/${channel}/${sequence} (${r.releaseId})`,
      digest: r.digest,
      sigs,
      roles: [{ role, keys: T.delegations.keys }],
      logs: l.newestRoot().root.logs,
      // The statement's own channel decides, as parsed from its bytes.
      dev: isDevChannel(r.statement.channel),
      out: join(r.dir, 'rekor.json'),
    };
  }
  if (kind === 'root' || kind === 'targets') {
    const version = needInt(o as never, 'version', 1);
    const t = trustSubject(ledgerDir, kind, version);
    const roots = l.roots();
    // A new root's entry is checked against the logs of the root before it (FORMAT §7.3 step 2).
    const logsRoot = kind === 'root' ? (roots.find((r) => r.version === version - 1)?.root ?? null) : l.newestRoot().root;
    let logs: TrustedLog[];
    if (logsRoot) logs = logsRoot.logs;
    else {
      // Root 1 is trusted as is; check its entry against its own logs.
      logs = parseTrustedRoot(t.payload).logs;
    }
    // A new root's entry must be under a key that counted against the OLD root (FORMAT §7.3
    // step 2.5): log it under an old-root signer. Root 1 and targets use their only role.
    const checks = kind === 'root' && version > 1 ? t.checks.slice(1) : t.checks;
    return { what: `${kind} ${version}`, digest: t.digest, sigs: t.sigs, roles: checks.map((c) => ({ role: c.role, keys: c.keys })), logs, dev: t.dev, out: t.rekorOut };
  }
  return usage('--kind release|root|targets');
}

/** Picks the signature to log: the first valid one (key id order) of a counted signer. */
export function pickSignature(s: Subject): { sig: string; point: Uint8Array } {
  for (const r of s.roles) {
    const v = validSignatures(s.sigs, r.role, r.keys, s.digest);
    const first = [...v.byPoint.entries()][0];
    if (first) return { sig: first[1].sig, point: hexDecode(first[0]) };
  }
  return die(`${s.what}: no valid signer signature to log`);
}

/** Points of every valid signer of the subject (the keys a verifier would count). */
export function countedPoints(s: Subject): Uint8Array[] {
  const out = new Map<string, Uint8Array>();
  for (const r of s.roles) for (const p of validSignatures(s.sigs, r.role, r.keys, s.digest).byPoint.keys()) out.set(p, hexDecode(p));
  return [...out.values()];
}

/** One valid signature per other counted signer (distinct points), in key id order. */
export function otherSigners(s: Subject, except: Uint8Array): { sig: string; point: Uint8Array }[] {
  const out = new Map<string, string>();
  const skip = hexEncode(except);
  for (const r of s.roles) for (const [p, sig] of validSignatures(s.sigs, r.role, r.keys, s.digest).byPoint) if (p !== skip && !out.has(p)) out.set(p, sig.sig);
  return [...out.entries()].map(([p, sig]) => ({ sig, point: hexDecode(p) }));
}

/** Checks a rekor object exactly as a verifier will (FORMAT §7.5). */
export function checkProof(rekor: RekorObject, s: Subject, points = countedPoints(s)): void {
  try {
    checkRekor(rekor as unknown as JsonObject, s.digest, points, s.logs);
  } catch (e) {
    die(`${s.what}: the log's proof does not verify against the root's logs (${codeOf(e)})`);
  }
}

function chooseLog(s: Subject, o: Record<string, unknown>, ledger: string): { devlog?: DevLog; client?: RekorClient } {
  const url = str(o as never, 'url') ?? process.env.SHIPSIDE_REKOR_URL;
  if (s.dev) {
    if (url && isPublicRekor(url)) die(`${s.what} is dev material: it never goes to the public Rekor (entries there are permanent)`);
    if (url) return { client: new RekorClient(url.replace(/\/+$/, '')) };
    return { devlog: new DevLog(str(o as never, 'devlog') ?? join(ledger, 'devlog')) };
  }
  if (str(o as never, 'devlog')) die(`${s.what} is not dev material: the dev log is refused`);
  return { client: new RekorClient((url ?? PUBLIC_REKOR).replace(/\/+$/, '')) };
}

export async function rekorMain(argv: string[]): Promise<void> {
  const sub = argv[0];
  const { values: o } = opts(argv.slice(1), {
    ledger: { type: 'string' },
    kind: { type: 'string' },
    product: { type: 'string' },
    channel: { type: 'string' },
    sequence: { type: 'string' },
    version: { type: 'string' },
    url: { type: 'string' },
    devlog: { type: 'string' },
    uuid: { type: 'string' },
    'log-index': { type: 'string' },
    out: { type: 'string' },
    'dry-run': { type: 'boolean' },
  });
  const ledger = need(o, 'ledger');
  const s = subjectFor(o);
  const out = str(o, 'out') ?? s.out;
  const { sig, point } = pickSignature(s);
  const log = chooseLog(s, o, ledger);
  let entry: LogEntryJson;
  if (sub === 'upload') {
    const e = hashedRekord(hexEncode(s.digest), sig, point);
    if (flag(o, 'dry-run')) {
      process.stdout.write(canonicalText(e) + '\n');
      return;
    }
    // Log EVERY counted signer's signature, not just one: the monitor dates an envelope by the
    // entry that completes its threshold (FORMAT §9), so each signature must be visible. The proof
    // stored in the envelope is the one for the first signer (an old-root key for a new root).
    const others = otherSigners(s, point);
    const put = async (x: JsonObject) => {
      if (log.devlog) {
        const r = log.devlog.append(x);
        note(`${s.what}: dev log index ${r.index}${r.created ? '' : ' (already present)'}`);
        return log.devlog.logEntry(r.index);
      }
      note(`${s.what}: uploading to ${log.client!.url}`);
      return (await log.client!.upload(x)).entry;
    };
    entry = await put(e);
    checkProof(toRekorObject(entry), s, [point]);
    for (const x of others) {
      const reply = await put(hashedRekord(hexEncode(s.digest), x.sig, x.point));
      // The response may be from another tree during a cutover. Check each
      // actual signer and proof independently, including duplicate retries.
      checkProof(toRekorObject(reply), s, [x.point]);
    }
    if (log.devlog) entry = log.devlog.logEntry(log.devlog.indexOfUuid(hexEncode(leafHash(utf8(canonicalText(e))))));
  } else if (sub === 'proof') {
    const idx = int(o, 'log-index');
    const uuid = str(o, 'uuid');
    if (log.devlog) {
      const i = idx ?? (uuid ? log.devlog.indexOfUuid(uuid) : -1);
      if (i < 0) usage('--log-index or --uuid of a dev log entry is required');
      entry = log.devlog.logEntry(i);
    } else if (uuid) entry = (await log.client!.byUuid(uuid)).entry;
    else if (idx !== undefined) entry = (await log.client!.byIndex(idx)).entry;
    else return usage('--uuid or --log-index is required');
  } else return usage('shipside rekor upload|proof ...');
  const rekor = toRekorObject(entry);
  checkProof(rekor, s);
  writeJson(out, rekor);
  note(`wrote ${out}`);
  process.stdout.write(`logIndex ${rekor.logIndex} leafIndex ${rekor.leafIndex} treeSize ${rekor.treeSize}\n`);
}

export { RELEASE_PAYLOAD_TYPE, readShipside };
