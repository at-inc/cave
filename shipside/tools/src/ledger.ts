// Reading and writing a ledger directory (FORMAT §9).

import { join } from 'node:path';
import {
  b64DecodeOrNull,
  canonicalizeToString,
  hexEncode,
  parseCanonicalPayload,
  parseRoot,
  parseShipsideJson,
  parseStatement,
  parseTargets,
  RELEASE_PAYLOAD_TYPE,
  ShipsideError,
  signingDigest,
  TUF_PAYLOAD_TYPE,
  verifyDerOverDigest,
  type JsonValue,
  type KeyMap,
  type Role,
  type Root,
  type SignatureEntry,
  type Statement,
  type Targets,
} from '@shipside/verify';
import { die, exists, listDir, readBytes, releaseDir, text, utf8, writeFile } from './util.js';

/** Parses a file as Shipside JSON, then returns a plain object (same value, ordinary prototypes). */
export function readShipside<T = any>(path: string): T {
  return parseShipsideBytes<T>(readBytes(path), path);
}

export function parseShipsideBytes<T = any>(bytes: Uint8Array, what = 'input'): T {
  try {
    parseShipsideJson(bytes);
  } catch (e) {
    die(`${what} is not Shipside JSON (${codeOf(e)})`);
  }
  return JSON.parse(text(bytes)) as T;
}

export function codeOf(e: unknown): string {
  if (e instanceof ShipsideError) return e.message;
  return (e as Error).message ?? String(e);
}

/** Canonical JSON text of a plain value, plus a newline-free byte form. */
export function canonicalText(v: unknown): string {
  return canonicalizeToString(v as JsonValue);
}

export function writeJson(path: string, v: unknown): void {
  writeFile(path, canonicalText(v) + '\n');
}

/** FORMAT §5.2 / B.15: unique role names; a product id in at most one role, once. */
export function delegationProblem(roles: { name: string; paths: string[] }[]): string | undefined {
  const names = new Set<string>();
  const paths = new Set<string>();
  for (const r of roles) {
    if (names.has(r.name)) return `duplicate delegated role ${r.name}`;
    names.add(r.name);
    for (const p of r.paths) {
      if (paths.has(p)) return `product ${p} appears in more than one delegation path`;
      paths.add(p);
    }
  }
  return undefined;
}

/** FORMAT §6: artifact names "." and ".." are invalid (they would also escape directories). */
export function dotNameProblem(names: string[]): string | undefined {
  return names.find((n) => n === '.' || n === '..') === undefined ? undefined : 'artifact name "." or ".." is invalid';
}

/** `x-shipside.channel` of a root or targets payload (FORMAT §8.1 channel binding), if present. */
export function metadataChannel(value: any): string | undefined {
  const c = value?.['x-shipside']?.channel;
  return typeof c === 'string' ? c : undefined;
}

/** A note or a refusal about the channel binding of root and targets for a statement's channel. */
export function channelProblem(rootValue: any, targetsValue: any, channel: string): { missing: string[]; mismatch: string[] } {
  const missing: string[] = [];
  const mismatch: string[] = [];
  for (const [what, v] of [['root', rootValue], ['targets', targetsValue]] as const) {
    const c = metadataChannel(v);
    if (c === undefined) missing.push(`${what} ${v?.version} has no x-shipside.channel`);
    else if (c !== channel) mismatch.push(`${what} ${v?.version} is bound to channel ${c}, not ${channel}`);
  }
  return { missing, mismatch };
}

export type RawEnvelope = {
  payloadType: string;
  payload: string;
  signatures: SignatureEntry[];
  rekor?: Record<string, unknown>;
};

/** An envelope opened leniently (rekor may still be missing, e.g. during a ceremony). */
export type Opened = {
  path: string;
  envelope: RawEnvelope;
  payload: Uint8Array;
  value: any;
  digest: Uint8Array;
  id: string;
};

export function openFile(path: string, expectedType: string): Opened {
  return openValue(readShipside(path), expectedType, path);
}

export function openValue(v: any, expectedType: string, what: string): Opened {
  if (typeof v !== 'object' || v === null) die(`${what}: not an envelope`);
  if (v.payloadType !== expectedType) die(`${what}: payloadType ${JSON.stringify(v.payloadType)}, expected ${expectedType}`);
  const payload = typeof v.payload === 'string' ? b64DecodeOrNull(v.payload) : null;
  if (payload === null) die(`${what}: payload is not base64`);
  try {
    parseCanonicalPayload(payload);
  } catch (e) {
    die(`${what}: payload ${codeOf(e)}`);
  }
  const signatures: SignatureEntry[] = Array.isArray(v.signatures)
    ? v.signatures.filter((s: any) => s && typeof s.keyid === 'string' && typeof s.sig === 'string').map((s: any) => ({ keyid: s.keyid, sig: s.sig }))
    : [];
  const digest = signingDigest(expectedType, payload);
  return {
    path: what,
    envelope: { payloadType: v.payloadType, payload: v.payload, signatures, ...(v.rekor ? { rekor: v.rekor } : {}) },
    payload,
    value: JSON.parse(text(payload)),
    digest,
    id: hexEncode(digest),
  };
}

export type RootVersion = { version: number; opened: Opened; root: Root };
export type TargetsVersion = { version: number; opened: Opened; targets: Targets };
export type ReleaseFiles = {
  dir: string;
  product: string;
  channel: string;
  sequence: number;
  payload: Uint8Array;
  value: any;
  statement: Statement;
  digest: Uint8Array;
  releaseId: string;
  hasBundle: boolean;
};

function versions(dir: string): number[] {
  return listDir(dir)
    .map((f) => /^([1-9][0-9]{0,8})\.json$/.exec(f))
    .filter((m): m is RegExpExecArray => m !== null)
    .map((m) => Number(m[1]))
    .sort((a, b) => a - b);
}

export class Ledger {
  constructor(readonly dir: string) {
    if (!exists(dir)) die(`ledger ${dir} does not exist`);
  }

  roots(): RootVersion[] {
    return versions(join(this.dir, 'trust/root')).map((v) => {
      const path = join(this.dir, 'trust/root', `${v}.json`);
      const opened = openFile(path, TUF_PAYLOAD_TYPE);
      let root: Root;
      try {
        root = parseRoot(parseCanonicalPayload(opened.payload));
      } catch (e) {
        return die(`${path}: ${codeOf(e)}`);
      }
      if (root.version !== v) die(`${path}: payload version ${root.version}`);
      return { version: v, opened, root };
    });
  }

  newestRoot(): RootVersion {
    const r = this.roots();
    if (r.length === 0) die(`no trust/root/<version>.json in ${this.dir}`);
    return r[r.length - 1]!;
  }

  /** Payload bytes of the oldest root: the default trusted root for checks. */
  firstRootPayload(): Uint8Array {
    const r = this.roots();
    if (r.length === 0) die(`no trust/root/<version>.json in ${this.dir}`);
    return r[0]!.opened.payload;
  }

  targetsVersions(): TargetsVersion[] {
    return versions(join(this.dir, 'trust/targets')).map((v) => {
      const path = join(this.dir, 'trust/targets', `${v}.json`);
      const opened = openFile(path, TUF_PAYLOAD_TYPE);
      let targets: Targets;
      try {
        targets = parseTargets(parseCanonicalPayload(opened.payload));
      } catch (e) {
        return die(`${path}: ${codeOf(e)}`);
      }
      if (targets.version !== v) die(`${path}: payload version ${targets.version}`);
      const dp = delegationProblem(targets.delegations.roles);
      if (dp) die(`${path}: E_SCHEMA: ${dp}`);
      return { version: v, opened, targets };
    });
  }

  newestTargets(): TargetsVersion {
    const t = this.targetsVersions();
    if (t.length === 0) die(`no trust/targets/<version>.json in ${this.dir}`);
    return t[t.length - 1]!;
  }

  releaseDir(product: string, channel: string, sequence: number): string {
    return releaseDir(this.dir, product, channel, sequence);
  }

  sequences(product: string, channel: string): number[] {
    return versionsDir(join(this.dir, 'releases', product, channel));
  }

  products(): { product: string; channel: string }[] {
    const out: { product: string; channel: string }[] = [];
    for (const p of listDir(join(this.dir, 'releases'))) for (const c of listDir(join(this.dir, 'releases', p))) out.push({ product: p, channel: c });
    return out;
  }

  release(product: string, channel: string, sequence: number): ReleaseFiles {
    const dir = this.releaseDir(product, channel, sequence);
    const path = join(dir, 'statement.json');
    const payload = readBytes(path);
    let statement: Statement;
    try {
      statement = parseStatement(parseCanonicalPayload(payload));
    } catch (e) {
      return die(`${path}: ${codeOf(e)}`);
    }
    const dot = dotNameProblem(statement.artifacts.map((a) => a.name));
    if (dot) die(`${path}: E_SCHEMA: ${dot}`);
    if (statement.product !== product || statement.channel !== channel || statement.sequence !== sequence) {
      die(`${path}: statement is for ${statement.product}/${statement.channel}/${statement.sequence}, not its directory`);
    }
    const digest = signingDigest(RELEASE_PAYLOAD_TYPE, payload);
    return {
      dir,
      product,
      channel,
      sequence,
      payload,
      value: JSON.parse(text(payload)),
      statement,
      digest,
      releaseId: hexEncode(digest),
      hasBundle: exists(join(dir, 'bundle.json')),
    };
  }

  /** The newest release of a product and channel that has an assembled bundle. */
  latestPublished(product: string, channel: string): ReleaseFiles | undefined {
    const seqs = this.sequences(product, channel).reverse();
    for (const s of seqs) {
      const r = this.release(product, channel, s);
      if (r.hasBundle) return r;
    }
    return undefined;
  }

  findRelease(product: string, channel: string, releaseId: string): ReleaseFiles | undefined {
    for (const s of this.sequences(product, channel)) {
      const r = this.release(product, channel, s);
      if (r.releaseId === releaseId) return r;
    }
    return undefined;
  }

  /** Reads sigs/*.json entries of a release (invalid files are reported, not fatal). */
  sigFiles(dir: string): { file: string; entry?: SignatureEntry; problem?: string }[] {
    return this.sigFilesIn(join(dir, 'sigs'));
  }

  /** Reads <keyid>.json signature files of one directory. */
  sigFilesIn(sdir: string): { file: string; entry?: SignatureEntry; problem?: string }[] {
    return listDir(sdir)
      .filter((f) => f.endsWith('.json'))
      .map((f) => {
        const path = join(sdir, f);
        try {
          const bytes = readBytes(path);
          parseShipsideJson(bytes);
          const v = JSON.parse(text(bytes));
          if (typeof v.keyid !== 'string' || typeof v.sig !== 'string') return { file: path, problem: 'missing keyid or sig' };
          return { file: path, entry: { keyid: v.keyid, sig: v.sig } };
        } catch (e) {
          return { file: path, problem: codeOf(e) };
        }
      });
  }
}

function versionsDir(dir: string): number[] {
  return listDir(dir)
    .filter((f) => /^[1-9][0-9]{0,15}$/.test(f))
    .map(Number)
    .sort((a, b) => a - b);
}

/** The delegated role of a product in targets (first role whose paths contain it). */
export function delegationFor(t: Targets, product: string) {
  return t.delegations.roles.find((r) => r.paths.includes(product));
}

/** Checks one signature against a role: returns the signer's point hex, or a reason. */
export function checkSignature(
  s: SignatureEntry,
  role: Role,
  keys: KeyMap,
  digest: Uint8Array,
): { ok: true; point: string } | { ok: false; reason: string } {
  if (!role.keyids.includes(s.keyid)) return { ok: false, reason: 'key id is not in the role' };
  const key = keys.get(s.keyid);
  if (key === undefined) return { ok: false, reason: 'key id is not in the key map' };
  const der = b64DecodeOrNull(s.sig);
  if (der === null) return { ok: false, reason: 'sig is not base64' };
  if (!verifyDerOverDigest(der, digest, key.public)) return { ok: false, reason: 'signature does not verify' };
  return { ok: true, point: hexEncode(key.public) };
}

/** Valid signatures for a role, one per distinct point (first by key id order wins). */
/**
 * Valid signatures for a role. `distinct` counts HOLDERS (FORMAT §3.1) when a holder map (point ->
 * holder, from the governing root) is given, else distinct points.
 */
export function validSignatures(sigs: SignatureEntry[], role: Role, keys: KeyMap, digest: Uint8Array, holders?: Map<string, string>) {
  const byPoint = new Map<string, SignatureEntry>();
  const sorted = [...sigs].sort((a, b) => (a.keyid < b.keyid ? -1 : a.keyid > b.keyid ? 1 : a.sig < b.sig ? -1 : 1));
  const valid: SignatureEntry[] = [];
  for (const s of sorted) {
    const r = checkSignature(s, role, keys, digest);
    if (!r.ok) continue;
    if (valid.some((v) => v.keyid === s.keyid && v.sig === s.sig)) continue;
    valid.push(s);
    if (!byPoint.has(r.point)) byPoint.set(r.point, s);
  }
  const held = new Set([...byPoint.keys()].map((p) => holders?.get(p) ?? `point:${p}`));
  return { valid, distinct: holders ? held.size : byPoint.size, points: byPoint.size, holders: held, byPoint };
}

export { utf8 };
