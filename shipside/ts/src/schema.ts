// Typed views of keys (§3), envelopes (§4), root (§5.1), targets (§5.2), release
// statements (§6) and the bundle (§7.1). Every check maps to E_SCHEMA or E_KEYID.

import { fail } from './errors.js';
import { b64DecodeOrNull, hexDecodeOrNull, hexEncode, isHex, isId, parseTimestamp } from './encoding.js';
import { canonicalize, getMember, isJsonObject, type JsonArray, type JsonObject, type JsonValue } from './json.js';
import { isValidPoint, keyId } from './crypto.js';
import { REKOR_V1_SERVICE, type TrustedLog } from './checkpoint.js';

export const TUF_PAYLOAD_TYPE = 'application/vnd.tuf+json';
export const RELEASE_PAYLOAD_TYPE = 'application/vnd.shipside.release.v1+json';
export const BUNDLE_MEDIA_TYPE = 'application/vnd.shipside.bundle.v1+json';

export type Key = {
  /** 65-byte uncompressed SEC1 point. */
  public: Uint8Array;
  hardware?: 'yubikey-piv' | 'secure-enclave' | 'dev';
  /** `x-shipside-review` (§3.1): true when the key object carries `"full"`. */
  fullReview: boolean;
  /** The key object as parsed (its canonical form defines the key id). */
  raw: JsonObject;
};
export type KeyMap = Map<string, Key>;
export type Role = { keyids: string[]; threshold: number };
export type Root = {
  version: number;
  expires: number;
  keys: KeyMap;
  roles: { root: Role; targets: Role };
  logs: TrustedLog[];
  /** `x-shipside.holders` (§3.1), or null for a root without a registry. */
  holders: HolderRegistry | null;
  raw: JsonObject;
};
export type Holder = {
  id: string;
  /** Key ids as listed (1 or 2). */
  keyids: string[];
  /** Distinct points of those keys, lowercase hex. */
  points: string[];
  rootOnly: boolean;
  recovery: boolean;
};
export type HolderRegistry = {
  holders: Map<string, Holder>;
  /** Point (lowercase hex) to holder id. */
  byPoint: Map<string, string>;
};
export type DelegatedRole = Role & {
  name: string;
  paths: string[];
  terminating: boolean;
  /** `x-shipside-full-review` (§3.1): channels on which a signed key must have full review. */
  fullReviewChannels: string[];
};
export type BuilderEntry = { id: string; products: string[] };
export type Targets = {
  version: number;
  expires: number;
  delegations: { keys: KeyMap; roles: DelegatedRole[] };
  builders: BuilderEntry[];
  raw: JsonObject;
};
export type Artifact = { name: string; sha256: string; size: number };
export type Statement = {
  _type: 'shipside/release/v1';
  product: string;
  channel: string;
  version: string;
  sequence: number;
  floor: number;
  artifacts: Artifact[];
  source: { repository: string; commit: string; previousCommit: string; ref: string };
  builder: { id: string; provenance: { artifact: string; sha256: string }[] };
  predecessors: string[];
  /** Canonical bytes of the `custom` object. */
  custom: Uint8Array;
  /** The parsed `custom` object. */
  customParsed: JsonObject;
};
export type SignatureEntry = { keyid: string; sig: string };
export type Envelope = {
  payloadType: string;
  payload: string;
  signatures: SignatureEntry[];
  rekor: JsonObject;
};
export type RekorProof = {
  logIndex: number;
  leafIndex: number;
  treeSize: number;
  rootHash: Uint8Array;
  hashes: Uint8Array[];
  body: Uint8Array;
  checkpoint: Uint8Array;
};
export type BundleParts = { root: JsonArray; targets: JsonObject; release: JsonObject };

const schema = (detail: string): never => fail('E_SCHEMA', detail);

function obj(v: JsonValue | undefined, what: string): JsonObject {
  if (!isJsonObject(v)) schema(`${what} must be an object`);
  return v as JsonObject;
}
function arr(v: JsonValue | undefined, what: string, min: number, max: number): JsonArray {
  if (!Array.isArray(v)) schema(`${what} must be an array`);
  const a = v as JsonArray;
  if (a.length < min || a.length > max) schema(`${what} has a bad length`);
  return a;
}
function str(v: JsonValue | undefined, what: string, min = 0, max = Infinity): string {
  if (typeof v !== 'string') schema(`${what} must be a string`);
  const s = v as string;
  if (s.length < min || s.length > max) schema(`${what} has a bad length`);
  return s;
}
function int(v: JsonValue | undefined, what: string, min = 0): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) schema(`${what} must be an integer`);
  const n = v as number;
  if (n < min) schema(`${what} is too small`);
  return n;
}
function bool(v: JsonValue | undefined, what: string): boolean {
  if (typeof v !== 'boolean') schema(`${what} must be a boolean`);
  return v as boolean;
}
function hex(v: JsonValue | undefined, what: string, bytes: number): string {
  if (!isHex(v, bytes)) schema(`${what} must be ${bytes} bytes of hex`);
  return v as string;
}
function timestamp(v: JsonValue | undefined, what: string): number {
  const t = parseTimestamp(v);
  if (t === null) schema(`${what} must be a timestamp`);
  return t as number;
}
function id(v: JsonValue | undefined, what: string): string {
  if (!isId(v)) schema(`${what} must be an id`);
  return v as string;
}
function point(v: JsonValue | undefined, what: string): Uint8Array {
  const s = hex(v, what, 65);
  const p = hexDecodeOrNull(s)!;
  if (!isValidPoint(p)) schema(`${what} is not a P-256 point`);
  return p;
}
function closed(o: JsonObject, allowed: readonly string[], what: string): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) schema(`${what} has unknown member ${k}`);
}
const m = getMember;

const HARDWARE = ['yubikey-piv', 'secure-enclave', 'dev'] as const;

/** Parses a key object (§3). Unknown members are allowed. */
export function parseKey(v: JsonValue | undefined): Key {
  const o = obj(v, 'key');
  if (m(o, 'keytype') !== 'ecdsa') schema('keytype must be ecdsa');
  if (m(o, 'scheme') !== 'ecdsa-sha2-nistp256') schema('scheme must be ecdsa-sha2-nistp256');
  const keyval = obj(m(o, 'keyval'), 'keyval');
  const review = m(o, 'x-shipside-review');
  if (review !== undefined && review !== 'full') schema('x-shipside-review must be "full"');
  const key: Key = { public: point(m(keyval, 'public'), 'keyval.public'), fullReview: review === 'full', raw: o };
  const hw = m(o, 'x-shipside-hardware');
  if (hw !== undefined) {
    if (typeof hw !== 'string' || !(HARDWARE as readonly string[]).includes(hw)) schema('bad x-shipside-hardware');
    key.hardware = hw as Key['hardware'] & string;
  }
  return key;
}

/** Parses a key map (key id -> key object). Key ids are checked separately by checkKeyIds. */
export function parseKeyMap(v: JsonValue | undefined, what: string): KeyMap {
  const o = obj(v, what);
  const out: KeyMap = new Map();
  for (const k of Object.keys(o)) out.set(k, parseKey(o[k]));
  return out;
}

/** E_KEYID unless every key is stored under the hash of its canonical key object. */
export function checkKeyIds(keys: KeyMap): void {
  for (const [kid, key] of keys) {
    if (keyId(key.raw) !== kid) fail('E_KEYID', 'key id mismatch');
  }
}

function parseRole(v: JsonValue | undefined, keys: KeyMap, what: string): Role {
  const o = obj(v, what);
  const ids = arr(m(o, 'keyids'), `${what}.keyids`, 1, 16);
  const keyids: string[] = [];
  for (const k of ids) {
    const s = str(k, `${what}.keyids[]`);
    if (keyids.includes(s)) schema(`${what}.keyids has duplicates`);
    if (!keys.has(s)) schema(`${what}.keyids names an unknown key`);
    keyids.push(s);
  }
  const threshold = int(m(o, 'threshold'), `${what}.threshold`, 1);
  if (threshold > keyids.length) schema(`${what}.threshold exceeds its keys`);
  return { keyids, threshold };
}

/** Parses and checks root metadata (§5.1): E_SCHEMA, then E_KEYID. */
export function parseRoot(v: JsonValue): Root {
  const o = obj(v, 'root');
  if (m(o, '_type') !== 'root') schema('_type must be root');
  const version = int(m(o, 'version'), 'version', 1);
  const expires = timestamp(m(o, 'expires'), 'expires');
  const keys = parseKeyMap(m(o, 'keys'), 'keys');
  const roles = obj(m(o, 'roles'), 'roles');
  const root = parseRole(m(roles, 'root'), keys, 'roles.root');
  const targets = parseRole(m(roles, 'targets'), keys, 'roles.targets');
  const xs = obj(m(o, 'x-shipside'), 'x-shipside');
  const logs: TrustedLog[] = [];
  for (const l of arr(m(xs, 'logs'), 'x-shipside.logs', 1, 8)) {
    const lo = obj(l, 'log');
    const service = m(lo, 'rekorV1');
    const origin = m(lo, 'origin');
    const key = point(m(lo, 'public'), 'log.public');
    if (service === undefined) {
      logs.push({ origin: str(origin, 'log.origin', 1), public: key });
    } else {
      if (service !== REKOR_V1_SERVICE || origin !== undefined) schema('expected rekorV1 service without origin');
      logs.push({ origin: REKOR_V1_SERVICE, public: key, isRekorV1: true });
    }
  }
  const shapes = parseHolderShapes(m(xs, 'holders'));
  // Appendix B.17: other schema checks, then key ids, then the registry checks.
  checkKeyIds(keys);
  const holders = shapes === null ? null : resolveHolders(shapes, keys, targets);
  return { version, expires, keys, roles: { root, targets }, logs, holders, raw: o };
}

type HolderShape = { id: string; keyids: string[]; rootOnly: boolean; recovery: boolean };

/** Shape of `x-shipside.holders` (first schema pass); null when absent. */
function parseHolderShapes(v: JsonValue | undefined): HolderShape[] | null {
  if (v === undefined) return null;
  const o = obj(v, 'x-shipside.holders');
  const out: HolderShape[] = [];
  for (const hid of Object.keys(o)) {
    if (!isId(hid)) schema('holder id must be an id');
    const ho = obj(o[hid], 'holder');
    const keyids: string[] = [];
    for (const k of arr(m(ho, 'keys'), 'holder.keys', 1, 2)) {
      const s = str(k, 'holder.keys[]');
      if (keyids.includes(s)) schema('holder.keys has duplicates');
      keyids.push(s);
    }
    const ro = m(ho, 'rootOnly');
    const rc = m(ho, 'recovery');
    out.push({
      id: hid,
      keyids,
      rootOnly: ro === undefined ? false : bool(ro, 'holder.rootOnly'),
      recovery: rc === undefined ? false : bool(rc, 'holder.recovery'),
    });
  }
  return out;
}

/** Registry checks of §3.1 (last schema pass, after key ids). */
function resolveHolders(shapes: HolderShape[], keys: KeyMap, targetsRole: Role): HolderRegistry {
  const holders = new Map<string, Holder>();
  const byPoint = new Map<string, string>();
  for (const h of shapes) {
    const points: string[] = [];
    for (const kid of h.keyids) {
      const key = keys.get(kid);
      if (key === undefined) schema('holder lists a key id absent from keys');
      const ph = hexEncode(key!.public);
      if (!points.includes(ph)) points.push(ph);
    }
    for (const ph of points) {
      const other = byPoint.get(ph);
      if (other !== undefined && other !== h.id) schema('a key is under two holders');
      byPoint.set(ph, h.id);
    }
    holders.set(h.id, { ...h, points });
  }
  for (const key of keys.values()) {
    if (!byPoint.has(hexEncode(key.public))) schema('a key is under no holder');
  }
  for (const kid of targetsRole.keyids) {
    const hid = byPoint.get(hexEncode(keys.get(kid)!.public))!;
    if (holders.get(hid)!.rootOnly) schema('a rootOnly holder key is in roles.targets');
  }
  return { holders, byPoint };
}

/** Parses and checks targets metadata (§5.2): E_SCHEMA, then E_KEYID. */
export function parseTargets(v: JsonValue): Targets {
  const o = obj(v, 'targets');
  if (m(o, '_type') !== 'targets') schema('_type must be targets');
  const version = int(m(o, 'version'), 'version', 1);
  const expires = timestamp(m(o, 'expires'), 'expires');
  const del = obj(m(o, 'delegations'), 'delegations');
  const keys = parseKeyMap(m(del, 'keys'), 'delegations.keys');
  const roles: DelegatedRole[] = [];
  // §5.2, Appendix B.15: unique role names, and no string twice among all roles' paths, so a
  // role can never hide behind another.
  const allPaths = new Set<string>();
  for (const r of arr(m(del, 'roles'), 'delegations.roles', 0, 64)) {
    const ro = obj(r, 'delegated role');
    const name = id(m(ro, 'name'), 'role.name');
    if (roles.some((x) => x.name === name)) schema('duplicate delegated role name');
    const role = parseRole(ro, keys, 'delegated role');
    const paths = arr(m(ro, 'paths'), 'role.paths', 1, 64).map((p) => str(p, 'role.paths[]'));
    for (const p of paths) {
      if (allPaths.has(p)) schema('a path appears more than once among delegated roles');
      allPaths.add(p);
    }
    const terminating = bool(m(ro, 'terminating'), 'role.terminating');
    const fr = m(ro, 'x-shipside-full-review');
    const fullReviewChannels =
      fr === undefined ? [] : arr(fr, 'role.x-shipside-full-review', 0, 16).map((c) => id(c, 'role.x-shipside-full-review[]'));
    roles.push({ name, ...role, paths, terminating, fullReviewChannels });
  }
  const xs = obj(m(o, 'x-shipside'), 'x-shipside');
  const builders: BuilderEntry[] = [];
  for (const b of arr(m(xs, 'builders'), 'x-shipside.builders', 0, 64)) {
    const bo = obj(b, 'builder');
    const bid = str(m(bo, 'id'), 'builder.id', 1, 256);
    if (builders.some((x) => x.id === bid)) schema('duplicate builder id');
    const products = arr(m(bo, 'products'), 'builder.products', 0, Infinity).map((p) => id(p, 'builder.products[]'));
    builders.push({ id: bid, products });
  }
  checkKeyIds(keys);
  return { version, expires, delegations: { keys, roles }, builders, raw: o };
}

const ARTIFACT_NAME_RE = /^[A-Za-z0-9._-]{1,128}$/;
const STATEMENT_MEMBERS = [
  '_type', 'product', 'channel', 'version', 'sequence', 'floor', 'artifacts', 'source', 'builder', 'predecessors', 'custom',
] as const;

/** Parses a release statement (§6). The schema is closed outside `custom`. */
export function parseStatement(v: JsonValue): Statement {
  const o = obj(v, 'statement');
  closed(o, STATEMENT_MEMBERS, 'statement');
  if (m(o, '_type') !== 'shipside/release/v1') schema('_type must be shipside/release/v1');
  const product = id(m(o, 'product'), 'product');
  const channel = id(m(o, 'channel'), 'channel');
  const version = str(m(o, 'version'), 'version', 1, 64);
  const sequence = int(m(o, 'sequence'), 'sequence', 1);
  const floor = int(m(o, 'floor'), 'floor', 0);
  if (floor > sequence) schema('floor exceeds sequence');

  const artifacts: Artifact[] = [];
  for (const a of arr(m(o, 'artifacts'), 'artifacts', 1, 64)) {
    const ao = obj(a, 'artifact');
    closed(ao, ['name', 'sha256', 'size'], 'artifact');
    const name = str(m(ao, 'name'), 'artifact.name');
    if (!ARTIFACT_NAME_RE.test(name) || name === '.' || name === '..') schema('bad artifact name');
    if (artifacts.some((x) => x.name === name)) schema('duplicate artifact name');
    artifacts.push({ name, sha256: hex(m(ao, 'sha256'), 'artifact.sha256', 32), size: int(m(ao, 'size'), 'artifact.size') });
  }

  const so = obj(m(o, 'source'), 'source');
  closed(so, ['repository', 'commit', 'previousCommit', 'ref'], 'source');
  const repository = str(m(so, 'repository'), 'source.repository', 9, 256);
  if (!repository.startsWith('https://')) schema('source.repository must start with https://');
  const commit = hex(m(so, 'commit'), 'source.commit', 20);
  const prev = m(so, 'previousCommit');
  const ref = str(m(so, 'ref'), 'source.ref', 0, 256);

  const bo = obj(m(o, 'builder'), 'builder');
  closed(bo, ['id', 'provenance'], 'builder');
  const builderId = str(m(bo, 'id'), 'builder.id', 1, 256);
  const provenance: { artifact: string; sha256: string }[] = [];
  for (const p of arr(m(bo, 'provenance'), 'builder.provenance', 0, 64)) {
    const po = obj(p, 'provenance');
    closed(po, ['artifact', 'sha256'], 'provenance');
    const artifact = str(m(po, 'artifact'), 'provenance.artifact');
    if (!artifacts.some((x) => x.name === artifact)) schema('provenance names an unknown artifact');
    provenance.push({ artifact, sha256: hex(m(po, 'sha256'), 'provenance.sha256', 32) });
  }

  const predecessors: string[] = [];
  for (const p of arr(m(o, 'predecessors'), 'predecessors', 0, 16)) {
    const s = hex(p, 'predecessors[]', 32);
    if (predecessors.includes(s)) schema('duplicate predecessor');
    predecessors.push(s);
  }
  let previousCommit: string;
  if (prev === '' && predecessors.length === 0) previousCommit = '';
  else previousCommit = hex(prev, 'source.previousCommit', 20);

  const customParsed = obj(m(o, 'custom'), 'custom');
  return {
    _type: 'shipside/release/v1',
    product,
    channel,
    version,
    sequence,
    floor,
    artifacts,
    source: { repository, commit, previousCommit, ref },
    builder: { id: builderId, provenance },
    predecessors,
    custom: canonicalize(customParsed),
    customParsed,
  };
}

/** §7.4 step 1: envelope shape (E_SCHEMA). */
export function parseEnvelope(v: JsonValue | undefined): Envelope {
  const o = obj(v, 'envelope');
  const payloadType = str(m(o, 'payloadType'), 'payloadType');
  const payload = str(m(o, 'payload'), 'payload');
  const signatures: SignatureEntry[] = [];
  for (const s of arr(m(o, 'signatures'), 'signatures', 1, 16)) {
    const so = obj(s, 'signature');
    signatures.push({ keyid: str(m(so, 'keyid'), 'signature.keyid'), sig: str(m(so, 'sig'), 'signature.sig') });
  }
  const rekor = obj(m(o, 'rekor'), 'rekor');
  return { payloadType, payload, signatures, rekor };
}

/** §7.5 step 1: Rekor proof shape (E_SCHEMA). */
export function parseRekorProof(o: JsonObject): RekorProof {
  const logIndex = int(m(o, 'logIndex'), 'rekor.logIndex');
  const leafIndex = int(m(o, 'leafIndex'), 'rekor.leafIndex');
  const treeSize = int(m(o, 'treeSize'), 'rekor.treeSize');
  const rootHash = hexDecodeOrNull(hex(m(o, 'rootHash'), 'rekor.rootHash', 32))!;
  const hashes = arr(m(o, 'hashes'), 'rekor.hashes', 0, 64).map((h) => hexDecodeOrNull(hex(h, 'rekor.hashes[]', 32))!);
  const body = b64DecodeOrNull(str(m(o, 'body'), 'rekor.body'));
  if (body === null) schema('rekor.body must be base64');
  const checkpoint = b64DecodeOrNull(str(m(o, 'checkpoint'), 'rekor.checkpoint'));
  if (checkpoint === null) schema('rekor.checkpoint must be base64');
  return { logIndex, leafIndex, treeSize, rootHash, hashes, body: body!, checkpoint: checkpoint! };
}

/** §7.3 step 1: bundle shape (E_SCHEMA). */
export function parseBundleParts(o: JsonObject): BundleParts {
  if (m(o, 'mediaType') !== BUNDLE_MEDIA_TYPE) schema('bad mediaType');
  const root = arr(m(o, 'root'), 'root', 0, 64);
  const targets = obj(m(o, 'targets'), 'targets');
  const release = obj(m(o, 'release'), 'release');
  return { root, targets, release };
}
