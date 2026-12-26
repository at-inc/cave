// `shipside trust init|bump|envelope|builder`: ceremony helpers. They write root and targets
// PAYLOADS for the signers to sign with their own tools, and assemble envelopes from the
// signatures that come back. They never sign: real keys never touch this tool.
//
// Draft layout (FORMAT §9):
//   trust/<root|targets>/<version>.payload.json          canonical draft payload to sign
//   trust/<root|targets>/sigs/<version>/<keyid>.json     {"keyid","sig"} from the signers
//   trust/<root|targets>/<version>.rekor.json            its Rekor proof (shipside rekor upload --kind ...)
// `trust envelope` then writes trust/<kind>/<version>.json, the envelope with its proof.

import { join } from 'node:path';
import {
  formatTimestamp,
  REKOR_V1_SERVICE,
  hexDecodeOrNull,
  isHex,
  isValidPoint,
  parseCanonicalPayload,
  parseRoot,
  parseTargets,
  signingDigest,
  TUF_PAYLOAD_TYPE,
  b64Encode,
  type Root,
  type Targets,
} from '@shipside/verify';
import { devKeyObject, DEV_LOG_ORIGIN, devPoint, keyIdOf, type KeyObject, pointOf } from './keys.js';
import { canonicalText, codeOf, delegationProblem, Ledger, readShipside, validSignatures, writeJson } from './ledger.js';
import { holderChanges, holderHistory, holderMap, holderRules, registryOf, registryProblem, signedHolders, type Registry } from './holders.js';
import { b64DecodeOrNull, checkHolderRules, verifyDerOverDigest } from '@shipside/verify';
import {
  checkId,
  die,
  exists,
  flag,
  HEX40_RE,
  HEX64_RE,
  ID_RE,
  int,
  list,
  need,
  needInt,
  note,
  nowSeconds,
  opts,
  readBytes,
  str,
  text,
  usage,
  utf8,
  writeFile,
  type OptSpec,
  type Opts,
} from './util.js';

export const SPEC_VERSION = '1.0.31';
const DAY = 86400;
const MAX_ROOT_DAYS = 730;
const MAX_TARGETS_DAYS = 365;

/** Paths of a draft root or targets version (FORMAT §9). */
export function draftPaths(ledger: string, kind: 'root' | 'targets', version: number) {
  const base = join(ledger, 'trust', kind);
  return {
    payload: join(base, `${version}.payload.json`),
    sigs: join(base, 'sigs', String(version)),
    rekor: join(base, `${version}.rekor.json`),
    envelope: join(base, `${version}.json`),
  };
}

function expiresIn(days: number, max: number, what: string): string {
  if (days < 1 || days > max) usage(`${what} expiry must be 1 to ${max} days (DESIGN D3)`);
  return formatTimestamp(Math.floor(nowSeconds() / DAY) * DAY + days * DAY);
}

/** True when a root lists only dev keys and only dev logs: the only roots dev tooling serves. */
export function isDevRoot(root: Root): boolean {
  for (const k of root.keys.values()) if (k.hardware !== 'dev') return false;
  return root.logs.every((l) => l.origin.startsWith('shipside-dev-log'));
}

function loadKey(spec: string): KeyObject {
  // A key object file (as the signer tools print it), or dev:<label>; a "+full" suffix marks the
  // key "x-shipside-review": "full" (used where the signer reviews fully and rebuilds, FORMAT §3.1).
  if (spec.endsWith('+full')) return { ...loadKey(spec.slice(0, -5)), 'x-shipside-review': 'full' } as KeyObject;
  if (spec.startsWith('dev:')) return devKeyObject(spec.slice(4));
  const k = readShipside<KeyObject>(spec);
  pointOf(k);
  if (k.keytype !== 'ecdsa' || k.scheme !== 'ecdsa-sha2-nistp256') die(`${spec}: not an ecdsa-sha2-nistp256 key object`);
  if (k['x-shipside-hardware'] === 'dev') note(`warning: ${spec} is a dev key`);
  return k;
}

function keySpecs(o: Opts, name: string): KeyObject[] {
  return list(o, name).map(loadKey);
}

function addKeys(map: Record<string, KeyObject>, keys: KeyObject[]): string[] {
  const ids: string[] = [];
  for (const k of keys) {
    const id = keyIdOf(k);
    map[id] = k;
    if (!ids.includes(id)) ids.push(id);
  }
  return ids;
}

function role(keyids: string[], threshold: number, what: string, holders = keyids.length) {
  if (keyids.length < 1 || keyids.length > 16) usage(`${what} needs 1 to 16 keys`);
  if (threshold < 1 || threshold > keyids.length) usage(`${what} threshold must be 1 to ${keyids.length}`);
  if (threshold > holders) usage(`${what} threshold ${threshold} exceeds its ${holders} holders: it could never be met (thresholds count holders)`);
  if (threshold < 2) note(`warning: ${what} threshold ${threshold}: one key is never enough for production (DESIGN D1)`);
  return { keyids: [...keyids].sort(), threshold };
}

function parseLogs(o: Opts): { origin: string; public: string }[] {
  const logs: { origin: string; public: string }[] = [];
  if (flag(o, 'dev-log')) logs.push({ origin: DEV_LOG_ORIGIN, public: hexOfPoint(devPoint('log')) });
  for (const l of list(o, 'log')) {
    // ORIGIN=<130 hex point>
    const i = l.lastIndexOf('=');
    if (i <= 0) usage('--log takes ORIGIN=<130-hex P-256 point>');
    const origin = l.slice(0, i);
    const pub = l.slice(i + 1);
    const p = hexDecodeOrNull(pub);
    if (p === null || !isValidPoint(p)) usage(`--log ${origin}: not a 130-hex P-256 point`);
    if (!/^[\x20-\x7e]+$/.test(origin)) usage('log origin must be printable ASCII');
    logs.push({ origin, public: pub });
  }
  return logs;
}

function hexOfPoint(p: Uint8Array): string {
  return Buffer.from(p).toString('hex');
}

const ROOT_OPTS: OptSpec = {
  ledger: { type: 'string' },
  key: { type: 'string', multiple: true },
  holder: { type: 'string', multiple: true },
  'add-key': { type: 'string', multiple: true },
  'remove-key': { type: 'string', multiple: true },
  'replace-key': { type: 'string', multiple: true },
  recover: { type: 'string', multiple: true },
  'remove-holder': { type: 'string', multiple: true },
  'root-only': { type: 'string', multiple: true },
  threshold: { type: 'string' },
  'root-threshold': { type: 'string' },
  'targets-threshold': { type: 'string' },
  log: { type: 'string', multiple: true },
  'rekor-v1': { type: 'string' },
  'remove-rekor-v1': { type: 'boolean' },
  'dev-log': { type: 'boolean' },
  'remove-log': { type: 'string', multiple: true },
  days: { type: 'string' },
  force: { type: 'boolean' },
  channel: { type: 'string' },
};

const TARGETS_OPTS: OptSpec = {
  ledger: { type: 'string' },
  role: { type: 'string' },
  'role-key': { type: 'string', multiple: true },
  'role-threshold': { type: 'string' },
  'role-path': { type: 'string', multiple: true },
  'role-full-review': { type: 'string', multiple: true },
  undelegate: { type: 'string', multiple: true },
  builder: { type: 'string', multiple: true },
  'revoke-builder': { type: 'string', multiple: true },
  'product-policy': { type: 'string', multiple: true },
  'remove-product-policy': { type: 'string', multiple: true },
  days: { type: 'string' },
  force: { type: 'boolean' },
  channel: { type: 'string' },
};

/** The channel the metadata is bound to (FORMAT §8.1): required, and never changed by a bump. */
function channelFor(o: Opts, base: any): string {
  const c = checkId(need(o, 'channel'), '--channel');
  const prev = base?.['x-shipside']?.channel;
  if (prev !== undefined && prev !== c) die(`version ${base.version} is bound to channel ${prev}; a bump cannot change it to ${c}`);
  return c;
}

function writePayload(ledger: string, kind: 'root' | 'targets', payload: any, force: boolean): void {
  const parse = kind === 'root' ? parseRoot : parseTargets;
  const bytes = utf8(canonicalText(payload));
  try {
    parse(parseCanonicalPayload(bytes));
  } catch (e) {
    die(`refusing to write an invalid ${kind} payload: ${codeOf(e)}`);
  }
  if (kind === 'targets') {
    const dp = delegationProblem(payload.delegations.roles);
    if (dp) die(`refusing to write targets: ${dp} (FORMAT B.15)`);
  } else {
    const rp = registryProblem(payload);
    if (rp) die(`refusing to write root: ${rp} (FORMAT §3.1)`);
  }
  const path = draftPaths(ledger, kind, payload.version).payload;
  if (exists(path) && !force) die(`${path} exists (use --force to overwrite)`);
  if (exists(join(ledger, 'trust', kind, `${payload.version}.json`))) die(`trust/${kind}/${payload.version}.json is already published`);
  writeFile(path, bytes);
  const digest = signingDigest(TUF_PAYLOAD_TYPE, bytes);
  note(`wrote ${path}`);
  process.stdout.write(`${kind} ${payload.version} signing digest ${Buffer.from(digest).toString('hex')}\n`);
}

/** Holder id of an auto-registered key (one holder per key, for --key). */
const autoHolder = (kid: string) => `k-${kid.slice(0, 12)}`;

function specList(v: string): KeyObject[] {
  return v.split(',').map((x) => x.trim()).filter(Boolean).map(loadKey);
}

function splitId(v: string, opt: string): [string, string] {
  const i = v.indexOf('=');
  if (i <= 0) usage(`--${opt} takes ID=...`);
  return [checkId(v.slice(0, i), `--${opt} holder id`), v.slice(i + 1)];
}

/**
 * Builds a root payload with a holder registry (FORMAT §3.1). Holders:
 *   --holder ID=KEY[,KEY2]     set holder ID's keys (new holder, or replace all of its keys)
 *   --key KEY                  a key that is its own holder (k-<key id prefix>)
 *   --add-key ID=KEY           add a (second) key to holder ID
 *   --remove-key ID=KEY|KEYID  remove one key of holder ID
 *   --replace-key ID=OLD,NEW   replace one key of holder ID (OLD as a key file or key id)
 *   --recover ID=KEY[,KEY2]    replace every key of holder ID without its consent; marks "recovery": true
 *   --remove-holder ID         remove holder ID and its keys
 *   --root-only ID             holder ID's keys appear only in roles.root (break-glass)
 * roles.root lists every registered key; roles.targets the keys of holders that are not rootOnly.
 * Thresholds count holders.
 */
function rootPayload(o: Opts, base?: any): any {
  const keys: Record<string, KeyObject> = base ? { ...(base.keys as Record<string, KeyObject>) } : {};
  let reg: Registry;
  if (base) {
    const r = registryOf(base);
    reg = r ? JSON.parse(JSON.stringify(r)) : Object.fromEntries(Object.keys(base.keys).map((kid) => [autoHolder(kid), { keys: [kid] }]));
    // A recovery marker records one root change; it does not carry over.
    for (const h of Object.values(reg)) delete h.recovery;
  } else reg = {};
  const holderOfKid = (kid: string) => Object.keys(reg).find((h) => reg[h]!.keys.includes(kid));
  const holderOfPoint = (k: KeyObject) => {
    const p = hexOfPoint(pointOf(k));
    return Object.keys(reg).find((h) => reg[h]!.keys.some((kid) => keys[kid] && hexOfPoint(pointOf(keys[kid]!)) === p));
  };
  const put = (k: KeyObject) => {
    const kid = keyIdOf(k);
    keys[kid] = k;
    return kid;
  };
  const resolveKid = (id: string, spec: string): string => {
    if (/^[0-9a-f]{64}$/.test(spec)) return spec;
    const p = hexOfPoint(pointOf(loadKey(spec)));
    const kid = reg[id]?.keys.find((x) => keys[x] && hexOfPoint(pointOf(keys[x]!)) === p);
    return kid ?? die(`holder ${id} has no key ${spec}`);
  };
  const legacy = keySpecs(o, 'key');
  if (base && legacy.length) {
    // Replace the whole key set; keys already registered keep their holder (no moves).
    const keep = new Set<string>();
    for (const k of legacy) {
      const h = holderOfPoint(k) ?? autoHolder(keyIdOf(k));
      keep.add(h);
      reg[h] ??= { keys: [] };
      const kid = put(k);
      if (!reg[h]!.keys.includes(kid) && !reg[h]!.keys.some((x) => keys[x] && hexOfPoint(pointOf(keys[x]!)) === hexOfPoint(pointOf(k)))) reg[h]!.keys.push(kid);
    }
    for (const h of Object.keys(reg)) {
      if (!keep.has(h)) delete reg[h];
      else reg[h]!.keys = reg[h]!.keys.filter((kid) => legacy.some((k) => hexOfPoint(pointOf(k)) === hexOfPoint(pointOf(keys[kid]!))));
    }
  } else for (const k of legacy) reg[autoHolder(keyIdOf(k))] = { keys: [put(k)] };
  // A key claimed by a holder leaves any other holder: allowed only while the previous root has
  // no registry (its keys are then their own, virtual holders); with a registry it would be a move.
  const claim = (id: string, kid: string) => {
    const p = hexOfPoint(pointOf(keys[kid]!));
    for (const [h, e] of Object.entries(reg)) {
      if (h === id) continue;
      const hit = e.keys.filter((x) => keys[x] && hexOfPoint(pointOf(keys[x]!)) === p);
      if (!hit.length) continue;
      if (base && registryOf(base)) die(`key ${kid.slice(0, 16)}... belongs to holder ${h}: keys never move between holders (FORMAT §7.3 step 2.5)`);
      e.keys = e.keys.filter((x) => !hit.includes(x));
      if (!e.keys.length) delete reg[h];
    }
  };
  for (const v of list(o, 'holder')) {
    const [id, specs] = splitId(v, 'holder');
    const kids = specList(specs).map(put);
    for (const kid of kids) claim(id, kid);
    reg[id] = { ...(reg[id] ?? {}), keys: kids };
  }
  for (const v of list(o, 'add-key')) {
    const [id, spec] = splitId(v, 'add-key');
    if (!reg[id]) die(`no holder ${id}`);
    const kid = put(loadKey(spec));
    claim(id, kid);
    if (!reg[id]!.keys.includes(kid)) reg[id]!.keys.push(kid);
  }
  for (const v of list(o, 'remove-key')) {
    const [id, spec] = splitId(v, 'remove-key');
    if (!reg[id]) die(`no holder ${id}`);
    const kid = resolveKid(id, spec);
    reg[id]!.keys = reg[id]!.keys.filter((x) => x !== kid);
    if (!reg[id]!.keys.length) die(`holder ${id} would have no key left; use --remove-holder ${id}`);
  }
  for (const v of list(o, 'replace-key')) {
    const [id, pair] = splitId(v, 'replace-key');
    const [oldSpec, newSpec] = pair.split(',');
    if (!reg[id] || !oldSpec || !newSpec) usage('--replace-key ID=OLD,NEW');
    const oldKid = resolveKid(id, oldSpec);
    reg[id]!.keys = [...reg[id]!.keys.filter((x) => x !== oldKid), put(loadKey(newSpec))];
  }
  for (const v of list(o, 'recover')) {
    const [id, specs] = splitId(v, 'recover');
    if (!reg[id]) die(`no holder ${id} to recover`);
    reg[id] = { ...reg[id], keys: specList(specs).map(put), recovery: true };
  }
  for (const id of list(o, 'remove-holder')) {
    if (!reg[id]) die(`no holder ${id}`);
    delete reg[id];
  }
  for (const id of list(o, 'root-only')) {
    if (!reg[checkId(id, '--root-only')]) die(`no holder ${id}`);
    reg[id]!.rootOnly = true;
  }
  // Keys: exactly the registered ones.
  const used = new Set(Object.values(reg).flatMap((h) => h.keys));
  for (const kid of Object.keys(keys)) if (!used.has(kid)) delete keys[kid];
  if (!Object.keys(reg).length) usage('the root needs holders: --holder ID=KEY[,KEY2] (or --key KEY)');
  const rootIds = [...used];
  const targetsIds = Object.values(reg).filter((h) => h.rootOnly !== true).flatMap((h) => h.keys);
  const holdersIn = (ids: string[]) => new Set(ids.map((kid) => Object.keys(reg).find((h) => reg[h]!.keys.includes(kid)))).size;
  const thr = int(o, 'threshold', 1);
  const rt = int(o, 'root-threshold', 1) ?? thr ?? base?.roles.root.threshold ?? usage('--threshold or --root-threshold is required');
  const tt = int(o, 'targets-threshold', 1) ?? thr ?? base?.roles.targets.threshold ?? usage('--threshold or --targets-threshold is required');
  let logs = base ? [...base['x-shipside'].logs] : [];
  const removed = list(o, 'remove-log');
  logs = logs.filter((l: any) => l.rekorV1 ? !flag(o, 'remove-rekor-v1') : !removed.includes(l.origin));
  const rekorKey = str(o, 'rekor-v1');
  if (rekorKey !== undefined) {
    const point = hexDecodeOrNull(rekorKey);
    if (!point || !isValidPoint(point)) usage('--rekor-v1 takes a 130-hex P-256 point');
    if (logs.some((l: any) => l.rekorV1)) usage('already listed, use --remove-rekor-v1 to replace the key');
    logs.push({ rekorV1: REKOR_V1_SERVICE, public: rekorKey });
  }
  for (const l of parseLogs(o)) if (!logs.some((x: any) => x.origin === l.origin)) logs.push(l);
  if (!logs.length) usage('the root needs at least one log: --log ORIGIN=POINT, --rekor-v1 POINT or --dev-log');
  const days = int(o, 'days', 1) ?? 365;
  const sortedReg: Registry = Object.fromEntries(Object.keys(reg).sort().map((h) => [h, { ...reg[h]!, keys: [...reg[h]!.keys].sort() }]));
  const xs = { ...(base ? base['x-shipside'] : {}), logs, channel: channelFor(o, base), holders: sortedReg };
  return {
    _type: 'root',
    spec_version: SPEC_VERSION,
    version: base ? base.version + 1 : 1,
    expires: expiresIn(days, MAX_ROOT_DAYS, 'root'),
    consistent_snapshot: false,
    keys,
    roles: {
      ...(base ? base.roles : {}),
      root: role(rootIds, rt, 'roles.root', holdersIn(rootIds)),
      targets: role(targetsIds, tt, 'roles.targets', holdersIn(targetsIds)),
    },
    'x-shipside': xs,
  };
}

/** What a new root still needs (FORMAT §7.3 steps 2.4-2.5, §8.3 item 4), as lines to print. */
export function rootRequirements(base: any | undefined, P: any, sigs: { keyid: string; sig: string }[], digest: Uint8Array, history?: Map<string, string>, usedIds?: Set<string>): { lines: string[]; complete: boolean; problems: string[] } {
  const lines: string[] = [];
  let complete = true;
  const thresholdLine = (what: string, R: any) => {
    const hm = holderMap(R);
    const got = signedHolders(sigs, R.roles.root.keyids, R.keys, digest, hm).holders.size;
    const all = [...new Set(R.roles.root.keyids.map((kid: string) => hm.get(hexOfPoint(pointOf(R.keys[kid])))))].join(', ');
    if (got < R.roles.root.threshold) complete = false;
    lines.push(`${what}: ${got} of ${R.roles.root.threshold} holders (${all})`);
  };
  if (base) thresholdLine(`old threshold (root ${base.version} root role)`, base);
  thresholdLine(`new threshold (root ${P.version} root role)`, P);
  for (const c of base ? holderChanges(base, P) : []) {
    const parts = [
      c.newHolder ? 'new holder' : c.gone ? 'holder removed' : '',
      c.added.length ? `adds ${c.added.map((k) => k.slice(0, 16)).join(', ')}` : '',
      c.removed.length ? `removes ${c.removed.map((k) => k.slice(0, 16)).join(', ')}` : '',
      c.recovery ? 'RECOVERY (replaces every key without the holder\'s consent)' : '',
      c.rootOnly ? 'root-only' : '',
    ].filter(Boolean);
    lines.push(`holder ${c.holder}: ${parts.join('; ')}`);
  }
  const hr = holderRules(base, P, sigs, digest, history, usedIds);
  for (const n of hr.needed) lines.push(`still needed: ${n}`);
  for (const p of hr.problems) lines.push(`PROBLEM: ${p}`);
  if (hr.needed.length || hr.problems.length) complete = false;
  return { lines, complete, problems: hr.problems };
}

/** Checks a builder entry against FORMAT §5.3. Returns a description of the first problem. */
export function builderProblem(b: any): string | undefined {
  if (typeof b !== 'object' || b === null) return 'not an object';
  if (typeof b.id !== 'string' || b.id.length < 1 || b.id.length > 256) return 'id must be 1 to 256 bytes';
  if (!Array.isArray(b.products) || !b.products.every((p: unknown) => typeof p === 'string' && /^[a-z0-9][a-z0-9-]{0,63}$/.test(p))) return 'products must be ids';
  if (b.kind === 'github-actions') {
    const g = b.github;
    if (!g || typeof g.workflow !== 'string' || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/\.github\/workflows\/[A-Za-z0-9_.-]+\.ya?ml$/.test(g.workflow)) return 'github.workflow must be owner/repo/.github/workflows/<file>';
    if (typeof g.commit !== 'string' || !HEX40_RE.test(g.commit)) return 'github.commit must be 40 hex';
    if (b.id !== `github:${g.workflow}@${g.commit}`) return 'id must be github:<workflow>@<commit>';
    if (g.issuer !== 'https://token.actions.githubusercontent.com') return 'github.issuer must be https://token.actions.githubusercontent.com';
    if (g.runnerEnvironment !== 'github-hosted') return 'github.runnerEnvironment must be github-hosted';
    if (g.sigstore !== 'github' && g.sigstore !== 'public-good') return 'github.sigstore must be github or public-good';
    if (!Array.isArray(g.modes) || g.modes.length < 1 || g.modes.length > 4) return 'github.modes must list 1 to 4 {runner, docker} modes';
    const seen = new Set<string>();
    for (const m of g.modes) {
      if (!m || typeof m.runner !== 'string' || !/^[a-z0-9][a-z0-9.-]{0,63}$/.test(m.runner) || typeof m.docker !== 'boolean') return 'github.modes entries must be {"runner": <label>, "docker": true|false}';
      const k = `${m.runner}/${m.docker}`;
      if (seen.has(k)) return 'github.modes has a duplicate mode';
      seen.add(k);
    }
    return undefined;
  }
  if (b.kind === 'dsse-key') {
    const d = b.dsse;
    if (!d || typeof d.image !== 'string' || !HEX64_RE.test(d.image)) return 'dsse.image must be 64 hex';
    const m = /^dsse:([a-z0-9][a-z0-9-]{0,63})@([0-9a-f]{64})$/.exec(b.id);
    if (!m || m[2] !== d.image) return 'id must be dsse:<name>@<dsse.image>';
    if (!Array.isArray(d.keys) || d.keys.length < 1 || d.keys.length > 16) return 'dsse.keys must list 1 to 16 points';
    for (const k of d.keys) {
      const p = typeof k === 'string' ? hexDecodeOrNull(k) : null;
      if (p === null || !isValidPoint(p)) return 'dsse.keys must be 130-hex P-256 points';
    }
    if (!Number.isSafeInteger(d.threshold) || d.threshold < 1 || d.threshold > d.keys.length) return 'dsse.threshold must be 1 to the number of keys';
    return undefined;
  }
  return 'kind must be github-actions or dsse-key';
}

// What signer tools accept in a rebuild policy (FORMAT §5.4; the Swift signer's RebuildPolicy.parse).
const REBUILD_MEMBERS = new Set(['channel', 'sequence', 'product', 'version']);
const REBUILD_PASSTHROUGH = new Set(['PATH', 'HOME', 'TMPDIR', 'DOCKER_HOST', 'DOCKER_CONFIG', 'USER', 'SOURCE_DATE_EPOCH']);
const isCheckoutPath = (p: unknown) => typeof p === 'string' && p.length > 0 && !p.startsWith('/') && p.split('/').every((c) => c !== '' && c !== '..');

/** Checks a product policy (`x-shipside.products.<product>`) against FORMAT §5.4. Returns the first problem. */
export function productPolicyProblem(p: any): string | undefined {
  if (typeof p !== 'object' || p === null || Array.isArray(p)) return 'not an object';
  for (const k of Object.keys(p)) if (k !== 'rebuild') return `unknown member ${k} (only rebuild)`;
  const r = p.rebuild;
  if (r === undefined) return 'missing rebuild';
  if (typeof r !== 'object' || r === null || Array.isArray(r)) return 'rebuild is not an object';
  for (const k of Object.keys(r)) if (!['channels', 'command', 'env', 'compare'].includes(k)) return `unknown member rebuild.${k}`;
  if (!Array.isArray(r.channels) || !r.channels.every((c: unknown) => typeof c === 'string' && ID_RE.test(c))) return 'rebuild.channels must list channel ids';
  if (new Set(r.channels).size !== r.channels.length) return 'rebuild.channels has a duplicate';
  if (!Array.isArray(r.command) || r.command.length < 1 || !r.command.every((c: unknown) => typeof c === 'string' && c.length > 0)) return 'rebuild.command must be a non-empty argv array';
  if (r.env !== undefined) {
    if (typeof r.env !== 'object' || r.env === null || Array.isArray(r.env)) return 'rebuild.env is not an object';
    for (const [name, member] of Object.entries(r.env)) {
      if (!/^[A-Z_][A-Z0-9_]*$/.test(name)) return `rebuild.env: bad variable name ${name}`;
      if (REBUILD_PASSTHROUGH.has(name)) return `rebuild.env must not map ${name}, which comes from the signer's environment`;
      if (typeof member !== 'string' || !REBUILD_MEMBERS.has(member)) return `rebuild.env.${name} must name channel, sequence, product or version`;
    }
  }
  const c = r.compare;
  if (typeof c !== 'object' || c === null || Array.isArray(c)) return 'rebuild.compare is not an object';
  if (c.kind === 'nitro-pcrs') {
    for (const k of Object.keys(c)) if (k !== 'kind' && k !== 'path') return `unknown member rebuild.compare.${k}`;
    if (!isCheckoutPath(c.path)) return 'rebuild.compare.path must be a relative path inside the checkout';
    return undefined;
  }
  if (c.kind === 'sha256') {
    for (const k of Object.keys(c)) if (k !== 'kind' && k !== 'artifacts') return `unknown member rebuild.compare.${k}`;
    if (typeof c.artifacts !== 'object' || c.artifacts === null || Array.isArray(c.artifacts) || !Object.keys(c.artifacts).length) return 'rebuild.compare.artifacts must map artifact names to paths';
    for (const [name, path] of Object.entries(c.artifacts)) if (!isCheckoutPath(path)) return `rebuild.compare.artifacts.${name} must be a relative path inside the checkout`;
    return undefined;
  }
  return 'rebuild.compare.kind must be nitro-pcrs or sha256';
}

/** Delegated keys must be registered (by point) under a holder of the root that is not rootOnly. */
function delegationKeyProblem(t: any, root: any): string | undefined {
  if (!registryOf(root)) return undefined;
  const hm = holderMap(root);
  const reg = registryOf(root)!;
  for (const r of t.delegations.roles) {
    for (const kid of r.keyids) {
      const k = t.delegations.keys[kid];
      if (!k) return `role ${r.name}: key ${kid.slice(0, 16)}... is not in delegations.keys`;
      const h = hm.get(hexOfPoint(pointOf(k)));
      if (!h) return `role ${r.name}: key ${kid.slice(0, 16)}... is not registered under any holder of root ${root.version}`;
      if (reg[h]?.rootOnly === true) return `role ${r.name}: key ${kid.slice(0, 16)}... belongs to root-only holder ${h}`;
    }
  }
  return undefined;
}

function targetsPayload(o: Opts, base: any | undefined, root: any): any {
  const t = base
    ? JSON.parse(JSON.stringify(base))
    : { _type: 'targets', spec_version: SPEC_VERSION, version: 0, targets: {}, delegations: { keys: {}, roles: [] }, 'x-shipside': { builders: [] } };
  t.version += 1;
  t['x-shipside'].channel = channelFor(o, base);
  t.expires = expiresIn(int(o, 'days', 1) ?? 180, MAX_TARGETS_DAYS, 'targets');
  for (const name of list(o, 'undelegate')) t.delegations.roles = t.delegations.roles.filter((r: any) => r.name !== name);
  const name = str(o, 'role');
  if (name !== undefined) {
    checkId(name, '--role');
    const keys = keySpecs(o, 'role-key');
    if (!keys.length) usage('--role needs --role-key FILE|dev:<label> (repeatable)');
    const ids = addKeys(t.delegations.keys, keys);
    const hm = holderMap(root);
    const holders = new Set(keys.map((k) => hm.get(hexOfPoint(pointOf(k))) ?? hexOfPoint(pointOf(k)))).size;
    const r = role(ids, needInt(o, 'role-threshold', 1), `role ${name}`, holders);
    const paths = list(o, 'role-path');
    const prev = t.delegations.roles.find((x: any) => x.name === name);
    const fullReview = list(o, 'role-full-review').map((c) => checkId(c, '--role-full-review'));
    const entry: any = { name, keyids: r.keyids, threshold: r.threshold, paths: paths.length ? [...new Set(paths)] : [name], terminating: true };
    const fr = fullReview.length ? [...new Set(fullReview)].sort() : prev?.['x-shipside-full-review'];
    if (fr) entry['x-shipside-full-review'] = fr;
    // Never produce duplicate delegations (FORMAT B.15): a product may be in one role only.
    for (const other of t.delegations.roles) {
      if (other.name === name) continue;
      const clash = entry.paths.find((p: string) => other.paths.includes(p));
      if (clash) die(`product ${clash} is already delegated to role ${other.name}; --undelegate ${other.name} or change its paths first`);
    }
    const i = t.delegations.roles.findIndex((x: any) => x.name === name);
    if (i >= 0) t.delegations.roles[i] = entry;
    else t.delegations.roles.push(entry);
  }
  for (const id of list(o, 'revoke-builder')) t['x-shipside'].builders = t['x-shipside'].builders.filter((b: any) => b.id !== id);
  for (const f of list(o, 'builder')) {
    const b = f.trim().startsWith('{') ? JSON.parse(f) : readShipside(f);
    const p = builderProblem(b);
    if (p) die(`builder entry ${f}: ${p}`);
    const i = t['x-shipside'].builders.findIndex((x: any) => x.id === b.id);
    if (i >= 0) t['x-shipside'].builders[i] = b;
    else t['x-shipside'].builders.push(b);
  }
  // Product policies (FORMAT §5.4): read by signer tools, so they ride in the signed targets.
  for (const id of list(o, 'remove-product-policy')) {
    checkId(id, '--remove-product-policy');
    const pm = t['x-shipside'].products;
    if (!pm?.[id]) die(`--remove-product-policy ${id}: targets ${t.version - 1} has no policy for ${id}`);
    delete pm[id];
    if (!Object.keys(pm).length) delete t['x-shipside'].products;
  }
  for (const spec of list(o, 'product-policy')) {
    const eq = spec.indexOf('=');
    if (eq < 1) usage('--product-policy PRODUCT=FILE');
    const id = checkId(spec.slice(0, eq), '--product-policy');
    const f = spec.slice(eq + 1);
    const p = f.trim().startsWith('{') ? JSON.parse(f) : readShipside(f);
    const problem = productPolicyProblem(p);
    if (problem) die(`product policy ${id} (${f}): ${problem}`);
    (t['x-shipside'].products ??= {})[id] = p;
  }
  for (const [id, p] of Object.entries<any>(t['x-shipside'].products ?? {})) {
    const ch = t['x-shipside'].channel;
    if (!p.rebuild.channels.includes(ch)) note(`note: the ${id} rebuild policy does not list this targets' channel ${ch}, so signers may skip the rebuild`);
    if (!t.delegations.roles.some((r: any) => r.paths.includes(id))) note(`note: no role is delegated product ${id}; its policy has no effect yet`);
  }
  // Drop keys no role uses any more.
  const used = new Set<string>(t.delegations.roles.flatMap((r: any) => r.keyids));
  for (const id of Object.keys(t.delegations.keys)) if (!used.has(id)) delete t.delegations.keys[id];
  const kp = delegationKeyProblem(t, root);
  if (kp) die(`refusing to write targets ${t.version}: ${kp} (FORMAT §3.1, §7.3 step 3)`);
  return t;
}

function latestPayload(ledger: string, kind: 'root' | 'targets'): any | undefined {
  const l = new Ledger(ledger);
  const list = kind === 'root' ? l.roots() : l.targetsVersions();
  if (!list.length) return undefined;
  return JSON.parse(text(list[list.length - 1]!.opened.payload));
}

/** Verifies staged signatures and writes trust/<kind>/<version>.json. */
function envelope(o: Opts): void {
  const ledger = need(o, 'ledger');
  const kind = need(o, 'kind') as 'root' | 'targets';
  if (kind !== 'root' && kind !== 'targets') usage('--kind root|targets');
  const version = needInt(o, 'version', 1);
  const st = trustSubject(ledger, kind, version);
  const lines: string[] = [];
  let ok = true;
  const all = new Map<string, { keyid: string; sig: string }>();
  for (const c of st.checks) {
    const v = validSignatures(st.sigs, c.role, c.keys, st.digest, c.holders);
    lines.push(`${c.name}: ${v.distinct} of ${c.role.threshold} holders`);
    if (v.distinct < c.role.threshold) ok = false;
    for (const s of v.valid) all.set(`${s.keyid}/${s.sig}`, s);
  }
  if (kind === 'root') {
    // Holder rules (FORMAT §7.3 step 2.5): proof of possession, no moves, consent or recovery.
    const prior = new Ledger(ledger).roots().filter((r) => r.version < version).map((r) => r.opened.value);
    const ph = holderHistory(prior);
    const req = rootRequirements(st.prevRoot, st.value, st.sigs, st.digest, ph.byPoint, ph.ids);
    for (const l of req.lines) if (/^(still needed|PROBLEM|holder )/.test(l)) lines.push(l);
    if (!req.complete) ok = false;
    // And exactly as the verifiers check it.
    if (st.prevRoot) {
      const hr = checkHolderRules(parseRoot(parseCanonicalPayload(utf8(canonicalText(st.prevRoot)))), parseRoot(parseCanonicalPayload(st.payload)), st.sigs, st.digest, { byPoint: ph.byPoint, removedIds: ph.removedIds });
      if (!hr.ok) {
        lines.push(`holder rules (verifier): ${hr.rule}: ${hr.detail}`);
        ok = false;
      }
    }
    // Proofs of possession are signatures by keys outside any role check: keep them too.
    const pk: Record<string, any> = st.value.keys ?? {};
    for (const s of st.sigs) {
      const k = pk[s.keyid];
      const der = k ? b64DecodeOrNull(s.sig) : null;
      if (k && der && verifyDerOverDigest(der, st.digest, pointOf(k))) all.set(`${s.keyid}/${s.sig}`, s);
    }
  }
  for (const l of lines) note(l);
  if (!ok && !flag(o, 'allow-below-threshold')) die(`${kind} ${version}: below threshold (${lines.join('; ')})`);
  const rekorPath = draftPaths(ledger, kind, version).rekor;
  const rekor = exists(rekorPath) ? readShipside(rekorPath) : undefined;
  if (!rekor && !flag(o, 'no-rekor')) die(`${rekorPath} is missing: run shipside rekor upload --kind ${kind} --version ${version} first`);
  const env: any = {
    payloadType: TUF_PAYLOAD_TYPE,
    payload: b64Encode(st.payload),
    signatures: [...all.values()].sort((a, b) => (a.keyid < b.keyid ? -1 : 1)),
  };
  if (rekor) env.rekor = rekor;
  const out = join(ledger, 'trust', kind, `${version}.json`);
  writeJson(out, env);
  note(`wrote ${out}`);
  process.stdout.write(`${lines.join('; ')}\n`);
}

export type TrustSubject = {
  kind: 'root' | 'targets';
  version: number;
  payload: Uint8Array;
  digest: Uint8Array;
  sigs: { keyid: string; sig: string }[];
  checks: { name: string; role: { keyids: string[]; threshold: number }; keys: Root['keys']; holders: Map<string, string> }[];
  rekorOut: string;
  dev: boolean;
  /** Payload values: this version and, for a root, the previous root (for the holder rules). */
  value: any;
  prevRoot?: any;
};

/** A staged root or targets payload, its signatures and the roles that must sign it. */
export function trustSubject(ledger: string, kind: 'root' | 'targets', version: number): TrustSubject {
  const paths = draftPaths(ledger, kind, version);
  const payload = readBytes(paths.payload);
  let value;
  try {
    value = parseCanonicalPayload(payload);
  } catch (e) {
    return die(`${paths.payload}: ${codeOf(e)}`);
  }
  const l = new Ledger(ledger);
  const sigs = l.sigFilesIn(paths.sigs).flatMap((f) => (f.entry ? [f.entry] : []));
  const checks: TrustSubject['checks'] = [];
  let dev: boolean;
  const plain = JSON.parse(text(payload));
  let prevRoot: any;
  if (kind === 'root') {
    const P = parseRoot(value);
    if (P.version !== version) die(`payload version ${P.version} is not ${version}`);
    checks.push({ name: `root ${version} (own root role)`, role: P.roles.root, keys: P.keys, holders: holderMap(plain) });
    dev = isDevRoot(P);
    if (version > 1) {
      const prev = l.roots().find((r) => r.version === version - 1);
      if (!prev) die(`trust/root/${version - 1}.json is missing`);
      prevRoot = prev.opened.value;
      checks.push({ name: `root ${version} (root ${version - 1} root role)`, role: prev.root.roles.root, keys: prev.root.keys, holders: holderMap(prevRoot) });
      dev = dev && isDevRoot(prev.root);
    }
  } else {
    const T: Targets = parseTargets(value);
    if (T.version !== version) die(`payload version ${T.version} is not ${version}`);
    const nr = l.newestRoot();
    const R = nr.root;
    checks.push({ name: `targets ${version} (root ${R.version} targets role)`, role: R.roles.targets, keys: R.keys, holders: holderMap(nr.opened.value) });
    dev = isDevRoot(R);
  }
  return { kind, version, payload, digest: signingDigest(TUF_PAYLOAD_TYPE, payload), sigs, checks, rekorOut: paths.rekor, dev, value: plain, ...(prevRoot ? { prevRoot } : {}) };
}

function builderCmd(argv: string[]): void {
  const kind = argv[0];
  const { values: o } = opts(argv.slice(1), {
    workflow: { type: 'string' },
    commit: { type: 'string' },
    products: { type: 'string' },
    sigstore: { type: 'string' },
    name: { type: 'string' },
    image: { type: 'string' },
    key: { type: 'string', multiple: true },
    threshold: { type: 'string' },
    mode: { type: 'string', multiple: true },
  });
  const products = need(o, 'products').split(',').map((p) => checkId(p.trim(), 'product'));
  let b: any;
  if (kind === 'github') {
    const workflow = need(o, 'workflow');
    const commit = need(o, 'commit');
    // --mode RUNNER or RUNNER,docker (repeatable): the build modes the signers approve (FORMAT §5.3).
    const modes = (list(o, 'mode').length ? list(o, 'mode') : ['ubuntu-24.04']).map((m) => {
      const [runner, extra, more] = m.split(',');
      if (!runner || more !== undefined || (extra !== undefined && extra !== 'docker')) usage('--mode RUNNER or RUNNER,docker');
      return { runner, docker: extra === 'docker' };
    });
    b = {
      id: `github:${workflow}@${commit}`,
      kind: 'github-actions',
      products,
      github: { workflow, commit, issuer: 'https://token.actions.githubusercontent.com', runnerEnvironment: 'github-hosted', modes, sigstore: str(o, 'sigstore') ?? 'github' },
    };
  } else if (kind === 'dsse') {
    const name = checkId(need(o, 'name'), '--name');
    const image = need(o, 'image');
    if (!isHex(image, 32)) usage('--image must be 64 hex');
    const keys = list(o, 'key').map((k) => Buffer.from(pointOf(loadKey(k))).toString('hex'));
    b = { id: `dsse:${name}@${image}`, kind: 'dsse-key', products, dsse: { image, keys, threshold: int(o, 'threshold', 1) ?? 1 } };
  } else {
    usage('trust builder github|dsse ...');
  }
  const p = builderProblem(b);
  if (p) die(`builder entry: ${p}`);
  process.stdout.write(canonicalText(b) + '\n');
}

export function trustMain(argv: string[]): void {
  const sub = argv[0];
  const rest = argv.slice(1);
  switch (sub) {
    case 'init': {
      const { values: o } = opts(rest, { ...ROOT_OPTS, ...TARGETS_OPTS, 'targets-days': { type: 'string' } });
      const ledger = need(o, 'ledger');
      const root = rootPayload(o);
      writePayload(ledger, 'root', root, flag(o, 'force'));
      // Targets v1 is checked against root v1 once that is published; stage it now.
      const tOpts = { ...o, days: o['targets-days'] };
      writePayload(ledger, 'targets', targetsPayload(tOpts, undefined, root), flag(o, 'force'));
      return;
    }
    case 'bump': {
      // `bump root|targets ...` or `bump --kind root|targets ...`
      const kind = rest[0] === '--kind' ? rest[1] : rest[0];
      const args = rest[0] === '--kind' ? rest.slice(2) : rest.slice(1);
      if (kind === 'root') {
        const { values: o } = opts(args, ROOT_OPTS);
        const ledger = need(o, 'ledger');
        const base = latestPayload(ledger, 'root') ?? die('no published root to bump; use trust init');
        const P = rootPayload(o, base);
        // Refuse what no signature can fix (moves, renames, dropped legacy keys, ...) before writing.
        const hh = holderHistory(new Ledger(ledger).roots().map((r) => r.opened.value));
        const history = hh.byPoint;
        const digest = signingDigest(TUF_PAYLOAD_TYPE, utf8(canonicalText(P)));
        const pre = rootRequirements(base, P, [], digest, history, hh.ids);
        if (pre.problems.length) die(`refusing root ${P.version}: ${pre.problems.join('; ')} (FORMAT §7.3 step 2.5)`);
        writePayload(ledger, 'root', P, flag(o, 'force'));
        // §8.3 item 4: which signatures this root needs.
        const req = rootRequirements(base, P, [], digest, history);
        process.stdout.write(`root ${P.version} needs:\n${req.lines.map((l) => `  ${l}`).join('\n')}\n`);
      } else if (kind === 'targets') {
        const { values: o } = opts(args, TARGETS_OPTS);
        const ledger = need(o, 'ledger');
        const root = latestPayload(ledger, 'root') ?? die('no published root: publish root 1 first');
        writePayload(ledger, 'targets', targetsPayload(o, latestPayload(ledger, 'targets'), root), flag(o, 'force'));
      } else usage('trust bump root|targets ...');
      return;
    }
    case 'envelope': {
      const { values: o } = opts(rest, {
        ledger: { type: 'string' },
        kind: { type: 'string' },
        version: { type: 'string' },
        'no-rekor': { type: 'boolean' },
        'allow-below-threshold': { type: 'boolean' },
      });
      envelope(o);
      return;
    }
    case 'builder':
      builderCmd(rest);
      return;
    default:
      usage('shipside trust init|bump root|bump targets|envelope|builder github|builder dsse');
  }
}
