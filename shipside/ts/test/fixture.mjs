// Builds complete, valid Shipside bundles from freshly generated test keys, so the verifier can
// be exercised end to end independently of the shared vectors.
import { p256 } from '@noble/curves/nist.js';
import * as v from '../dist/index.js';

const te = (s) => new TextEncoder().encode(s);

export function newKey(hardware = 'dev') {
  const secret = p256.utils.randomSecretKey();
  const point = p256.getPublicKey(secret, false);
  const obj = { keytype: 'ecdsa', keyval: { public: v.hexEncode(point) }, scheme: 'ecdsa-sha2-nistp256' };
  if (hardware !== null) obj['x-shipside-hardware'] = hardware;
  return { secret, point, obj, id: v.keyId(obj) };
}

/** DER signature over a 32-byte digest used as the message hash. */
export function signDigest(key, digest, { highS } = {}) {
  let compact = p256.sign(digest, key.secret, { prehash: false, lowS: true });
  if (highS) {
    const sig = p256.Signature.fromBytes(compact);
    const n = p256.Point.Fn.ORDER;
    compact = new p256.Signature(sig.r, n - sig.s).toBytes();
  }
  return v.encodeDerSignature(compact);
}

function mth(leaves) {
  if (leaves.length === 1) return leaves[0];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return v.nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}
function auditPath(m, leaves) {
  if (leaves.length === 1) return [];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  if (m < k) return [...auditPath(m, leaves.slice(0, k)), mth(leaves.slice(k))];
  return [...auditPath(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
}
export const merkle = { mth, auditPath };

export function newLog(origin = 'rekor.test - 42') {
  const k = newKey(null);
  return { ...k, origin, entry: { origin, public: v.hexEncode(k.point) } };
}

export function makeCheckpoint(log, treeSize, rootHash, opts = {}) {
  const text = `${opts.origin ?? log.origin}\n${opts.treeSize ?? treeSize}\n${v.b64Encode(rootHash)}\n`;
  const der = signDigest(opts.signer ?? log, v.sha256(te(text)));
  const hint = v.logKeyHint((opts.signer ?? log).point);
  const sigLine = `— ${log.origin.split(' ')[0]} ${v.b64Encode(v.concatBytes(hint, der))}\n`;
  return te(text + '\n' + (opts.extraLines ?? '') + sigLine);
}

export function rekorBody(digest, signer, der) {
  const pem = v.pemFromSpki(v.spkiFromPoint(signer.point));
  return {
    apiVersion: '0.0.1',
    kind: 'hashedrekord',
    spec: {
      data: { hash: { algorithm: 'sha256', value: v.hexEncode(digest) } },
      signature: { content: v.b64Encode(der), publicKey: { content: v.b64Encode(te(pem)) } },
    },
  };
}

/** A rekor object proving `body` (bytes) at leafIndex in a tree of treeSize with filler leaves. */
export function makeRekor(body, log, { leafIndex = 3, treeSize = 7 } = {}) {
  const leaves = [];
  for (let i = 0; i < treeSize; i++) leaves.push(i === leafIndex ? v.leafHash(body) : v.sha256(te('filler ' + i)));
  const root = mth(leaves);
  const hashes = auditPath(leafIndex, leaves);
  return {
    logIndex: 1000 + leafIndex,
    leafIndex,
    treeSize,
    rootHash: v.hexEncode(root),
    hashes: hashes.map(v.hexEncode),
    body: v.b64Encode(body),
    checkpoint: v.b64Encode(makeCheckpoint(log, treeSize, root)),
  };
}

/** Signs payload bytes with the given keys and logs it under the first signer. */
export function makeEnvelope(payloadType, payload, signers, log, opts = {}) {
  const digest = v.signingDigest(payloadType, payload);
  const signatures = signers.map((k) => ({ keyid: k.id, sig: v.b64Encode(signDigest(k, digest)) }));
  const rekorSigner = opts.rekorSigner ?? signers[0];
  const der = signDigest(rekorSigner, digest);
  const body = v.canonicalize(rekorBody(digest, rekorSigner, der));
  return { payloadType, payload: v.b64Encode(payload), signatures, rekor: makeRekor(body, log, opts.tree) };
}

const T2030 = '2030-01-01T00:00:00Z';

export function rootDoc({ version = 1, rootKeys, targetsKeys, logs, threshold = 2, expires = T2030 }) {
  const keys = {};
  for (const k of [...rootKeys, ...targetsKeys]) keys[k.id] = k.obj;
  return {
    _type: 'root',
    spec_version: '1.0.31',
    version,
    expires,
    consistent_snapshot: false,
    keys,
    roles: {
      root: { keyids: rootKeys.map((k) => k.id), threshold },
      targets: { keyids: targetsKeys.map((k) => k.id), threshold },
    },
    'x-shipside': { logs: logs.map((l) => l.entry) },
  };
}

export const BUILDER = 'github:example/shipside/.github/workflows/build.yml@' + 'a'.repeat(40);

export function targetsDoc({ version = 1, releaseKeys, expires = T2030, product = 'cave', builder = BUILDER }) {
  const keys = {};
  for (const k of releaseKeys) keys[k.id] = k.obj;
  return {
    _type: 'targets',
    spec_version: '1.0.31',
    version,
    expires,
    targets: {},
    delegations: {
      keys,
      roles: [{ name: product, keyids: releaseKeys.map((k) => k.id), threshold: 2, paths: [product], terminating: true }],
    },
    'x-shipside': { builders: [{ id: builder, products: [product], kind: 'github-actions' }] },
  };
}

export const ARTIFACT = te('artifact bytes\n');

export function statementDoc(over = {}) {
  return {
    _type: 'shipside/release/v1',
    product: 'cave',
    channel: 'production',
    version: '1.4.0',
    sequence: 17,
    floor: 12,
    artifacts: [{ name: 'cave.eif', sha256: v.hexEncode(v.sha256(ARTIFACT)), size: ARTIFACT.length }],
    source: {
      repository: 'https://github.com/example/cave',
      commit: 'b'.repeat(40),
      previousCommit: 'c'.repeat(40),
      ref: 'refs/tags/v1.4.0',
    },
    builder: { id: BUILDER, provenance: [{ artifact: 'cave.eif', sha256: 'd'.repeat(64) }] },
    predecessors: ['e'.repeat(64)],
    custom: { pcr0: 'zz', nested: { b: 1, a: [true, false] } },
    ...over,
  };
}

/**
 * A whole world: trusted root v1, a rotation to root v2, targets and a release.
 * Hooks let tests alter documents or envelopes before assembly.
 */
export function makeWorld(h = {}) {
  const log = newLog();
  const r1 = [newKey('yubikey-piv'), newKey('secure-enclave'), newKey('yubikey-piv')];
  const r2 = [r1[0], newKey('yubikey-piv'), newKey('secure-enclave')];
  const tk = [newKey(), newKey(), newKey()];
  const rk = [newKey(), newKey(), newKey()];
  const root1 = rootDoc({ version: 1, rootKeys: r1, targetsKeys: tk, logs: [log] });
  const root2 = rootDoc({ version: 2, rootKeys: r2, targetsKeys: tk, logs: [log] });
  h.root1?.(root1);
  h.root2?.(root2);
  const targets = targetsDoc({ version: 3, releaseKeys: rk });
  h.targets?.(targets);
  const stmt = statementDoc();
  h.statement?.(stmt);
  const enc = (d) => (d instanceof Uint8Array ? d : v.canonicalize(d));
  const ctx = { log, r1, r2, tk, rk };
  const pick = (hook, dflt) => (hook ? hook(ctx) : dflt);
  const root2Env = makeEnvelope(v.TUF_PAYLOAD_TYPE, enc(root2), pick(h.root2Signers, [r1[1], r2[1], r1[0]]), log);
  const targetsEnv = makeEnvelope(v.TUF_PAYLOAD_TYPE, enc(targets), pick(h.targetsSigners, [tk[0], tk[2]]), log);
  const releaseEnv = makeEnvelope(v.RELEASE_PAYLOAD_TYPE, enc(stmt), pick(h.releaseSigners, [rk[1], rk[2]]), log);
  const bundle = {
    mediaType: v.BUNDLE_MEDIA_TYPE,
    root: [root2Env],
    targets: targetsEnv,
    release: releaseEnv,
    attachments: {},
  };
  h.bundle?.(bundle, ctx);
  const inputs = {
    trustedRoot: enc(root1),
    state: { rootVersion: 0, targetsVersion: 0, floor: 0 },
    now: 1800000000,
    product: 'cave',
    channel: 'production',
  };
  h.inputs?.(inputs);
  return { bundle, bundleBytes: te(JSON.stringify(bundle)), inputs, log, r1, r2, tk, rk, root1, root2, targets, stmt };
}

/** Assembles a bundle from documents and signer lists. Each envelope is logged under its first signer. */
export function assemble({ log, trustedRoot, roots = [], targets, release }) {
  const enc = (d) => (d instanceof Uint8Array ? d : v.canonicalize(d));
  const env = (type, part) => makeEnvelope(type, enc(part.doc), part.signers, log, { rekorSigner: part.rekorSigner });
  const bundle = {
    mediaType: v.BUNDLE_MEDIA_TYPE,
    root: roots.map((r) => env(v.TUF_PAYLOAD_TYPE, r)),
    targets: env(v.TUF_PAYLOAD_TYPE, targets),
    release: env(v.RELEASE_PAYLOAD_TYPE, release),
  };
  const inputs = {
    trustedRoot: enc(trustedRoot),
    state: { rootVersion: 0, targetsVersion: 0, floor: 0 },
    now: 1800000000,
    product: 'cave',
    channel: 'production',
  };
  return { bundle, bundleBytes: te(JSON.stringify(bundle)), inputs };
}

/**
 * A root whose keys are `keys` (all of them in the key map), with the given root and targets
 * role keys and an optional holder registry `{id: {keys: [key, ...], ...flags}}` (keys as objects).
 */
export function holderRoot({ version = 1, keys, rootKeys, targetsKeys, holders, log, threshold = 2 }) {
  const doc = rootDoc({ version, rootKeys, targetsKeys, logs: [log], threshold });
  for (const k of keys) doc.keys[k.id] = k.obj;
  if (holders) {
    doc['x-shipside'].holders = {};
    for (const [hid, h] of Object.entries(holders)) {
      doc['x-shipside'].holders[hid] = { ...h, keys: h.keys.map((k) => (typeof k === 'string' ? k : k.id)) };
    }
  }
  return doc;
}
