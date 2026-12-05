import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as v from '../dist/index.js';
import * as f from './fixture.mjs';

const te = (s) => new TextEncoder().encode(s);
const run = (w) => v.verifyBundle(w.bundleBytes, w.inputs);
const expectErr = (w, code) => assert.deepEqual(run(w), { ok: false, error: code });

test('valid bundle verifies', () => {
  const w = f.makeWorld();
  const r = run(w);
  assert.equal(r.ok, true, JSON.stringify(r));
  const val = r.value;
  assert.deepEqual(val.newState, { rootVersion: 2, targetsVersion: 3, floor: 12 });
  assert.equal(val.statement.sequence, 17);
  assert.equal(val.releaseId, v.hexEncode(v.signingDigest(v.RELEASE_PAYLOAD_TYPE, val.statementPayload)));
  assert.deepEqual(val.rootPayload, v.canonicalize(w.root2));
  assert.equal(new TextDecoder().decode(val.statement.custom), '{"nested":{"a":[true,false],"b":1},"pcr0":"zz"}');
  assert.deepEqual(v.verifyArtifact(val.statement, 'cave.eif', f.ARTIFACT), { ok: true });
  assert.deepEqual(v.verifyArtifact(val.statement, 'other', f.ARTIFACT), { ok: false, error: 'E_ARTIFACT' });
  assert.deepEqual(v.verifyArtifact(val.statement, 'cave.eif', te('artifact bytes!')), { ok: false, error: 'E_ARTIFACT' });
  assert.deepEqual(v.verifyArtifact(val.statement, 'cave.eif', te('Artifact bytes\n')), { ok: false, error: 'E_ARTIFACT' });
});

test('no rotation: empty root chain, and skipped old roots', () => {
  const w = f.makeWorld({ bundle: (b) => { b.root = []; } });
  // Targets is signed by tk, which root1 also lists.
  assert.equal(run(w).ok, true);
  const w2 = f.makeWorld({ inputs: (i) => { i.state.floor = 18; } });
  expectErr(w2, 'E_FLOOR');
});

test('roots at or below the current version are skipped without checking signatures', () => {
  const w = f.makeWorld({
    bundle: (b, { log, r1 }) => {
      // An envelope carrying a root of version 1 (= trusted) with a signature that cannot verify.
      const stale = f.makeEnvelope(v.TUF_PAYLOAD_TYPE, v.canonicalize(f.rootDoc({ version: 1, rootKeys: r1, targetsKeys: r1, logs: [log] })), [r1[0]], log);
      stale.signatures = [{ keyid: 'x', sig: 'AAAA' }];
      stale.rekor = {};
      b.root.unshift(stale);
    },
  });
  assert.equal(run(w).ok, true);
  // A stale envelope must still open and parse: a bad payload type is not skipped.
  const w2 = f.makeWorld({
    bundle: (b) => {
      const stale = structuredClone(b.root[0]);
      stale.payloadType = v.RELEASE_PAYLOAD_TYPE;
      b.root.unshift(stale);
    },
  });
  expectErr(w2, 'E_PAYLOAD_TYPE');
  // Re-processing the same v2 envelope twice: the second copy is skipped.
  const w3 = f.makeWorld({ bundle: (b) => { b.root.push(structuredClone(b.root[0])); } });
  assert.equal(run(w3).ok, true);
});

test('rotation needs both old and new root thresholds', () => {
  // r1 = [a, b, c], r2 = [a, d, e], thresholds 2.
  expectErr(f.makeWorld({ root2Signers: ({ r1 }) => [r1[0], r1[1]] }), 'E_ROOT_SIGNATURES'); // old only
  expectErr(f.makeWorld({ root2Signers: ({ r2 }) => [r2[1], r2[2]] }), 'E_ROOT_SIGNATURES'); // new only
  assert.equal(run(f.makeWorld({ root2Signers: ({ r1, r2 }) => [r1[0], r1[1], r2[1]] })).ok, true);
  // Shared key a counts toward both: a + b (old) and a + d (new).
  assert.equal(run(f.makeWorld({ root2Signers: ({ r1, r2 }) => [r1[1], r2[1], r1[0]] })).ok, true);
  // §7.3 step 2.5: the rekor entry must not be under a key counted for the new root only.
  const w = f.makeWorld({
    bundle: (b, { r2, log }) => {
      const digest = v.signingDigest(v.TUF_PAYLOAD_TYPE, v.b64Decode(b.root[0].payload));
      const body = v.canonicalize(f.rekorBody(digest, r2[1], f.signDigest(r2[1], digest)));
      b.root[0].rekor = f.makeRekor(body, log);
    },
  });
  expectErr(w, 'E_REKOR_SIGNER');
  // A key both roots list (r1[0] = r2[0]) that signed is fine.
  const wShared = f.makeWorld({
    bundle: (b, { r1, log }) => {
      const digest = v.signingDigest(v.TUF_PAYLOAD_TYPE, v.b64Decode(b.root[0].payload));
      const body = v.canonicalize(f.rekorBody(digest, r1[0], f.signDigest(r1[0], digest)));
      b.root[0].rekor = f.makeRekor(body, log);
    },
  });
  assert.equal(run(wShared).ok, true);
  // ... but not under a root key that did not sign.
  const w2 = f.makeWorld({
    bundle: (b, { r2, log }) => {
      const digest = v.signingDigest(v.TUF_PAYLOAD_TYPE, v.b64Decode(b.root[0].payload));
      const body = v.canonicalize(f.rekorBody(digest, r2[2], f.signDigest(r2[2], digest)));
      b.root[0].rekor = f.makeRekor(body, log);
    },
  });
  expectErr(w2, 'E_REKOR_SIGNER');
});

test('high-S signatures are accepted', () => {
  const w = f.makeWorld({
    bundle: (b, { rk }) => {
      const digest = v.signingDigest(v.RELEASE_PAYLOAD_TYPE, v.b64Decode(b.release.payload));
      b.release.signatures = [rk[1], rk[2]].map((k) => ({ keyid: k.id, sig: v.b64Encode(f.signDigest(k, digest, { highS: true })) }));
    },
  });
  assert.equal(run(w).ok, true);
});

test('same key under two ids counts once', () => {
  let dup;
  const w = f.makeWorld({
    targets: (t) => {
      const k = Object.values(t.delegations.keys)[0];
      const alias = { ...k, 'x-shipside-hardware': 'secure-enclave' };
      if (k['x-shipside-hardware'] === 'secure-enclave') alias['x-shipside-hardware'] = 'yubikey-piv';
      const aliasId = v.keyId(alias);
      t.delegations.keys[aliasId] = alias;
      t.delegations.roles[0].keyids = [Object.keys(t.delegations.keys)[0], aliasId];
      dup = { aliasId, point: v.hexDecode(k.keyval.public) };
    },
    bundle: (b, { rk }) => {
      const digest = v.signingDigest(v.RELEASE_PAYLOAD_TYPE, v.b64Decode(b.release.payload));
      const sig = v.b64Encode(f.signDigest(rk[0], digest));
      b.release.signatures = [{ keyid: rk[0].id, sig }, { keyid: dup.aliasId, sig }];
    },
  });
  expectErr(w, 'E_RELEASE_SIGNATURES');
});

test('error codes in order', () => {
  expectErr({ bundleBytes: te('{"a":1,"a":2}'), inputs: f.makeWorld().inputs }, 'E_PARSE');
  expectErr(f.makeWorld({ bundle: (b) => { b.mediaType = 'x'; } }), 'E_SCHEMA');
  expectErr(f.makeWorld({ bundle: (b) => { delete b.targets; } }), 'E_SCHEMA');
  // trusted root problems
  const w = f.makeWorld();
  expectErr({ ...w, inputs: { ...w.inputs, trustedRoot: te(' ' + new TextDecoder().decode(w.inputs.trustedRoot)) } }, 'E_NONCANONICAL');
  expectErr({ ...w, inputs: { ...w.inputs, trustedRoot: te('{"_type":"root"') } }, 'E_PARSE');
  expectErr(f.makeWorld({ root1: (r) => { r.version = 0; } }), 'E_SCHEMA');
  expectErr(f.makeWorld({ root1: (r) => { const [id] = Object.keys(r.keys); r.keys[id] = { ...r.keys[id], extra: 'x' }; } }), 'E_KEYID');
  // root chain
  expectErr(f.makeWorld({ bundle: (b) => { b.root[0].payloadType = 'application/vnd.shipside.release.v1+json'; } }), 'E_PAYLOAD_TYPE');
  expectErr(f.makeWorld({ root2: (r) => { r.version = 3; } }), 'E_ROOT_VERSION');
  expectErr(f.makeWorld({ bundle: (b) => { b.root[0].signatures = b.root[0].signatures.slice(0, 1); } }), 'E_ROOT_SIGNATURES');
  expectErr(f.makeWorld({ root2: (r) => { r.expires = '2020-01-01T00:00:00Z'; } }), 'E_ROOT_EXPIRED');
  expectErr(f.makeWorld({ inputs: (i) => { i.state.rootVersion = 3; } }), 'E_ROOT_ROLLBACK');
  // targets
  expectErr(f.makeWorld({ targets: (t) => { t.delegations.roles[0].threshold = 9; } }), 'E_SCHEMA');
  expectErr(f.makeWorld({ bundle: (b) => { b.targets.signatures.pop(); } }), 'E_TARGETS_SIGNATURES');
  expectErr(f.makeWorld({ targets: (t) => { t.expires = '2026-01-01T00:00:00Z'; } }), 'E_TARGETS_EXPIRED');
  expectErr(f.makeWorld({ inputs: (i) => { i.state.targetsVersion = 4; } }), 'E_TARGETS_ROLLBACK');
  // release
  expectErr(f.makeWorld({ statement: (s) => { s.extra = 1; } }), 'E_SCHEMA');
  expectErr(f.makeWorld({ statement: (s) => { s.custom = 'x'; } }), 'E_SCHEMA');
  expectErr(f.makeWorld({ inputs: (i) => { i.product = 'other'; } }), 'E_PRODUCT');
  expectErr(f.makeWorld({ inputs: (i) => { i.channel = 'staging'; } }), 'E_CHANNEL');
  expectErr(f.makeWorld({ targets: (t) => { t.delegations.roles[0].paths = ['cave2']; } }), 'E_NO_DELEGATION');
  expectErr(f.makeWorld({ bundle: (b) => { b.release.signatures.pop(); } }), 'E_RELEASE_SIGNATURES');
  expectErr(f.makeWorld({ statement: (s) => { s.builder.id = 'github:other'; } }), 'E_BUILDER');
  expectErr(f.makeWorld({ inputs: (i) => { i.state.floor = 18; } }), 'E_FLOOR');
});

test('rekor checks', () => {
  const mut = (fn) => f.makeWorld({ bundle: (b, ctx) => fn(b.release.rekor, b, ctx) });
  expectErr(mut((r) => { delete r.checkpoint; }), 'E_SCHEMA');
  expectErr(mut((r) => { r.rootHash = r.rootHash.toUpperCase(); }), 'E_SCHEMA');
  expectErr(mut((r) => { r.body = v.b64Encode(te('{"kind":"hashedrekord"}')); }), 'E_REKOR_ENTRY');
  expectErr(mut((r) => { r.body = v.b64Encode(te('not json')); }), 'E_REKOR_ENTRY');
  // Entry under a key that did not count (a targets key).
  expectErr(mut((r, b, { tk, log }) => {
    const digest = v.signingDigest(v.RELEASE_PAYLOAD_TYPE, v.b64Decode(b.release.payload));
    const body = v.canonicalize(f.rekorBody(digest, tk[0], f.signDigest(tk[0], digest)));
    Object.assign(r, f.makeRekor(body, log));
  }), 'E_REKOR_SIGNER');
  // Entry under the uncounted release key rk[0].
  expectErr(mut((r, b, { rk, log }) => {
    const digest = v.signingDigest(v.RELEASE_PAYLOAD_TYPE, v.b64Decode(b.release.payload));
    const body = v.canonicalize(f.rekorBody(digest, rk[0], f.signDigest(rk[0], digest)));
    Object.assign(r, f.makeRekor(body, log));
  }), 'E_REKOR_SIGNER');
  expectErr(mut((r) => { r.leafIndex = 2; }), 'E_REKOR_INCLUSION');
  expectErr(mut((r) => { r.hashes = r.hashes.slice(1); }), 'E_REKOR_INCLUSION');
  expectErr(mut((r, b, { log }) => {
    r.checkpoint = v.b64Encode(f.makeCheckpoint(log, r.treeSize, v.hexDecode(r.rootHash), { origin: 'other' }));
  }), 'E_REKOR_CHECKPOINT');
  expectErr(mut((r, b, { log }) => {
    r.checkpoint = v.b64Encode(f.makeCheckpoint(log, r.treeSize, v.hexDecode(r.rootHash), { signer: f.newKey(null) }));
  }), 'E_REKOR_CHECKPOINT');
  // Extra unrelated lines and a missing final newline are fine.
  const ok = mut((r, b, { log }) => {
    const note = f.makeCheckpoint(log, r.treeSize, v.hexDecode(r.rootHash), { extraLines: 'junk line\n— bad AAAA\n' });
    r.checkpoint = v.b64Encode(note.subarray(0, note.length - 1));
  });
  assert.equal(run(ok).ok, true);
  // Different trees for each envelope sizes.
  for (const [leafIndex, treeSize] of [[0, 1], [0, 2], [1, 2], [6, 7], [4, 5], [8, 9], [15, 16], [12, 13]]) {
    const w = mut((r, b, { log, rk }) => {
      const body = v.b64Decode(r.body);
      Object.assign(r, f.makeRekor(body, log, { leafIndex, treeSize }));
    });
    assert.equal(run(w).ok, true, `${leafIndex}/${treeSize}`);
  }
});

test('never throws on garbage', () => {
  const w = f.makeWorld();
  const inputs = w.inputs;
  const samples = [new Uint8Array(0), te('{}'), te('[]'), te('{"mediaType":1}'), null, undefined, 'str', te('{'.repeat(40) + '}'.repeat(40))];
  for (const s of samples) {
    const r = v.verifyBundle(s, inputs);
    assert.equal(r.ok, false);
  }
  // Random byte flips in a valid bundle.
  let seed = 7;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);
  for (let i = 0; i < 300; i++) {
    const b = w.bundleBytes.slice();
    const pos = Math.floor(rnd() * b.length);
    b[pos] = Math.floor(rnd() * 256);
    const r = v.verifyBundle(b, inputs);
    assert.ok(r.ok === true || v.ERROR_CODES.includes(r.error));
  }
  assert.equal(v.verifyBundle(w.bundleBytes, { ...inputs, trustedRoot: null }).ok, false);
});
