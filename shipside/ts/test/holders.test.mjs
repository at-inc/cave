import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as v from '../dist/index.js';
import * as f from './fixture.mjs';

const run = (w) => v.verifyBundle(w.bundleBytes, w.inputs);
const expectErr = (w, code) => assert.deepEqual(run(w), { ok: false, error: code });
const expectOk = (w) => assert.equal(run(w).ok, true, JSON.stringify(run(w)));
const code = (fn) => {
  try {
    fn();
    return 'ok';
  } catch (e) {
    return e.code ?? 'plain';
  }
};

// People a, b, c each hold one key used for every role; a also enrols a second key a2.
function people() {
  const log = f.newLog();
  const a = f.newKey('secure-enclave');
  const a2 = f.newKey('yubikey-piv');
  const b = f.newKey('yubikey-piv');
  const c = f.newKey('yubikey-piv');
  const glass = f.newKey('yubikey-piv');
  return { log, a, a2, b, c, glass };
}
const registry = ({ a, a2, b, c }) => ({ alice: { keys: [a, a2] }, bob: { keys: [b] }, carol: { keys: [c] } });

function world(p, { root, roots = [], targetsSigners, releaseSigners, targets, statement } = {}) {
  const trusted =
    root ??
    f.holderRoot({ keys: [p.a, p.a2, p.b, p.c], rootKeys: [p.a, p.a2, p.b, p.c], targetsKeys: [p.a, p.a2, p.b, p.c], holders: registry(p), log: p.log });
  const t = targets ?? f.targetsDoc({ version: 1, releaseKeys: [p.a, p.a2, p.b, p.c] });
  const s = statement ?? f.statementDoc();
  return f.assemble({
    log: p.log,
    trustedRoot: trusted,
    roots,
    targets: { doc: t, signers: targetsSigners ?? [p.a, p.b] },
    release: { doc: s, signers: releaseSigners ?? [p.b, p.c] },
  });
}

test('holder registry schema (§3.1, B.17)', () => {
  const p = people();
  const parse = (doc) => code(() => v.parseRoot(v.parseShipsideJson(v.canonicalize(doc))));
  const base = (holders, extra = {}) =>
    f.holderRoot({ keys: [p.a, p.a2, p.b, p.c, p.glass], rootKeys: [p.a, p.b, p.c, p.glass], targetsKeys: [p.a, p.b, p.c], holders, log: p.log, ...extra });
  const good = { ...registry(p), glass: { keys: [p.glass], rootOnly: true } };
  assert.equal(parse(base(good)), 'ok');
  const r = v.parseRoot(v.parseShipsideJson(v.canonicalize(base(good))));
  assert.equal(r.holders.byPoint.get(v.hexEncode(p.a2.point)), 'alice');
  assert.deepEqual(r.holders.holders.get('glass').rootOnly, true);
  assert.equal(v.parseRoot(v.parseShipsideJson(v.canonicalize(f.rootDoc({ rootKeys: [p.a, p.b], targetsKeys: [p.b, p.c], logs: [p.log] })))).holders, null);

  // Registry checks.
  assert.equal(parse(base({ ...good, glass: { keys: [p.glass] }, dave: { keys: ['f'.repeat(64)] } })), 'E_SCHEMA'); // absent key id
  assert.equal(parse(base({ ...good, bob: { keys: [p.b, p.c] } })), 'E_SCHEMA'); // c under two holders
  assert.equal(parse(base({ alice: { keys: [p.a, p.a2] }, bob: { keys: [p.b] }, glass: { keys: [p.glass] } })), 'E_SCHEMA'); // c under none
  assert.equal(parse(base({ ...good, glass: { keys: [p.glass] }, carol: { keys: [p.c], rootOnly: true } })), 'E_SCHEMA'); // rootOnly in targets
  // Same point under two key ids (two hardware labels) and two holders.
  const alias = { ...p.c.obj, 'x-shipside-hardware': 'dev' };
  const aliasKey = { ...p.c, obj: alias, id: v.keyId(alias) };
  const withAlias = base({ ...good, dave: { keys: [aliasKey] } });
  withAlias.keys[aliasKey.id] = alias;
  assert.equal(parse(withAlias), 'E_SCHEMA');
  // ... but under the same holder it is fine (one distinct point).
  const sameHolder = base({ ...good, carol: { keys: [p.c, aliasKey] } });
  sameHolder.keys[aliasKey.id] = alias;
  assert.equal(parse(sameHolder), 'ok');
  // Shape.
  assert.equal(parse(base({ Alice: good.alice, bob: good.bob, carol: good.carol, glass: good.glass })), 'E_SCHEMA');
  assert.equal(parse(base({ ...good, alice: { keys: [p.a, p.a2, p.b] } })), 'E_SCHEMA');
  assert.equal(parse(base({ ...good, alice: { keys: [] } })), 'E_SCHEMA');
  assert.equal(parse(base({ ...good, alice: { keys: [p.a, p.a2], recovery: 'yes' } })), 'E_SCHEMA');
  assert.equal(parse(base({ ...good, alice: { keys: [p.a, p.a2], note: 'unknown members allowed' } })), 'ok');
  // B.17: key id checks run before registry checks, after the other schema checks.
  const mismatch = base({ ...good, dave: { keys: ['f'.repeat(64)] } });
  const [kid] = Object.keys(mismatch.keys);
  mismatch.keys[kid] = { ...mismatch.keys[kid], extra: 1 };
  assert.equal(parse(mismatch), 'E_KEYID');
  mismatch.version = 0;
  assert.equal(parse(mismatch), 'E_SCHEMA');
});

test('thresholds count holders, not keys', () => {
  const p = people();
  expectOk(world(p));
  // Alice's two keys count once: release, targets.
  expectErr(world(p, { releaseSigners: [p.a, p.a2] }), 'E_RELEASE_SIGNATURES');
  expectErr(world(p, { targetsSigners: [p.a, p.a2] }), 'E_TARGETS_SIGNATURES');
  expectOk(world(p, { releaseSigners: [p.a2, p.c] }));
  // Without a registry the two points count separately (legacy behaviour).
  const legacy = f.holderRoot({ keys: [], rootKeys: [p.a, p.a2, p.b, p.c], targetsKeys: [p.a, p.a2, p.b, p.c], log: p.log });
  expectOk(world(p, { root: legacy, releaseSigners: [p.a, p.a2] }));
  // countThreshold API.
  const digest = v.sha256(new Uint8Array([1]));
  const keys = new Map([p.a, p.a2].map((k) => [k.id, v.parseKey(v.parseShipsideJson(v.canonicalize(k.obj)))]));
  const sigs = [p.a, p.a2].map((k) => ({ keyid: k.id, sig: v.b64Encode(f.signDigest(k, digest)) }));
  const reg = v.parseRoot(v.parseShipsideJson(world(p).inputs.trustedRoot)).holders;
  const r = v.countThreshold(sigs, [p.a.id, p.a2.id], keys, digest, reg);
  assert.equal(r.count, 1);
  assert.deepEqual(r.holders, ['alice']);
  assert.equal(r.points.length, 2);
  assert.equal(v.countThreshold(sigs, [p.a.id, p.a2.id], keys, digest).count, 2);
});

test('root counting by holder and rekor counted keys', () => {
  const p = people();
  const r1 = f.holderRoot({ keys: [p.a, p.a2, p.b, p.c], rootKeys: [p.a, p.a2, p.b, p.c], targetsKeys: [p.a, p.b, p.c], holders: registry(p), log: p.log });
  const r2 = { ...structuredClone(r1), version: 2 };
  expectOk(world(p, { root: r1, roots: [{ doc: r2, signers: [p.a, p.b] }] }));
  expectErr(world(p, { root: r1, roots: [{ doc: r2, signers: [p.a, p.a2] }] }), 'E_ROOT_SIGNATURES');
  // Alice's second key signed and is a counted key, so the entry may be under it.
  expectOk(world(p, { root: r1, roots: [{ doc: r2, signers: [p.a2, p.a, p.b] }] }));
});

test('delegated keys must be under a non-rootOnly holder of the root (§7.3 step 3)', () => {
  const p = people();
  const outsider = f.newKey();
  expectErr(world(p, { targets: f.targetsDoc({ version: 1, releaseKeys: [p.b, p.c, outsider] }) }), 'E_SCHEMA');
  const glassRoot = f.holderRoot({
    keys: [p.a, p.a2, p.b, p.c, p.glass],
    rootKeys: [p.a, p.b, p.c, p.glass],
    targetsKeys: [p.a, p.b, p.c],
    holders: { ...registry(p), glass: { keys: [p.glass], rootOnly: true } },
    log: p.log,
  });
  expectOk(world(p, { root: glassRoot }));
  expectErr(world(p, { root: glassRoot, targets: f.targetsDoc({ version: 1, releaseKeys: [p.b, p.c, p.glass] }) }), 'E_SCHEMA');
  // Delegated keys outside every role of the root but in its key map and registry are fine.
  const extra = f.newKey();
  const wide = f.holderRoot({
    keys: [p.a, p.a2, p.b, p.c, extra],
    rootKeys: [p.a, p.b, p.c],
    targetsKeys: [p.a, p.b, p.c],
    holders: { ...registry(p), erin: { keys: [extra] } },
    log: p.log,
  });
  expectOk(world(p, { root: wide, targets: f.targetsDoc({ version: 1, releaseKeys: [p.b, extra] }), releaseSigners: [extra, p.b] }));
});

test('full review rule (§3.1)', () => {
  const p = people();
  const full = (k) => {
    const obj = { ...k.obj, 'x-shipside-review': 'full' };
    return { ...k, obj, id: v.keyId(obj) };
  };
  const bf = full(p.b);
  // The root registry lists the points; the full-review flag lives on the targets key objects.
  const t = (keys, channels) => {
    const doc = f.targetsDoc({ version: 1, releaseKeys: keys });
    if (channels) doc.delegations.roles[0]['x-shipside-full-review'] = channels;
    return doc;
  };
  expectOk(world(p, { targets: t([p.a, bf, p.c], ['production']), releaseSigners: [bf, p.c] }));
  expectErr(world(p, { targets: t([p.a, bf, p.c], ['production']), releaseSigners: [p.a, p.c] }), 'E_RELEASE_SIGNATURES');
  expectOk(world(p, { targets: t([p.a, bf, p.c], ['staging']), releaseSigners: [p.a, p.c] }));
  expectOk(world(p, { targets: t([p.a, bf, p.c], []), releaseSigners: [p.a, p.c] }));
  expectErr(world(p, { targets: t([p.a, bf, p.c], ['Production']) }), 'E_SCHEMA');
  // B.18: 0 to 16 channel ids.
  const many = (n) => Array.from({ length: n }, (_, i) => 'ch' + i);
  expectOk(world(p, { targets: t([p.a, bf, p.c], many(16)), releaseSigners: [p.a, p.c] }));
  expectErr(world(p, { targets: t([p.a, bf, p.c], many(17)), releaseSigners: [p.a, p.c] }), 'E_SCHEMA');
  // A bad review value is a schema error.
  const odd = { ...p.b.obj, 'x-shipside-review': 'partial' };
  assert.equal(code(() => v.parseKey(v.parseShipsideJson(v.canonicalize(odd)))), 'E_SCHEMA');
});

test('holder rules for a new root (§7.3 step 2.5)', () => {
  const p = people();
  const a3 = f.newKey('secure-enclave');
  const a4 = f.newKey('secure-enclave');
  const all = [p.a, p.a2, p.b, p.c];
  const r1 = f.holderRoot({ keys: all, rootKeys: all, targetsKeys: [p.b, p.c], holders: registry(p), log: p.log });
  const next = (keys, holders, roleKeys = keys) =>
    f.holderRoot({ version: 2, keys, rootKeys: roleKeys, targetsKeys: [p.b, p.c], holders, log: p.log });
  // Delegated keys b and c stay under their holders in every new root.
  const tBC = f.targetsDoc({ version: 1, releaseKeys: [p.b, p.c] });
  const w = (doc, signers) => world(p, { root: r1, roots: [{ doc, signers }], targetsSigners: [p.b, p.c], targets: tBC });

  // Alice replaces a2 by a3: needs a3's proof of possession and alice's consent (a or a2).
  const replaced = next([p.a, a3, p.b, p.c], { alice: { keys: [p.a, a3] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectOk(w(replaced, [p.b, p.c, a3, p.a]));
  expectErr(w(replaced, [p.b, p.c, p.a]), 'E_HOLDERS'); // no proof of possession by a3
  expectErr(w(replaced, [p.b, p.c, a3]), 'E_HOLDERS'); // no consent from alice
  // Removing a key needs no consent.
  const lost = next([p.a, p.b, p.c], { alice: { keys: [p.a] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectOk(w(lost, [p.b, p.c]));
  // Recovery: alice lost both keys; the marker and disjoint sets allow it without consent.
  const rec = (recovery, keys) =>
    next([...keys, p.b, p.c], { alice: { keys, ...(recovery ? { recovery: true } : {}) }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectOk(w(rec(true, [a3, a4]), [p.b, p.c, a3, a4]));
  expectErr(w(rec(false, [a3, a4]), [p.b, p.c, a3, a4]), 'E_HOLDERS');
  expectErr(w(rec(true, [p.a, a3]), [p.b, p.c, a3]), 'E_HOLDERS'); // not disjoint: consent needed
  expectOk(w(rec(true, [p.a, a3]), [p.b, p.c, a3, p.a])); // consent given anyway
  // No moves: a2 moves from alice to a new holder.
  const moved = next(all, { alice: { keys: [p.a] }, bob: { keys: [p.b] }, carol: { keys: [p.c] }, dave: { keys: [p.a2] } });
  expectErr(w(moved, [p.a, p.a2, p.b, p.c]), 'E_HOLDERS');
  // A new holder with a new key only needs proof of possession.
  const dave = f.newKey();
  const added = next([...all, dave], { ...registry(p), dave: { keys: [dave] } }, all);
  expectOk(w(added, [p.b, p.c, dave]));
  expectErr(w(added, [p.b, p.c]), 'E_HOLDERS');
  // Proof of possession is by key id in R.keys or P.keys: a signature naming another id fails.
  const forged = w(added, [p.b, p.c]);
  const env = forged.bundle.root[0];
  const digest = v.signingDigest(v.TUF_PAYLOAD_TYPE, v.b64Decode(env.payload));
  env.signatures.push({ keyid: p.b.id, sig: v.b64Encode(f.signDigest(dave, digest)) });
  expectErr({ ...forged, bundleBytes: new TextEncoder().encode(JSON.stringify(forged.bundle)) }, 'E_HOLDERS');

  // Holder rules run after E_ROOT_SIGNATURES.
  expectErr(w(replaced, [p.a, a3]), 'E_ROOT_SIGNATURES');
  // The rekor entry of a new root must still be under an old counted key (step 2.6).
  expectErr(w(added, [dave, p.b, p.c]), 'E_REKOR_SIGNER');

  // First root with holders after a legacy root (5e7e34f): a naming of the existing signers.
  // Legacy root keys: a, b, c (no a2).
  const abc = [p.a, p.b, p.c];
  const legacy = f.holderRoot({ keys: abc, rootKeys: abc, targetsKeys: [p.b, p.c], log: p.log });
  const named = { alice: { keys: [p.a] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } };
  const first = (signers, keys, holders) =>
    world(p, { root: legacy, roots: [{ doc: next(keys, holders, abc), signers }], targetsSigners: [p.b, p.c], targets: tBC });
  expectOk(first(abc, abc, named));
  // Every legacy point must sign.
  expectErr(first([p.b, p.c], abc, named), 'E_HOLDERS');
  // Every legacy point must stay.
  const dropC = f.holderRoot({
    version: 2,
    keys: [p.a, p.b, a3],
    rootKeys: [p.a, p.b, a3],
    targetsKeys: [p.a, p.b],
    holders: { alice: { keys: [p.a] }, bob: { keys: [p.b] }, dora: { keys: [a3] } },
    log: p.log,
  });
  const tAB = f.targetsDoc({ version: 1, releaseKeys: [p.a, p.b] });
  expectErr(world(p, { root: legacy, roots: [{ doc: dropC, signers: [p.a, p.b, p.c, a3] }], targetsSigners: [p.a, p.b], targets: tAB, releaseSigners: [p.a, p.b] }), 'E_HOLDERS');
  // No holder may hold two legacy points.
  expectErr(first(abc, abc, { alice: { keys: [p.a, p.b] }, carol: { keys: [p.c] } }), 'E_HOLDERS');
  // A legacy key grouped with a new key: the new key's proof; the legacy signature is the consent.
  expectOk(first([...abc, a3], [...abc, a3], { alice: { keys: [p.a, a3] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } }));
  expectErr(first(abc, [...abc, a3], { alice: { keys: [p.a, a3] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } }), 'E_HOLDERS');
  // Recovery does not apply: it cannot excuse a missing legacy signature.
  expectErr(first([p.b, p.c, a3], [...abc, a3], { alice: { keys: [p.a, a3], recovery: true }, bob: { keys: [p.b] }, carol: { keys: [p.c] } }), 'E_HOLDERS');
  // A holder made only of new points is a new signer.
  expectOk(first([...abc, a3, a4], [...abc, a3, a4], { ...named, dora: { keys: [a3, a4] } }));
  // B.19: once a root has a registry, a new root without one is E_HOLDERS (after signatures).
  const noReg = f.holderRoot({ version: 2, keys: [...all, dave], rootKeys: all, targetsKeys: [p.b, p.c], log: p.log });
  expectErr(w(noReg, [p.b, p.c]), 'E_HOLDERS');
  expectErr(w(noReg, [p.b]), 'E_ROOT_SIGNATURES');
  // Legacy to legacy stays free of holder rules.
  const legacy2 = f.holderRoot({ version: 2, keys: [...all, dave], rootKeys: all, targetsKeys: [p.b, p.c], log: p.log });
  expectOk(world(p, { root: legacy, roots: [{ doc: legacy2, signers: [p.b, p.c] }], targetsSigners: [p.b, p.c], targets: tBC }));
  // Direct API.
  const R = v.parseRoot(v.parseShipsideJson(v.canonicalize(r1)));
  const P = v.parseRoot(v.parseShipsideJson(v.canonicalize(moved)));
  assert.equal(v.checkHolderRules(R, P, [], digest).rule, 'no-moves');
});

test('rootOnly holders stay rootOnly (B.20) and full review uses the signing key id (B.21)', () => {
  const p = people();
  const all = [p.a, p.a2, p.b, p.c, p.glass];
  const reg = (glassFlags) => ({ ...registry(p), glass: { keys: [p.glass], ...glassFlags } });
  const r1 = f.holderRoot({ keys: all, rootKeys: [p.a, p.b, p.c, p.glass], targetsKeys: [p.b, p.c], holders: reg({ rootOnly: true }), log: p.log });
  const r2 = (glassFlags) =>
    f.holderRoot({ version: 2, keys: all, rootKeys: [p.a, p.b, p.c, p.glass], targetsKeys: [p.b, p.c], holders: reg(glassFlags), log: p.log });
  const tBC = f.targetsDoc({ version: 1, releaseKeys: [p.b, p.c] });
  const w = (doc, signers) => world(p, { root: r1, roots: [{ doc, signers }], targetsSigners: [p.b, p.c], targets: tBC });
  expectOk(w(r2({ rootOnly: true }), [p.b, p.c, p.glass]));
  expectErr(w(r2({}), [p.b, p.c, p.glass]), 'E_HOLDERS');
  expectErr(w(r2({ rootOnly: false }), [p.b, p.c, p.glass]), 'E_HOLDERS');
  // The break-glass key counts toward the root threshold.
  expectOk(w(r2({ rootOnly: true }), [p.b, p.glass]));
  // A holder may become rootOnly.
  const r1b = f.holderRoot({ keys: all, rootKeys: [p.a, p.b, p.c, p.glass], targetsKeys: [p.b, p.c], holders: reg({}), log: p.log });
  expectOk(world(p, { root: r1b, roots: [{ doc: r2({ rootOnly: true }), signers: [p.b, p.c] }], targetsSigners: [p.b, p.c], targets: tBC }));

  // B.21: one point under two key ids in delegations.keys, only one marked full review.
  const fullObj = { ...p.b.obj, 'x-shipside-review': 'full' };
  const bFull = { ...p.b, obj: fullObj, id: v.keyId(fullObj) };
  const t = f.targetsDoc({ version: 1, releaseKeys: [bFull, p.b, p.c] });
  t.delegations.roles[0]['x-shipside-full-review'] = ['production'];
  expectOk(world(p, { targets: t, releaseSigners: [bFull, p.c] }));
  expectErr(world(p, { targets: t, releaseSigners: [p.b, p.c] }), 'E_RELEASE_SIGNATURES');
});

test('no renames, fresh recovery markers and holder history (5e7e34f)', () => {
  const p = people();
  const a3 = f.newKey('secure-enclave');
  const a4 = f.newKey('secure-enclave');
  const a5 = f.newKey('secure-enclave');
  const d = f.newKey('yubikey-piv');
  const tBC = f.targetsDoc({ version: 1, releaseKeys: [p.b, p.c] });
  const root = (version, keys, holders) =>
    f.holderRoot({ version, keys, rootKeys: [p.b, p.c, ...keys.filter((k) => k !== p.b && k !== p.c)], targetsKeys: [p.b, p.c], holders, log: p.log });
  const r1 = root(1, [p.a, p.b, p.c], { alice: { keys: [p.a] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  const chain = (roots, trusted = r1) => world(p, { root: trusted, roots, targetsSigners: [p.b, p.c], targets: tBC });

  // No renames: alice removed and dave added in one version.
  const renamed = root(2, [d, p.b, p.c], { dave: { keys: [d] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectErr(chain([{ doc: renamed, signers: [p.b, p.c, d] }]), 'E_HOLDERS');
  // In separate versions it is fine.
  const removed = root(2, [p.b, p.c], { bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  const addedDave = root(3, [d, p.b, p.c], { dave: { keys: [d] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectOk(chain([{ doc: removed, signers: [p.b, p.c] }, { doc: addedDave, signers: [p.b, p.c, d] }]));

  // Recovery marker must be fresh: alice recovered in v2 (a -> a3) keeps the marker in v3 (a3 -> a4).
  const rec2 = root(2, [a3, p.b, p.c], { alice: { keys: [a3], recovery: true }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  const rec3 = root(3, [a4, p.b, p.c], { alice: { keys: [a4], recovery: true }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectOk(chain([{ doc: rec2, signers: [p.b, p.c, a3] }]));
  expectErr(chain([{ doc: rec2, signers: [p.b, p.c, a3] }, { doc: rec3, signers: [p.b, p.c, a4] }]), 'E_HOLDERS');
  // With alice's consent (a3 signs) the stale marker does not matter.
  expectOk(chain([{ doc: rec2, signers: [p.b, p.c, a3] }, { doc: rec3, signers: [p.b, p.c, a4, a3] }]));
  // Dropping the marker in v3 and recovering again in v4 is fine.
  const plain3 = root(3, [a3, p.b, p.c], { alice: { keys: [a3] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  const rec4 = root(4, [a5, p.b, p.c], { alice: { keys: [a5], recovery: true }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectOk(chain([{ doc: rec2, signers: [p.b, p.c, a3] }, { doc: plain3, signers: [p.b, p.c] }, { doc: rec4, signers: [p.b, p.c, a5] }]));

  // History: a leaves alice (v2: alice -> a3 with consent), then reappears under dave later.
  const v2 = root(2, [a3, p.b, p.c], { alice: { keys: [a3] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  const v3 = root(3, [p.b, p.c], { bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  const v4 = root(4, [p.a, p.b, p.c], { dave: { keys: [p.a] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectOk(chain([{ doc: v2, signers: [p.b, p.c, a3, p.a] }, { doc: v3, signers: [p.b, p.c] }]));
  expectErr(chain([{ doc: v2, signers: [p.b, p.c, a3, p.a] }, { doc: v3, signers: [p.b, p.c] }, { doc: v4, signers: [p.b, p.c, p.a] }]), 'E_HOLDERS');
  // ... and since 51d4d23 the removed id alice may not return either, even with the same key.
  const v4b = root(4, [p.a, p.b, p.c], { alice: { keys: [p.a] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectErr(chain([{ doc: v2, signers: [p.b, p.c, a3, p.a] }, { doc: v3, signers: [p.b, p.c] }, { doc: v4b, signers: [p.b, p.c, p.a] }]), 'E_HOLDERS');
  // History starts at the trusted root: starting from v3 the move is not visible.
  expectOk(chain([{ doc: v4, signers: [p.b, p.c, p.a] }], v3));
  // Direct API with an explicit history.
  const R = v.parseRoot(v.parseShipsideJson(v.canonicalize(v3)));
  const P = v.parseRoot(v.parseShipsideJson(v.canonicalize(v4)));
  const h = v.newHolderHistory(v.parseRoot(v.parseShipsideJson(v.canonicalize(r1))));
  assert.equal(v.checkHolderRules(R, P, [], new Uint8Array(32), h).rule, 'proof-of-possession');
});

test('a removed holder id never reappears; consent from a key P removes (51d4d23)', () => {
  const p = people();
  const a3 = f.newKey('secure-enclave');
  const a4 = f.newKey('secure-enclave');
  const tBC = f.targetsDoc({ version: 1, releaseKeys: [p.b, p.c] });
  const root = (version, keys, holders) =>
    f.holderRoot({ version, keys, rootKeys: [p.b, p.c, ...keys.filter((k) => k !== p.b && k !== p.c)], targetsKeys: [p.b, p.c], holders, log: p.log });
  const r1 = root(1, [p.a, p.b, p.c], { alice: { keys: [p.a] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  const chain = (roots, trusted = r1) => world(p, { root: trusted, roots, targetsSigners: [p.b, p.c], targets: tBC });
  const v2 = root(2, [p.b, p.c], { bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  // alice is removed in v2; a new key under the id "alice" in v3 is E_HOLDERS ...
  const v3 = root(3, [a3, p.b, p.c], { alice: { keys: [a3] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectErr(chain([{ doc: v2, signers: [p.b, p.c] }, { doc: v3, signers: [p.b, p.c, a3] }]), 'E_HOLDERS');
  // ... and so is the same old key returning under "alice" two versions later.
  const v3b = root(3, [p.b, p.c], { bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  const v4 = root(4, [p.a, p.b, p.c], { alice: { keys: [p.a] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectErr(chain([{ doc: v2, signers: [p.b, p.c] }, { doc: v3b, signers: [p.b, p.c] }, { doc: v4, signers: [p.b, p.c, p.a] }]), 'E_HOLDERS');
  // A new person gets a new id.
  const v3c = root(3, [a3, p.b, p.c], { erin: { keys: [a3] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectOk(chain([{ doc: v2, signers: [p.b, p.c] }, { doc: v3c, signers: [p.b, p.c, a3] }]));
  // Starting from v2 as the trusted root, the earlier removal is not visible.
  expectOk(chain([{ doc: v3, signers: [p.b, p.c, a3] }], v2));
  // Consent may come from the key P removes: alice replaces a by a4, signing with a only.
  const swap = root(2, [a4, p.b, p.c], { alice: { keys: [a4] }, bob: { keys: [p.b] }, carol: { keys: [p.c] } });
  expectOk(chain([{ doc: swap, signers: [p.b, p.c, a4, p.a] }]));
  expectErr(chain([{ doc: swap, signers: [p.b, p.c, a4] }]), 'E_HOLDERS');
  // Direct API: the history carries removed ids.
  const h = v.newHolderHistory(v.parseRoot(v.parseShipsideJson(v.canonicalize(r1))));
  const R1 = v.parseRoot(v.parseShipsideJson(v.canonicalize(r1)));
  const R2 = v.parseRoot(v.parseShipsideJson(v.canonicalize(v2)));
  const R3 = v.parseRoot(v.parseShipsideJson(v.canonicalize(v3b)));
  assert.deepEqual(v.checkHolderRules(R1, R2, [], new Uint8Array(32), h), { ok: true });
  assert.deepEqual([...h.removedIds], ['alice']);
  assert.deepEqual(v.checkHolderRules(R2, R3, [], new Uint8Array(32), h), { ok: true });
});
