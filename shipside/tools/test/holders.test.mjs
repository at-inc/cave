// Holder thresholds (FORMAT §3.1, §7.3 step 2.5, §8.3 item 4) in the tooling.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'shipside');
const ENV = { ...process.env, SHIPSIDE_VERIFY_TS: 'skip', SHIPSIDE_VERIFY_RUST: 'skip', SHIPSIDE_VERIFY_CPP: 'skip', SHIPSIDE_VERIFY_SWIFT: 'skip' };
const run = (args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: ENV });
const ok = (args) => {
  const r = run(args);
  assert.equal(r.status, 0, `${args.join(' ')}\n${r.stderr}`);
  return r.stdout;
};

function ledger() {
  const dir = mkdtempSync(join(tmpdir(), 'shipside-holders-test-'));
  const L = join(dir, 'ledger');
  ok(['devlog', 'init', '--dir', join(L, 'devlog')]);
  const image = 'a'.repeat(64);
  const builder = ok(['trust', 'builder', 'dsse', '--name', 'dev-builder', '--image', image, '--key', 'dev:builder', '--products', 'demo']).trim();
  ok(['trust', 'init', '--ledger', L, '--channel', 'dev', '--holder', 'alice=dev:signer-1,dev:signer-2', '--holder', 'bob=dev:signer-3', '--holder', 'carol=dev:signer-4',
    '--threshold', '2', '--dev-log', '--role', 'demo', '--role-key', 'dev:signer-1+full', '--role-key', 'dev:signer-2', '--role-key', 'dev:signer-3', '--role-key', 'dev:signer-4',
    '--role-threshold', '2', '--role-full-review', 'production', '--builder', builder]);
  for (const kind of ['root', 'targets']) {
    for (const l of ['signer-1', 'signer-3']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', kind, '--version', '1']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', kind, '--version', '1']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', kind, '--version', '1']);
  }
  const pinned = join(dir, 'pinned.json');
  writeFileSync(pinned, Buffer.from(JSON.parse(readFileSync(join(L, 'trust/root/1.json'))).payload, 'base64'));
  return { dir, L, image, pinned };
}

test('registry and review markers are written; two keys of one holder count once', () => {
  const { dir, L, image, pinned } = ledger();
  try {
    const root = JSON.parse(readFileSync(join(L, 'trust/root/1.payload.json')));
    assert.deepEqual(Object.keys(root['x-shipside'].holders), ['alice', 'bob', 'carol']);
    assert.equal(root['x-shipside'].holders.alice.keys.length, 2);
    const t = JSON.parse(readFileSync(join(L, 'trust/targets/1.payload.json')));
    assert.deepEqual(t.delegations.roles[0]['x-shipside-full-review'], ['production']);
    assert.equal(Object.values(t.delegations.keys).filter((k) => k['x-shipside-review'] === 'full').length, 1);
    const art = join(dir, 'a.txt');
    writeFileSync(art, 'x\n');
    ok(['draft', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--version', '1', '--artifact', art, '--repository', 'https://github.com/at-inc/shipside', '--commit', 'c'.repeat(40), '--builder-id', `dsse:dev-builder@${image}`]);
    for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'release', '--label', l, '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1']);
    assert.equal(ok(['collect', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1']).trim(), '1 of 2 holders');
    ok(['rekor', 'upload', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1']);
    const a = run(['assemble', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1', '--trusted-root', pinned]);
    assert.notEqual(a.status, 0);
    assert.match(a.stderr, /1 of 2 holders/);
    ok(['sign-dev', 'release', '--label', 'signer-4', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1']);
    assert.equal(ok(['collect', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1']).trim(), '2 of 2 holders');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('adding a second key to a holder needs proof of possession and the holder\'s consent', () => {
  const { dir, L } = ledger();
  try {
    const out = ok(['trust', 'bump', '--kind', 'root', '--ledger', L, '--channel', 'dev', '--add-key', 'bob=dev:signer-5']);
    assert.match(out, /old threshold/);
    assert.match(out, /proof of possession/);
    assert.match(out, /consent of holder bob/);
    const env = () => run(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '2', '--no-rekor']);
    // Old and new thresholds by alice and carol: not enough without signer-5's proof and bob's consent.
    for (const l of ['signer-1', 'signer-4']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '2']);
    let e = env();
    assert.notEqual(e.status, 0);
    assert.match(e.stderr, /proof of possession/);
    ok(['sign-dev', 'metadata', '--label', 'signer-5', '--ledger', L, '--kind', 'root', '--version', '2']);
    e = env();
    assert.notEqual(e.status, 0);
    assert.match(e.stderr, /consent of holder bob/);
    ok(['sign-dev', 'metadata', '--label', 'signer-3', '--ledger', L, '--kind', 'root', '--version', '2']);
    assert.equal(env().status, 0, env().stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('recovery marks only that holder and needs no consent; delegations must use registered keys', () => {
  const { dir, L } = ledger();
  try {
    const out = ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--recover', 'carol=dev:signer-6']);
    assert.match(out, /RECOVERY/);
    assert.doesNotMatch(out, /consent of holder carol/);
    const p = JSON.parse(readFileSync(join(L, 'trust/root/2.payload.json')));
    assert.equal(p['x-shipside'].holders.carol.recovery, true);
    assert.equal(p['x-shipside'].holders.alice.recovery, undefined);
    // An unregistered key in a delegation is refused.
    const t = run(['trust', 'bump', '--kind', 'targets', '--ledger', L, '--channel', 'dev', '--role', 'demo', '--role-key', 'dev:signer-1', '--role-key', 'dev:signer-9', '--role-threshold', '2']);
    assert.notEqual(t.status, 0);
    assert.match(t.stderr, /not registered under any holder/);
    // A threshold above the number of holders is refused (alice's two keys are one holder).
    const t2 = run(['trust', 'bump', '--kind', 'targets', '--ledger', L, '--channel', 'dev', '--role', 'demo', '--role-key', 'dev:signer-1', '--role-key', 'dev:signer-2', '--role-threshold', '2']);
    assert.notEqual(t2.status, 0);
    assert.match(t2.stderr, /holders/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('first holder registry: grouping an existing key with a new one needs that key\'s consent (trust and monitor)', async () => {
  const v = await import('@shipside/verify');
  const dir = mkdtempSync(join(tmpdir(), 'shipside-holders-test-'));
  try {
    const L = join(dir, 'ledger');
    ok(['devlog', 'init', '--dir', join(L, 'devlog')]);
    ok(['trust', 'init', '--ledger', L, '--channel', 'dev', '--key', 'dev:signer-1', '--key', 'dev:signer-2', '--key', 'dev:signer-3', '--threshold', '2', '--dev-log']);
    // Make root 1 a pre-holder root (no registry), as roots made before holders existed.
    const p1 = join(L, 'trust/root/1.payload.json');
    const r1 = JSON.parse(readFileSync(p1));
    delete r1['x-shipside'].holders;
    writeFileSync(p1, v.canonicalize(r1));
    for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '1']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '1']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '1']);
    // Root 2 introduces holders: alice groups the existing signer-1 with the new signer-5;
    // dave is made only of a new key.
    const out = ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--holder', 'alice=dev:signer-1,dev:signer-5', '--holder', 'dave=dev:signer-6']);
    // The first registry names every existing signer: each legacy key must sign.
    assert.match(out, /consent of holder alice: legacy key/);
    assert.doesNotMatch(out, /consent of holder dave/);
    const env = () => run(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '2', '--no-rekor']);
    for (const l of ['signer-2', 'signer-3', 'signer-5', 'signer-6']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '2']);
    const e = env();
    assert.notEqual(e.status, 0);
    assert.match(e.stderr, /consent of holder alice/);
    assert.match(e.stderr, /holder rules \(verifier\): (consent|first-registry)/);
    // The monitor applies it too: publish this root 2 without alice's consent, by hand, and tag it.
    const payload = readFileSync(join(L, 'trust/root/2.payload.json'));
    const sd = join(L, 'trust/root/sigs/2');
    const sigs = readdirSync(sd).map((f) => JSON.parse(readFileSync(join(sd, f))));
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '2']);
    const rekor = JSON.parse(readFileSync(join(L, 'trust/root/2.rekor.json')));
    writeFileSync(join(L, 'trust/root/2.json'), JSON.stringify({ payloadType: v.TUF_PAYLOAD_TYPE, payload: payload.toString('base64'), signatures: sigs, rekor }));
    const g = (...a) => assert.equal(spawnSync('git', ['-C', L, '-c', 'user.name=t', '-c', 'user.email=t@invalid', ...a]).status, 0);
    g('init', '-q', '-b', 'main');
    g('add', '-A');
    g('commit', '-q', '-m', 'ledger');
    g('tag', 'shipside/root/1');
    g('tag', 'shipside/root/2');
    const pinned = join(dir, 'pinned.json');
    writeFileSync(pinned, Buffer.from(JSON.parse(readFileSync(join(L, 'trust/root/1.json'))).payload, 'base64'));
    const m = run(['monitor', '--ledger', L, '--trusted-root', pinned]);
    assert.equal(m.status, 1, m.stdout + m.stderr);
    assert.match(m.stdout, /breaks the holder rules \((consent|first-registry)/);
    // With alice's consent (signer-1) the root is complete.
    ok(['sign-dev', 'metadata', '--label', 'signer-1', '--ledger', L, '--kind', 'root', '--version', '2']);
    assert.equal(env().status, 0, env().stderr);
    // Published and tagged, the first registry is itself a holder-change finding (an issue).
    g('add', '-A');
    g('commit', '-q', '-m', 'root 2 with consent');
    g('tag', '-f', 'shipside/root/2');
    const m2 = run(['monitor', '--ledger', L, '--trusted-root', pinned, '--json', join(dir, 'm2.json')]);
    assert.equal(m2.status, 1, m2.stdout + m2.stderr);
    const f2 = JSON.parse(readFileSync(join(dir, 'm2.json'))).findings;
    assert.ok(f2.some((x) => x.kind === 'holder-change' && /first holder registry/.test(x.detail)), m2.stdout);
    // Legacy keys named in the registry are not new people; only holders with a new key are.
    assert.ok(!f2.some((x) => x.kind === 'holder-change' && /holder k-/.test(x.detail)), m2.stdout);
    assert.ok(f2.some((x) => x.kind === 'holder-change' && /holder dave/.test(x.detail)), m2.stdout);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('bump refuses renames and two-step moves; a reused recovery marker needs consent again', () => {
  const { dir, L } = ledger();
  try {
    // Rename: removing a holder and adding another in one root.
    const r = run(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--remove-holder', 'carol', '--holder', 'erin=dev:signer-6']);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /separate root versions/);
    // Two-step move: root 2 drops signer-2 from alice ...
    ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--remove-key', 'alice=dev:signer-2']);
    for (const l of ['signer-1', 'signer-3']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '2']);
    // ... root 3 would give it to bob: refused over the whole history.
    const mv = run(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--add-key', 'bob=dev:signer-2']);
    assert.notEqual(mv.status, 0);
    assert.match(mv.stderr, /was under holder alice/);
    // Recovery in root 3, then again in root 4: the second marker does not excuse consent.
    ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--recover', 'carol=dev:signer-6']);
    for (const l of ['signer-1', 'signer-3', 'signer-6']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '3']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '3']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '3']);
    // Root 3 carries carol's recovery marker; recovering carol again in root 4 is not excused.
    const p3 = JSON.parse(readFileSync(join(L, 'trust/root/3.payload.json')));
    assert.equal(p3['x-shipside'].holders.carol.recovery, true);
    const out = ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--recover', 'carol=dev:signer-7']);
    assert.match(out, /consent of holder carol: .*recovery marker was already used/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('holderHistory: a key seen under two holders across roots is a conflict', async () => {
  const { holderHistory } = await import('../dist/holders.js');
  const { devKeyObject } = await import('../dist/keys.js');
  const v = await import('@shipside/verify');
  const k = (l) => [v.keyId(devKeyObject(l)), devKeyObject(l)];
  const [a1, ka1] = k('signer-1');
  const [a2, ka2] = k('signer-2');
  const root = (version, holders) => ({ version, keys: { [a1]: ka1, [a2]: ka2 }, 'x-shipside': { holders } });
  const h = holderHistory([root(1, { alice: { keys: [a1, a2] } }), root(2, { alice: { keys: [a1] }, bob: { keys: [a2] } })]);
  assert.equal(h.conflicts.length, 1);
  assert.match(h.conflicts[0], /was under holder alice is now under bob/);
});

test('a removed holder id is never reused: bump refuses it, and the monitor reports it', async () => {
  const { holderHistory } = await import('../dist/holders.js');
  const { devKeyObject } = await import('../dist/keys.js');
  const v = await import('@shipside/verify');
  const { dir, L } = ledger();
  try {
    // Root 2 removes carol (a removal only: no rename).
    ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--remove-holder', 'carol']);
    for (const l of ['signer-1', 'signer-3']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '2']);
    // Root 3 would give the id "carol" to someone else.
    const r = run(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--holder', 'carol=dev:signer-6']);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /holder id carol was used in an earlier root and removed/);
    // A fresh id is fine.
    ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--holder', 'erin=dev:signer-6']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  // The monitor's history check (the same helper), over roots where "carol" comes back.
  const k = (l) => [v.keyId(devKeyObject(l)), devKeyObject(l)];
  const [a, ka] = k('signer-1');
  const [c, kc] = k('signer-4');
  const [e, ke] = k('signer-6');
  const h = holderHistory([
    { version: 1, keys: { [a]: ka, [c]: kc }, 'x-shipside': { holders: { alice: { keys: [a] }, carol: { keys: [c] } } } },
    { version: 2, keys: { [a]: ka }, 'x-shipside': { holders: { alice: { keys: [a] } } } },
    { version: 3, keys: { [a]: ka, [e]: ke }, 'x-shipside': { holders: { alice: { keys: [a] }, carol: { keys: [e] } } } },
  ]);
  assert.deepEqual(h.reused, ['root 3: holder id carol reused after it was removed']);
});
