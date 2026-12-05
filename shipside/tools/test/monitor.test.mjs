// Monitor tests (FORMAT §9): a baseline dev ledger in git, then the two attacks the monitor must
// catch: (1) a targets version published only as a bundle attachment, delegating to a new key K;
// (2) a one-signature release envelope under a tag "explaining" its own log entry.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as v from '@shipside/verify';
import { DevLog } from '../dist/devlog.js';
import { hashedRekord, toRekorObject } from '../dist/rekor.js';
import { devPoint, devSecret, devKeyObject, signDigestB64 } from '../dist/keys.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = join(HERE, '..', 'bin', 'shipside');
const ENV = { ...process.env, SHIPSIDE_VERIFY_TS: 'skip', SHIPSIDE_VERIFY_RUST: 'skip', SHIPSIDE_VERIFY_CPP: 'skip', SHIPSIDE_VERIFY_SWIFT: 'skip' };

function sh(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', env: ENV, ...opts });
  return r;
}
function ok(args, env = {}) {
  const r = sh(process.execPath, [CLI, ...args], { env: { ...ENV, ...env } });
  assert.equal(r.status, 0, `${args.join(' ')}\n${r.stderr}`);
  return r.stdout;
}
function git(dir, ...args) {
  const r = sh('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@invalid', ...args]);
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
}
const b64 = (b) => Buffer.from(b).toString('base64');

/** A git ledger with root 1, targets 1 and release demo/dev/1, all tagged. */
function baseline() {
  const dir = mkdtempSync(join(tmpdir(), 'shipside-monitor-test-'));
  const L = join(dir, 'ledger');
  ok(['devlog', 'init', '--dir', join(L, 'devlog')]);
  const image = 'a'.repeat(64);
  const builder = ok(['trust', 'builder', 'dsse', '--name', 'dev-builder', '--image', image, '--key', 'dev:builder', '--products', 'demo']).trim();
  ok(['trust', 'init', '--ledger', L, '--channel', 'dev', '--key', 'dev:signer-1', '--key', 'dev:signer-2', '--key', 'dev:signer-3', '--threshold', '2', '--dev-log',
    '--role', 'demo', '--role-key', 'dev:signer-1', '--role-key', 'dev:signer-2', '--role-key', 'dev:signer-3', '--role-threshold', '2', '--builder', builder]);
  for (const kind of ['root', 'targets']) {
    for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', kind, '--version', '1']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', kind, '--version', '1']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', kind, '--version', '1']);
  }
  const pinned = join(dir, 'pinned-root.json');
  writeFileSync(pinned, Buffer.from(JSON.parse(readFileSync(join(L, 'trust/root/1.json'))).payload, 'base64'));
  const art = join(dir, 'a.txt');
  writeFileSync(art, 'artifact\n');
  const draft = (seq) => ok(['draft', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--version', `0.${seq}`, '--artifact', art,
    '--repository', 'https://github.com/at-inc/shipside', '--commit', 'c'.repeat(40), '--builder-id', `dsse:dev-builder@${image}`, '--sequence', String(seq)]).trim();
  draft(1);
  for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'release', '--label', l, '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1']);
  ok(['rekor', 'upload', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1']);
  ok(['assemble', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1', '--trusted-root', pinned]);
  git(L, 'init', '-q', '-b', 'main');
  git(L, 'add', '-A');
  git(L, 'commit', '-q', '-m', 'ledger');
  for (const t of ['shipside/root/1', 'shipside/targets/1', 'shipside/demo/dev/1']) git(L, 'tag', t);
  return { dir, L, pinned, draft };
}

function monitor(L, pinned) {
  const r = sh(process.execPath, [CLI, 'monitor', '--ledger', L, '--trusted-root', pinned, '--json', join(L, '..', 'm.json')]);
  const rep = JSON.parse(readFileSync(join(L, '..', 'm.json'), 'utf8'));
  return { status: r.status, rep, out: r.stdout + r.stderr };
}

test('monitor: requires a pinned root', () => {
  const r = sh(process.execPath, [CLI, 'monitor', '--ledger', tmpdir()], { env: { ...ENV, SHIPSIDE_TRUSTED_ROOT: '' } });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /pinned root is required/);
});

test('monitor: a clean ledger has no findings', () => {
  const { dir, L, pinned } = baseline();
  try {
    const m = monitor(L, pinned);
    assert.equal(m.status, 0, m.out);
    assert.equal(m.rep.findings.length, 0);
    // Every counted signer's signature is logged: 2 for each of root 1, targets 1 and release 1.
    assert.equal(m.rep.entries, 6);
    assert.deepEqual(m.rep.warnings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('monitor attack 1: targets published only as an attachment, delegating to a new key K', () => {
  const { dir, L, pinned } = baseline();
  try {
    // Two targets keys sign targets 2, which delegates demo to K (signer-4); it is logged.
    const t1 = JSON.parse(Buffer.from(JSON.parse(readFileSync(join(L, 'trust/targets/1.json'))).payload, 'base64'));
    const K = devKeyObject('signer-4');
    const kid = v.keyId(K);
    const t2 = { ...t1, version: 2, delegations: { keys: { [kid]: K }, roles: [{ name: 'demo', keyids: [kid], threshold: 1, paths: ['demo'], terminating: true }] } };
    const payload = v.canonicalize(t2);
    const digest = v.signingDigest(v.TUF_PAYLOAD_TYPE, payload);
    const sigs = ['signer-1', 'signer-2'].map((l) => ({ keyid: v.keyId(devKeyObject(l)), sig: signDigestB64(devSecret(l), digest) }));
    const log = new DevLog(join(L, 'devlog'));
    const { index } = log.append(hashedRekord(v.hexEncode(digest), sigs[0].sig, devPoint('signer-1')));
    const env = { payloadType: v.TUF_PAYLOAD_TYPE, payload: b64(payload), signatures: sigs, rekor: toRekorObject(log.logEntry(index)) };
    // Hidden inside the tagged release bundle's attachments (ignored by verifiers), never at trust/targets/2.json.
    const bpath = join(L, 'releases/demo/dev/1/bundle.json');
    const bundle = JSON.parse(readFileSync(bpath));
    bundle.attachments = { ...(bundle.attachments ?? {}), 'targets-2': b64(Buffer.from(JSON.stringify(env))) };
    writeFileSync(bpath, JSON.stringify(bundle));
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'hide targets 2');
    git(L, 'tag', '-f', 'shipside/demo/dev/1');
    const m = monitor(L, pinned);
    assert.equal(m.status, 1, m.out);
    const f = m.rep.findings.find((x) => x.kind === 'unexplained' && x.digest === v.hexEncode(digest));
    assert.ok(f, `targets 2 must be unexplained:\n${m.out}`);
    // K is not watched: it appears in no verified targets version.
    assert.equal(m.rep.keys, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('monitor attack 2: a one-signature release envelope under a tag does not explain its entry', () => {
  const { dir, L, pinned, draft } = baseline();
  try {
    const rid = draft(2);
    ok(['sign-dev', 'release', '--label', 'signer-1', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2']);
    // assemble refuses below threshold; build the bundle by hand from the release-1 bundle.
    const b1 = JSON.parse(readFileSync(join(L, 'releases/demo/dev/1/bundle.json')));
    const rdir = join(L, 'releases/demo/dev/2');
    const sig = JSON.parse(readFileSync(join(rdir, 'sigs', `${v.keyId(devKeyObject('signer-1'))}.json`)));
    const b2 = { ...b1, release: { payloadType: v.RELEASE_PAYLOAD_TYPE, payload: b64(readFileSync(join(rdir, 'statement.json'))), signatures: [sig], rekor: JSON.parse(readFileSync(join(rdir, 'rekor.json'))) } };
    delete b2.attachments;
    writeFileSync(join(rdir, 'bundle.json'), JSON.stringify(b2));
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'one signature');
    git(L, 'tag', 'shipside/demo/dev/2');
    const m = monitor(L, pinned);
    assert.equal(m.status, 1, m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'unexplained' && x.digest === rid), m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'unverified-envelope' && x.digest === rid), m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'bad-tag' && /shipside\/demo\/dev\/2/.test(x.detail)), m.out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('monitor: a release that skips the previous published release is a fork', () => {
  const { dir, L, pinned, draft } = baseline();
  try {
    // Release 2 drafted with no predecessor link (as if release 1 did not exist).
    const rid = draft(2);
    const sp = join(L, 'releases/demo/dev/2/statement.json');
    const st = JSON.parse(readFileSync(sp));
    st.predecessors = [];
    st.source.previousCommit = '';
    writeFileSync(sp, v.canonicalize(st));
    for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'release', '--label', l, '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2']);
    ok(['assemble', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2', '--trusted-root', pinned]);
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'fork');
    git(L, 'tag', 'shipside/demo/dev/2');
    const m = monitor(L, pinned);
    assert.equal(m.status, 1, m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'fork'), m.out);
    assert.notEqual(rid, ''); // the original draft id differs from the forked one
    mkdirSync(join(dir, 'x'), { recursive: true });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('monitor D: a root that adds a second log (lookalike origin, own key) is a finding, and the log needs an endpoint', () => {
  const { dir, L, pinned, draft } = baseline();
  try {
    const evil = join(dir, 'evil-log');
    ok(['devlog', 'init', '--dir', evil, '--origin', 'shipside-dev-log - 1', '--key-label', 'evil']);
    ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--log', `shipside-dev-log - 1=${Buffer.from(devPoint('evil')).toString('hex')}`]);
    for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '2']);
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'root 2');
    git(L, 'tag', 'shipside/root/2');
    // Release 2 goes only to the colluders' log and is never published.
    draft(2);
    for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'release', '--label', l, '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2', '--devlog', evil]);
    git(L, 'stash', '-u', '-q');
    const m = monitor(L, pinned);
    assert.equal(m.status, 1, m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'log-change'), m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'no-endpoint' && /shipside-dev-log - 1/.test(x.detail)), m.out);
    // With an endpoint configured for that log, the hidden release itself shows up.
    const cfg = join(dir, 'logs.json');
    writeFileSync(cfg, JSON.stringify({ logs: [{ origin: 'shipside-dev-log - 1', public: Buffer.from(devPoint('evil')).toString('hex'), devlog: evil }] }));
    const r = sh(process.execPath, [CLI, 'monitor', '--ledger', L, '--trusted-root', pinned, '--logs', cfg, '--json', join(dir, 'm2.json')]);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    const rep = JSON.parse(readFileSync(join(dir, 'm2.json'), 'utf8'));
    assert.ok(rep.findings.some((x) => x.kind === 'unexplained' && /evil|shipside-dev-log - 1/.test(x.log)), r.stdout);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('monitor G: targets signed by a revoked key plus a current key after a rotation is a finding', () => {
  const { dir, L, pinned } = baseline();
  try {
    // Root 2 revokes signer-3 and adds signer-4; honest signer-1 and signer-2 sign it.
    // signer-3 is compromised: recovery replaces its holder's key with signer-4 (no consent).
    ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--recover', `k-${v.keyId(devKeyObject('signer-3')).slice(0, 12)}=dev:signer-4`]);
    // signer-4 is a new key: its proof of possession (FORMAT §7.3 step 2.5).
    for (const l of ['signer-1', 'signer-2', 'signer-4']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '2']);
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'root 2');
    git(L, 'tag', 'shipside/root/2');
    // Revoked signer-3 + current signer-2 sign targets 2: meets only root 1's targets role.
    // Root 2 no longer registers signer-3, so the delegation drops it too (tools refuse otherwise).
    ok(['trust', 'bump', 'targets', '--ledger', L, '--channel', 'dev', '--role', 'demo', '--role-key', 'dev:signer-1', '--role-key', 'dev:signer-2', '--role-key', 'dev:signer-4', '--role-threshold', '2']);
    const payload = readFileSync(join(L, 'trust/targets/2.payload.json'));
    const d = v.signingDigest(v.TUF_PAYLOAD_TYPE, payload);
    const sigs = ['signer-2', 'signer-3'].map((l) => ({ keyid: v.keyId(devKeyObject(l)), sig: signDigestB64(devSecret(l), d) }));
    mkdirSync(join(L, 'trust/targets/sigs/2'), { recursive: true });
    for (const s of sigs) writeFileSync(join(L, 'trust/targets/sigs/2', `${s.keyid}.json`), JSON.stringify(s));
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'targets', '--version', '2']);
    // trust envelope refuses (below root 2's threshold); the attacker writes it by hand.
    assert.notEqual(sh(process.execPath, [CLI, 'trust', 'envelope', '--ledger', L, '--kind', 'targets', '--version', '2']).status, 0);
    const rekor = JSON.parse(readFileSync(join(L, 'trust/targets/2.rekor.json')));
    writeFileSync(join(L, 'trust/targets/2.json'), JSON.stringify({ payloadType: v.TUF_PAYLOAD_TYPE, payload: b64(payload), signatures: sigs, rekor }));
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'targets 2');
    git(L, 'tag', 'shipside/targets/2');
    const m = monitor(L, pinned);
    assert.equal(m.status, 1, m.out);
    const id = v.hexEncode(d);
    assert.ok(m.rep.findings.some((x) => x.kind === 'unverified-envelope' && x.digest === id && /root 2/.test(x.detail)), m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'unexplained' && x.digest === id), m.out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('monitor G (side branch): forged targets tagged on a branch off the root-1 commit is still a finding (log order, not git)', () => {
  const { dir, L, pinned } = baseline();
  try {
    // signer-3 is compromised: recovery replaces its holder's key with signer-4 (no consent).
    ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--recover', `k-${v.keyId(devKeyObject('signer-3')).slice(0, 12)}=dev:signer-4`]);
    // signer-4 is a new key: its proof of possession (FORMAT §7.3 step 2.5).
    for (const l of ['signer-1', 'signer-2', 'signer-4']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '2']);
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'root 2');
    git(L, 'tag', 'shipside/root/2');
    // Root 2 no longer registers signer-3, so the delegation drops it too (tools refuse otherwise).
    ok(['trust', 'bump', 'targets', '--ledger', L, '--channel', 'dev', '--role', 'demo', '--role-key', 'dev:signer-1', '--role-key', 'dev:signer-2', '--role-key', 'dev:signer-4', '--role-threshold', '2']);
    const payload = readFileSync(join(L, 'trust/targets/2.payload.json'));
    const d = v.signingDigest(v.TUF_PAYLOAD_TYPE, payload);
    const sigs = ['signer-2', 'signer-3'].map((l) => ({ keyid: v.keyId(devKeyObject(l)), sig: signDigestB64(devSecret(l), d) }));
    mkdirSync(join(L, 'trust/targets/sigs/2'), { recursive: true });
    for (const s of sigs) writeFileSync(join(L, 'trust/targets/sigs/2', `${s.keyid}.json`), JSON.stringify(s));
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'targets', '--version', '2']);
    const rekor = JSON.parse(readFileSync(join(L, 'trust/targets/2.rekor.json')));
    const envPath = join(dir, 'forged-targets-2.json');
    writeFileSync(envPath, JSON.stringify({ payloadType: v.TUF_PAYLOAD_TYPE, payload: b64(payload), signatures: sigs, rekor }));
    // Side branch from the root-1 commit holding only the forged targets 2, tagged there.
    const g = (args, env = {}) => {
      const r = spawnSync('git', ['-C', L, '-c', 'user.name=t', '-c', 'user.email=t@invalid', ...args], { encoding: 'utf8', env: { ...process.env, ...env } });
      assert.equal(r.status, 0, r.stderr);
      return r.stdout.trim();
    };
    const idx = { GIT_INDEX_FILE: join(dir, 'side.idx') };
    const blob = g(['hash-object', '-w', envPath]);
    g(['read-tree', 'shipside/root/1'], idx);
    g(['update-index', '--add', '--cacheinfo', `100644,${blob},trust/targets/2.json`], idx);
    const tree = g(['write-tree'], idx);
    const c = g(['commit-tree', tree, '-p', 'shipside/root/1', '-m', 'side'], idx);
    g(['tag', 'shipside/targets/2', c]);
    const m = monitor(L, pinned);
    assert.equal(m.status, 1, m.out);
    const id = v.hexEncode(d);
    assert.ok(m.rep.findings.some((x) => x.kind === 'unverified-envelope' && x.digest === id && /root 2/.test(x.detail)), m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'unexplained' && x.digest === id), m.out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('monitor: a release logged after a newer targets but built on the older one is stale trust', () => {
  const { dir, L, pinned, draft } = baseline();
  try {
    // Release 2 is drafted and assembled under targets 1 ...
    draft(2);
    for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'release', '--label', l, '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2']);
    // ... but targets 2 is published and logged BEFORE release 2 is logged.
    ok(['trust', 'bump', 'targets', '--ledger', L, '--channel', 'dev']);
    for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'targets', '--version', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'targets', '--version', '2']);
    const b1 = JSON.parse(readFileSync(join(L, 'releases/demo/dev/1/bundle.json')));
    ok(['rekor', 'upload', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'targets', '--version', '2']);
    // Hand-assemble release 2 with targets 1 (assemble would use the newest targets).
    const rdir = join(L, 'releases/demo/dev/2');
    const sigs = ['signer-1', 'signer-2'].map((l) => JSON.parse(readFileSync(join(rdir, 'sigs', `${v.keyId(devKeyObject(l))}.json`))));
    const b2 = { ...b1, release: { payloadType: v.RELEASE_PAYLOAD_TYPE, payload: b64(readFileSync(join(rdir, 'statement.json'))), signatures: sigs, rekor: JSON.parse(readFileSync(join(rdir, 'rekor.json'))) } };
    delete b2.attachments;
    writeFileSync(join(rdir, 'bundle.json'), JSON.stringify(b2));
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'targets 2 and release 2');
    git(L, 'tag', 'shipside/targets/2');
    git(L, 'tag', 'shipside/demo/dev/2');
    const m = monitor(L, pinned);
    assert.equal(m.status, 1, m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'stale-trust'), m.out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('monitor M1: a signature logged before a rotation cannot date an envelope a revoked key completes afterwards', () => {
  const { dir, L, pinned } = baseline();
  try {
    // The attacker plans a forged targets 2 delegating demo to K, and has current key signer-2
    // log its signature over it BEFORE the rotation.
    const t1 = JSON.parse(Buffer.from(JSON.parse(readFileSync(join(L, 'trust/targets/1.json'))).payload, 'base64'));
    const K = devKeyObject('signer-4');
    const kid = v.keyId(K);
    const payload = v.canonicalize({ ...t1, version: 2, delegations: { keys: { [kid]: K }, roles: [{ name: 'demo', keyids: [kid], threshold: 1, paths: ['demo'], terminating: true }] } });
    const d = v.signingDigest(v.TUF_PAYLOAD_TYPE, payload);
    const sig2 = { keyid: v.keyId(devKeyObject('signer-2')), sig: signDigestB64(devSecret('signer-2'), d) };
    const log = new DevLog(join(L, 'devlog'));
    const early = log.append(hashedRekord(v.hexEncode(d), sig2.sig, devPoint('signer-2')));
    // Root 2 revokes signer-3.
    // signer-3 is compromised: recovery replaces its holder's key with signer-4 (no consent).
    ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--recover', `k-${v.keyId(devKeyObject('signer-3')).slice(0, 12)}=dev:signer-4`]);
    // signer-4 is a new key: its proof of possession (FORMAT §7.3 step 2.5).
    for (const l of ['signer-1', 'signer-2', 'signer-4']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '2']);
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'root 2');
    git(L, 'tag', 'shipside/root/2');
    // Afterwards, revoked signer-3 completes the threshold; the envelope carries signer-2's early proof.
    const sig3 = { keyid: v.keyId(devKeyObject('signer-3')), sig: signDigestB64(devSecret('signer-3'), d) };
    const log2 = new DevLog(join(L, 'devlog'));
    log2.append(hashedRekord(v.hexEncode(d), sig3.sig, devPoint('signer-3')));
    const env = { payloadType: v.TUF_PAYLOAD_TYPE, payload: b64(payload), signatures: [sig2, sig3], rekor: toRekorObject(log2.logEntry(early.index)) };
    writeFileSync(join(L, 'trust/targets/2.json'), JSON.stringify(env));
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'targets 2');
    git(L, 'tag', 'shipside/targets/2');
    // A verifier holding root 1 only would accept it; the monitor must not explain it.
    const m = monitor(L, pinned);
    assert.equal(m.status, 1, m.out);
    const id = v.hexEncode(d);
    assert.ok(m.rep.findings.some((x) => x.kind === 'unverified-envelope' && x.digest === id), m.out);
    assert.ok(m.rep.findings.filter((x) => x.kind === 'unexplained' && x.digest === id).length >= 1, m.out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('channel binding: trust init/bump require --channel and keep it; a mismatch is a monitor finding', () => {
  const dir = mkdtempSync(join(tmpdir(), 'shipside-channel-test-'));
  try {
    const L = join(dir, 'ledger');
    ok(['devlog', 'init', '--dir', join(L, 'devlog')]);
    const noChannel = sh(process.execPath, [CLI, 'trust', 'init', '--ledger', L, '--key', 'dev:signer-1', '--key', 'dev:signer-2', '--threshold', '2', '--dev-log']);
    assert.notEqual(noChannel.status, 0);
    assert.match(noChannel.stderr, /--channel is required/);
    ok(['trust', 'init', '--ledger', L, '--channel', 'dev', '--key', 'dev:signer-1', '--key', 'dev:signer-2', '--threshold', '2', '--dev-log']);
    const root = JSON.parse(readFileSync(join(L, 'trust/root/1.payload.json')));
    assert.equal(root['x-shipside'].channel, 'dev');
    assert.equal(JSON.parse(readFileSync(join(L, 'trust/targets/1.payload.json')))['x-shipside'].channel, 'dev');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('monitor: a release counted with fewer than 2 distinct holders is a finding; holder changes are reported', () => {
  const { dir, L, pinned, draft } = baseline();
  try {
    // Root 2 adds a second key (signer-4) to the holder of signer-1: proof of possession and consent.
    const h1 = `k-${v.keyId(devKeyObject('signer-1')).slice(0, 12)}`;
    ok(['trust', 'bump', 'root', '--ledger', L, '--channel', 'dev', '--add-key', `${h1}=dev:signer-4`]);
    for (const l of ['signer-1', 'signer-2', 'signer-4']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'root', '--version', '2']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'root', '--version', '2']);
    // Targets 2: the demo role at threshold 1 (tools warn; verifiers accept).
    ok(['trust', 'bump', 'targets', '--ledger', L, '--channel', 'dev', '--role', 'demo', '--role-key', 'dev:signer-1', '--role-key', 'dev:signer-4', '--role-key', 'dev:signer-2', '--role-threshold', '1']);
    for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', 'targets', '--version', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--kind', 'targets', '--version', '2']);
    ok(['trust', 'envelope', '--ledger', L, '--kind', 'targets', '--version', '2']);
    // Release 2 signed by one person's two keys.
    draft(2);
    for (const l of ['signer-1', 'signer-4']) ok(['sign-dev', 'release', '--label', l, '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2']);
    ok(['rekor', 'upload', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2']);
    ok(['assemble', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '2', '--trusted-root', pinned]);
    git(L, 'add', '-A');
    git(L, 'commit', '-q', '-m', 'root 2, targets 2, release 2');
    for (const t of ['shipside/root/2', 'shipside/targets/2', 'shipside/demo/dev/2']) git(L, 'tag', t);
    const m = monitor(L, pinned);
    assert.equal(m.status, 1, m.out);
    assert.ok(m.rep.findings.some((x) => x.kind === 'few-holders' && /fewer than 2 distinct holders \(1, from 2 keys\)/.test(x.detail)), m.out);
    assert.ok(m.rep.holderChanges.some((x) => x.includes(h1) && /keys added/.test(x)), m.out);
    assert.match(m.out, /Holder changes:/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
