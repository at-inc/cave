// Unit and integration tests of the Shipside tools. Run: npm test (builds first).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as v from '@shipside/verify';
import { DevLog, serve } from '../dist/devlog.js';
import { RekorClient, hashedRekord, toRekorObject, isPublicRekor } from '../dist/rekor.js';
import { devPoint, devSecret, signDigestB64, devKeyObject, keyIdOf } from '../dist/keys.js';
import { parseSigLines } from '../dist/collect.js';
import { checkGhResult } from '../dist/provenance.js';
import { builderProblem } from '../dist/trust.js';
import { safeUrl, buildMessage } from '../dist/bot.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = join(HERE, '..', 'bin', 'shipside');
const tmp = () => mkdtempSync(join(tmpdir(), 'shipside-tools-test-'));
const run = (args, input) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', input });

function entryFor(label, digest) {
  return hashedRekord(v.hexEncode(digest), signDigestB64(devSecret(label), digest), devPoint(label));
}

test('dev keys are the documented public test keys', () => {
  const s = devSecret('signer-1');
  assert.equal(v.hexEncode(s), v.hexEncode(v.sha256(new TextEncoder().encode('shipside-dev/signer-1'))));
  const k = devKeyObject('signer-1');
  assert.equal(k['x-shipside-hardware'], 'dev');
  assert.equal(keyIdOf(k), v.keyId(k));
});

test('devlog: every inclusion proof and checkpoint verifies with @shipside/verify', () => {
  const dir = tmp();
  try {
    DevLog.init(join(dir, 'log'));
    const log = new DevLog(join(dir, 'log'));
    const logs = [{ origin: log.origin, public: log.publicPoint() }];
    for (let n = 1; n <= 9; n++) {
      log.append(entryFor('signer-1', v.sha256(Uint8Array.of(n))));
      for (let i = 0; i < n; i++) {
        const r = toRekorObject(log.logEntry(i));
        assert.equal(r.treeSize, n);
        const ok = v.verifyInclusion(r.leafIndex, r.treeSize, v.leafHash(v.b64Decode(r.body)), r.hashes.map(v.hexDecode), v.hexDecode(r.rootHash));
        assert.ok(ok, `inclusion ${i} of ${n}`);
        assert.ok(v.verifyCheckpoint(v.b64Decode(r.checkpoint), logs, r.treeSize, v.hexDecode(r.rootHash)), `checkpoint ${n}`);
      }
    }
    // Appending the same body is idempotent.
    assert.equal(log.append(entryFor('signer-1', v.sha256(Uint8Array.of(1)))).created, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('devlog refuses an entry whose signature does not verify', () => {
  const dir = tmp();
  try {
    DevLog.init(join(dir, 'log'));
    const log = new DevLog(join(dir, 'log'));
    const d = v.sha256(Uint8Array.of(7));
    const e = hashedRekord(v.hexEncode(d), signDigestB64(devSecret('signer-2'), d), devPoint('signer-1'));
    assert.throws(() => log.append(e), /does not verify/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('rekor client against the devlog HTTP server (Rekor v1 shapes): upload, 409, proof, index', async () => {
  const dir = tmp();
  DevLog.init(join(dir, 'log'));
  const srv = await serve(join(dir, 'log'), 0);
  try {
    const c = new RekorClient(`http://127.0.0.1:${srv.port}`);
    const d = v.sha256(Uint8Array.of(42));
    const up = await c.upload(entryFor('signer-3', d));
    const again = await c.upload(entryFor('signer-3', d)); // 409 path
    assert.equal(again.uuid, up.uuid);
    const r = toRekorObject(up.entry);
    const log = new DevLog(join(dir, 'log'));
    v.checkRekor(r, d, [devPoint('signer-3')], [{ origin: log.origin, public: log.publicPoint() }]);
    assert.deepEqual(await c.searchKey(devPoint('signer-3')), [up.uuid]);
    assert.deepEqual(await c.searchKey(devPoint('signer-1')), []);
    const got = await c.entries([up.uuid]);
    assert.equal(got[0].entry.body, up.entry.body);
  } finally {
    srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('public Rekor detection', () => {
  assert.ok(isPublicRekor('https://rekor.sigstore.dev'));
  assert.ok(!isPublicRekor('http://127.0.0.1:3000'));
});

test('comment lines: only exact whole lines count', () => {
  const id = 'a'.repeat(64);
  const kid = 'b'.repeat(64);
  const lines = parseSigLines(`hello\r\nshipside-sig/v1 ${id} ${kid} MEUCIQ==\r\n> shipside-sig/v1 ${id} ${kid} AAAA\nshipside-sig/v1 ${id} ${kid} AAAA extra\n  shipside-sig/v1 ${id} ${kid} QUJD\n`);
  assert.deepEqual(lines.map((l) => l.sig), ['MEUCIQ==', 'QUJD']);
});

test('builder entries are checked against FORMAT 5.3', () => {
  const commit = '0'.repeat(40);
  const good = { id: `github:o/r/.github/workflows/build.yml@${commit}`, kind: 'github-actions', products: ['demo'], github: { workflow: 'o/r/.github/workflows/build.yml', commit, issuer: 'https://token.actions.githubusercontent.com', runnerEnvironment: 'github-hosted', modes: [{ runner: 'ubuntu-24.04-arm', docker: true }], sigstore: 'github' } };
  assert.equal(builderProblem(good), undefined);
  assert.match(builderProblem({ ...good, github: { ...good.github, modes: [] } }), /modes/);
  assert.match(builderProblem({ ...good, id: 'github:o/r/.github/workflows/build.yml@main' }), /id must be/);
  assert.match(builderProblem({ ...good, github: { ...good.github, runnerEnvironment: 'self-hosted' } }), /runnerEnvironment/);
});

test('gh attestation result: every certificate field is checked explicitly', () => {
  const commit = '1'.repeat(40);
  const src = '2'.repeat(40);
  const b = { github: { workflow: 'at-inc/shipside/.github/workflows/build.yml', commit, issuer: 'https://token.actions.githubusercontent.com', runnerEnvironment: 'github-hosted' } };
  const r = { statement: { source: { repository: 'https://github.com/example-org/cave', commit: src } } };
  const sha = '3'.repeat(64);
  const cert = { issuer: b.github.issuer, buildSignerURI: `https://github.com/${b.github.workflow}@refs/heads/main`, buildSignerDigest: commit, runnerEnvironment: 'github-hosted', sourceRepositoryURI: r.statement.source.repository, sourceRepositoryDigest: src };
  const mk = (c) => [{ verificationResult: { signature: { certificate: c }, statement: { predicateType: 'https://slsa.dev/provenance/v1', subject: [{ digest: { sha256: sha } }] } } }];
  assert.equal(checkGhResult(mk(cert), b, r, sha), undefined);
  assert.match(checkGhResult(mk({ ...cert, buildSignerDigest: '4'.repeat(40) }), b, r, sha), /build signer digest/);
  assert.match(checkGhResult(mk({ ...cert, sourceRepositoryDigest: '4'.repeat(40) }), b, r, sha), /source repository digest/);
  assert.match(checkGhResult(mk({ ...cert, runnerEnvironment: 'self-hosted' }), b, r, sha), /runner environment/);
  assert.match(checkGhResult(mk(cert), b, r, '5'.repeat(64)), /subject/);
  assert.match(checkGhResult([], b, r, sha), /no verified/);
});

test('bot: URLs are validated and text is escaped', () => {
  assert.equal(safeUrl('https://github.com/o/r/pull/1'), 'https://github.com/o/r/pull/1');
  assert.equal(safeUrl('https://evil|<x>'), undefined);
  assert.equal(safeUrl('javascript:alert(1)'), undefined);
  const m = buildMessage('test', { run: 'https://example.invalid/run|x' });
  assert.match(m.text, /^Test message from Shipside Releases/);
  assert.doesNotMatch(JSON.stringify(m), /\|x/);
});

test('CLI chain on a dev ledger: refusals for non-dev material', () => {
  const dir = tmp();
  try {
    const L = join(dir, 'ledger');
    const ok = (args, input) => {
      const r = run(args, input);
      assert.equal(r.status, 0, `${args.join(' ')}\n${r.stderr}`);
      return r.stdout;
    };
    ok(['devlog', 'init', '--dir', join(L, 'devlog')]);
    const image = 'a'.repeat(64);
    const builder = ok(['trust', 'builder', 'dsse', '--name', 'dev-builder', '--image', image, '--key', 'dev:builder', '--products', 'demo']).trim();
    ok(['trust', 'init', '--ledger', L, '--channel', 'dev', '--key', 'dev:signer-1', '--key', 'dev:signer-2', '--key', 'dev:signer-3', '--threshold', '2', '--dev-log',
      '--role', 'demo', '--role-key', 'dev:signer-1', '--role-key', 'dev:signer-2', '--role-threshold', '2', '--builder', builder]);
    assert.ok(existsSync(join(L, 'trust/root/1.payload.json')));
    for (const kind of ['root', 'targets']) {
      ok(['sign-dev', 'metadata', '--label', 'signer-1', '--ledger', L, '--kind', kind, '--version', '1']);
      // Below threshold: the envelope is refused.
      assert.notEqual(run(['trust', 'envelope', '--ledger', L, '--kind', kind, '--version', '1', '--no-rekor']).status, 0);
      ok(['sign-dev', 'metadata', '--label', 'signer-3', '--ledger', L, '--kind', kind, '--version', '1']);
      ok(['rekor', 'upload', '--ledger', L, '--kind', kind, '--version', '1']);
      ok(['trust', 'envelope', '--ledger', L, '--kind', kind, '--version', '1']);
    }
    // B.15: a second role for an already delegated product is refused, so is a duplicate path.
    const b15 = run(['trust', 'bump', 'targets', '--ledger', L, '--channel', 'dev', '--role', 'other', '--role-key', 'dev:signer-1', '--role-threshold', '1', '--role-path', 'demo']);
    assert.notEqual(b15.status, 0);
    assert.match(b15.stderr, /already delegated/);
    const art = join(dir, 'a.txt');
    writeFileSync(art, 'artifact\n');
    // Artifact names "." and ".." are invalid.
    const dot = run(['draft', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--version', '1', '--artifact', `${dir}/..`, '--repository', 'https://github.com/at-inc/shipside', '--commit', 'c'.repeat(40), '--builder-id', `dsse:dev-builder@${image}`]);
    assert.notEqual(dot.status, 0);
    assert.match(dot.stderr, /not allowed/);
    const common = ['--artifact', art, '--repository', 'https://github.com/at-inc/shipside', '--commit', 'c'.repeat(40), '--builder-id', `dsse:dev-builder@${image}`];
    // Unapproved builder: refused.
    assert.notEqual(run(['draft', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--version', '1', ...common.slice(0, -1), 'github:x']).status, 0);
    const rid = ok(['draft', '--ledger', L, '--product', 'demo', '--channel', 'production', '--version', '1', ...common]).trim();
    assert.match(rid, /^[0-9a-f]{64}$/);
    // A production statement: sign-dev refuses, and the dev log is refused for it.
    const sd = run(['sign-dev', 'release', '--label', 'signer-1', '--ledger', L, '--product', 'demo', '--channel', 'production', '--sequence', '1']);
    assert.notEqual(sd.status, 0);
    assert.match(sd.stderr, /not dev or staging/);
    // Collect from a comment line made with a dev key (as a hardware signer would post it).
    const d = v.signingDigest(v.RELEASE_PAYLOAD_TYPE, readFileSync(join(L, 'releases/demo/production/1/statement.json')));
    assert.equal(v.hexEncode(d), rid);
    const kid = v.keyId(devKeyObject('signer-2'));
    const line = `shipside-sig/v1 ${rid} ${kid} ${signDigestB64(devSecret('signer-2'), d)}\n`;
    assert.equal(ok(['collect', '--ledger', L, '--product', 'demo', '--channel', 'production', '--sequence', '1', '--comments', '-'], line).trim(), '1 of 2 holders');
    // The production channel would go to the public Rekor; only a dry run here (entries there are permanent).
    const dry = JSON.parse(ok(['rekor', 'upload', '--dry-run', '--ledger', L, '--product', 'demo', '--channel', 'production', '--sequence', '1']));
    assert.equal(dry.spec.data.hash.value, rid);
    assert.notEqual(run(['rekor', 'upload', '--ledger', L, '--product', 'demo', '--channel', 'production', '--sequence', '1', '--devlog', join(L, 'devlog')]).status, 0);
    // A dev statement can never be sent to the public Rekor.
    ok(['draft', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--version', '1', ...common]);
    ok(['sign-dev', 'release', '--label', 'signer-1', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1']);
    const pub = run(['rekor', 'upload', '--ledger', L, '--product', 'demo', '--channel', 'dev', '--sequence', '1', '--url', 'https://rekor.sigstore.dev']);
    assert.notEqual(pub.status, 0);
    assert.match(pub.stderr, /never goes to the public Rekor/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
