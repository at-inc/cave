// C2: the build manifest must be a subject of the SAME attestation as each artifact.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkGhResult, checkProvenance, sigstoreSubjectSets } from '../dist/provenance.js';

const sha = (b) => createHash('sha256').update(b).digest('hex');
// subjects: [name, sha256] pairs
const bundleLine = (subjects) =>
  JSON.stringify({ dsseEnvelope: { payload: Buffer.from(JSON.stringify({ _type: 'https://in-toto.io/Statement/v1', subject: subjects.map(([name, d]) => ({ name, digest: { sha256: d } })), predicateType: 'https://slsa.dev/provenance/v1' })).toString('base64') } });
const A = 'app.bin';
const M = 'build-manifest.json';

function setup(bundleText) {
  const dir = mkdtempSync(join(tmpdir(), 'shipside-prov-test-'));
  const commit = '1'.repeat(40);
  const builder = { id: `github:o/r/.github/workflows/build.yml@${commit}`, kind: 'github-actions', products: ['demo'],
    github: { workflow: 'o/r/.github/workflows/build.yml', commit, issuer: 'https://token.actions.githubusercontent.com', runnerEnvironment: 'github-hosted', modes: [{ runner: 'ubuntu-24.04', docker: false }], sigstore: 'github' } };
  const manifest = Buffer.from('{"docker":false,"hostedRunner":true,"inputsPath":"shipside.inputs.json","inputsSha256":"' + 'a'.repeat(64) + '","runner":"ubuntu-24.04"}');
  writeFileSync(join(dir, 'build-manifest.json'), manifest);
  const art = 'b'.repeat(64);
  mkdirSync(join(dir, 'provenance'));
  const bundle = bundleText(art, sha(manifest));
  for (const n of ['app.bin', 'build-manifest.json']) writeFileSync(join(dir, 'provenance', `${n}.sigstore.json`), bundle);
  const r = {
    dir,
    statement: {
      product: 'demo',
      artifacts: [{ name: 'app.bin', sha256: art, size: 1 }, { name: 'build-manifest.json', sha256: sha(manifest), size: manifest.length }],
      builder: { id: builder.id, provenance: ['app.bin', 'build-manifest.json'].map((a) => ({ artifact: a, sha256: sha(Buffer.from(bundle)) })) },
      source: { repository: 'https://github.com/o/p', commit: '2'.repeat(40) },
    },
  };
  const l = { newestTargets: () => ({ version: 1, opened: { value: { 'x-shipside': { builders: [builder] } } } }) };
  return { dir, l, r };
}

test('one attestation naming the artifact and the manifest passes (certificate part needs the files)', () => {
  const { dir, l, r } = setup((a, m) => bundleLine([[A, a], [M, m]]));
  try {
    const res = checkProvenance(l, r);
    assert.ok(res.every((x) => x.ok), JSON.stringify(res));
    assert.ok(res.some((x) => x.artifact === 'build-manifest.json' && x.detail.includes('approved mode')), JSON.stringify(res));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a manifest from another attestation (two bundles in one file) is refused', () => {
  const { dir, l, r } = setup((a, m) => `${bundleLine([[A, a]])}\n${bundleLine([[M, m]])}\n`);
  try {
    assert.equal(sigstoreSubjectSets(Buffer.from(`${bundleLine([['x', 'x']])}\n${bundleLine([['y', 'y']])}\n`)).length, 2);
    const res = checkProvenance(l, r);
    const app = res.find((x) => x.artifact === 'app.bin');
    assert.equal(app.ok, false);
    assert.match(app.detail, /exactly one subject build-manifest\.json/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the manifest digest under another subject name does not bind the manifest', () => {
  for (const [what, make] of [
    ['decoy name only', (a, m) => bundleLine([[A, a], ['decoy.txt', m]])],
    ['two subjects named build-manifest.json', (a, m) => bundleLine([[A, a], [M, m], [M, 'f'.repeat(64)]])],
    ['manifest name with another digest, digest under another name', (a, m) => bundleLine([[A, a], [M, 'e'.repeat(64)], ['other', m]])],
  ]) {
    const { dir, l, r } = setup(make);
    try {
      const app = checkProvenance(l, r).find((x) => x.artifact === A);
      assert.equal(app.ok, false, what);
      assert.match(app.detail, /build-manifest\.json/, what);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('gh result: the verified statement must name build-manifest.json with the manifest digest', () => {
  const commit = '1'.repeat(40);
  const b = { github: { workflow: 'o/r/.github/workflows/build.yml', commit, issuer: 'https://token.actions.githubusercontent.com', runnerEnvironment: 'github-hosted' } };
  const r = { statement: { source: { repository: 'https://github.com/o/p', commit: '2'.repeat(40) } } };
  const cert = { issuer: b.github.issuer, buildSignerURI: `https://github.com/${b.github.workflow}@refs/heads/main`, buildSignerDigest: commit, runnerEnvironment: 'github-hosted', sourceRepositoryURI: r.statement.source.repository, sourceRepositoryDigest: r.statement.source.commit };
  const art = 'a'.repeat(64);
  const man = 'b'.repeat(64);
  const mk = (subjects) => [{ verificationResult: { signature: { certificate: cert }, statement: { predicateType: 'https://slsa.dev/provenance/v1', subject: subjects.map(([name, d]) => ({ name, digest: { sha256: d } })) } } }];
  assert.equal(checkGhResult(mk([[A, art], [M, man]]), b, r, art, man), undefined);
  assert.match(checkGhResult(mk([[A, art], ['decoy', man]]), b, r, art, man), /build-manifest/);
});
