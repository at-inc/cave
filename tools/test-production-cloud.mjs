// Offline profile regression. Build shipside/ts first. Test pins exist only in a disposable source copy.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import * as v from '../shipside/ts/dist/index.js';
import { makeEnvelope, newKey, newLog, rootDoc, statementDoc, targetsDoc } from '../shipside/ts/test/fixture.mjs';

test('production-cloud compiles only its own approved inputs and verifies signed tree changes', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'cave-profile-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const source = resolve(import.meta.dirname, '../enclave');
  for (const f of ['Cargo.toml', 'Cargo.lock', 'crates', 'dev', 'deploy']) {
    cpSync(join(source, f), join(dir, f), { recursive: true });
  }
  const channel = 'production-cloud';
  const rootPath = join(dir, 'deploy/shipside-root-production-cloud.json');
  const keysPath = join(dir, 'deploy/cave-keys-production-cloud.json');
  const cargo = (command, args, expected = 0, features = channel) => {
    const r = spawnSync('cargo', [command, '--locked', '--offline', '-p', 'cave', '--features', features, ...args],
      { cwd: dir, encoding: 'utf8', env: { ...process.env, CARGO_TARGET_DIR: join(dir, 'target') } });
    assert.equal(r.status, expected, r.stderr + r.stdout);
    return r.stdout + (expected === 101 ? r.stderr : '');
  };
  rmSync(rootPath, { force: true });
  rmSync(keysPath, { force: true });
  assert.match(cargo('check', ['--lib'], 101), /shipside-root-production-cloud\.json/);

  const rootKeys = [newKey(null), newKey(null)];
  const releaseKeys = [newKey(null), newKey(null)];
  const log = newLog('rekor.sigstore.dev - 1');
  const root = rootDoc({ rootKeys, targetsKeys: rootKeys, logs: [log] });
  root['x-shipside'] = { channel, logs: [{ rekorV1: 'rekor.sigstore.dev', public: log.entry.public }] };
  const pin = v.canonicalize(root);
  writeFileSync(rootPath, pin);
  const point = () => generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  const callers = ['api', 'cloud-agent', 'cloud-vault'].map((service) => ({ service, public: point() }));
  writeFileSync(keysPath, JSON.stringify({ callers, capabilityKeys: [point()] }));
  assert.match(cargo('check', ['--lib'], 101, 'staging,production-cloud'), /mutually exclusive/);
  cargo('test', ['--lib', '--test', 'review_trust']);
  const keys = JSON.parse(cargo('run', ['--example', 'print-keys']));
  assert.equal(keys.channel, channel);
  assert.equal(keys.dev, false);
  assert.deepEqual(keys.callers.map(({ service, public: p }) => ({ service, public: p })), callers);

  const targets = targetsDoc({ releaseKeys });
  targets['x-shipside'].channel = channel;
  const metadata = makeEnvelope(v.TUF_PAYLOAD_TYPE, v.canonicalize(targets), rootKeys, log);
  const file = join(dir, 'bundle.json');
  const verify = (exit = 0) => JSON.parse(cargo('run', ['--example', 'verify-bundle', '--', file, '--now', '1800000000'], exit));
  function release(sequence, predecessors, writer, ch = channel) {
    const nitro = { pcr0: 'a'.repeat(96), pcr1: 'b'.repeat(96), pcr2: 'c'.repeat(96) };
    const doc = statementDoc({ channel: ch, sequence, predecessors, floor: 0, custom: { nitro } });
    const env = makeEnvelope(v.RELEASE_PAYLOAD_TYPE, v.canonicalize(doc), releaseKeys, writer);
    writeFileSync(file, v.canonicalize({ mediaType: v.BUNDLE_MEDIA_TYPE, root: [], targets: metadata, release: env }));
  }
  release(1, [], log);
  const first = verify();
  assert.equal(first.channel, channel);
  const next = { ...log, origin: 'rekor.sigstore.dev - 4550998590437189948' };
  release(2, [first.releaseId], next);
  assert.deepEqual(verify().predecessors, [first.releaseId]);
  release(2, [first.releaseId], newLog(next.origin));
  assert.equal(verify(1).error, 'E_REKOR_CHECKPOINT');
  release(2, [first.releaseId], next, 'production');
  assert.equal(verify(1).error, 'E_CHANNEL');
  writeFileSync(rootPath, readFileSync(join(dir, 'deploy/shipside-root.json')));
  assert.equal(verify(1).error, 'E_TRUSTED_ROOT');
  writeFileSync(keysPath, readFileSync(join(dir, 'deploy/cave-keys.json')));
  cargo('run', ['--example', 'print-keys'], 1);
});
