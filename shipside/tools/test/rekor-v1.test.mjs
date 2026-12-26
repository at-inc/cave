// One URL and one service key. Each shard has its own Merkle tree and signed checkpoints.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomInt } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as v from '@shipside/verify';
import { assembleMain } from '../dist/assemble.js';
import { DevLog } from '../dist/devlog.js';
import { draftMain } from '../dist/draft.js';
import { devKeyObject, devPoint, devSecret, signDigestB64 } from '../dist/keys.js';
import { rekorMain } from '../dist/rekor.js';
import { draftPaths, trustMain } from '../dist/trust.js';

function sign(type, path, dir) {
  const digest = v.signingDigest(type, readFileSync(path));
  mkdirSync(dir, { recursive: true });
  for (const label of ['signer-1', 'signer-2']) {
    const keyid = v.keyId(devKeyObject(label));
    const sig = signDigestB64(devSecret(label), digest);
    writeFileSync(join(dir, keyid + '.json'), JSON.stringify({ keyid, sig }));
  }
}

test('publish, roll over between signers, retry archived entries, renew metadata and publish again', async (t) => {
  const ledger = mkdtempSync(join(tmpdir(), 'shipside-rollover-'));
  t.after(() => rmSync(ledger, { recursive: true, force: true }));
  const base = ['--ledger', ledger];
  const url = 'https://log.invalid';
  const service = 'rekor.sigstore.dev';
  const shard = (id) => {
    const dir = join(ledger, 'tree-' + id);
    DevLog.init(dir, service + ' - ' + id, 'test-log');
    return new DevLog(dir);
  };
  const first = shard(1);
  let active = first;
  let rollover = false;
  let retries = 0;
  const entries = new Map();
  t.mock.method(globalThis, 'fetch', async (href, init) => {
    const path = url + '/api/v1/log/entries';
    if (init.method === 'POST') {
      assert.equal(href, path);
      const uuid = v.hexEncode(v.leafHash(Buffer.from(init.body)));
      if (entries.has(uuid)) {
        retries++;
        return new Response('', { status: 409, headers: { location: path + '/' + uuid } });
      }
      const { index } = active.append(JSON.parse(init.body));
      const entry = active.logEntry(index);
      if (active !== first) entry.logIndex += first.size; // global index, local proof
      entries.set(uuid, { [uuid]: entry });
      // Close the first writer after the first signer of release 2. The new ID was unknown at enrollment.
      if (rollover && active === first) active = shard(randomInt(2, 2 ** 40));
      else if (rollover) {
        const bad = structuredClone(entry);
        const proof = bad.verification.inclusionProof;
        proof.checkpoint = proof.checkpoint.replace('— ' + service, '— wrong');
        return Response.json({ [uuid]: bad }, { status: 201 });
      }
      return Response.json({ [uuid]: entry }, { status: 201 });
    }
    const uuid = href.split('/').pop();
    assert.equal(href, path + '/' + uuid);
    return Response.json(entries.get(uuid));
  });

  const image = 'a'.repeat(64);
  const builder = { id: 'dsse:demo@' + image, kind: 'dsse-key', products: ['demo'],
    dsse: { image, keys: [v.hexEncode(devPoint('builder'))], threshold: 1 } };
  const key = v.hexEncode(first.publicPoint());
  trustMain(['init', ...base, '--channel', 'dev', '--key', 'dev:signer-1', '--key', 'dev:signer-2',
    '--threshold', '2', '--rekor-v1', key, '--role', 'demo', '--role-key', 'dev:signer-1',
    '--role-key', 'dev:signer-2', '--role-threshold', '2', '--builder', JSON.stringify(builder)]);
  const root = draftPaths(ledger, 'root', 1).payload;
  const pin = readFileSync(root);
  assert.deepEqual(JSON.parse(pin)['x-shipside'].logs, [{ rekorV1: service, public: key }]);
  async function metadata(version) {
    for (const kind of ['root', 'targets']) {
      if (version > 1) trustMain(['bump', kind, ...base, '--channel', 'dev']);
      const paths = draftPaths(ledger, kind, version);
      sign(v.TUF_PAYLOAD_TYPE, paths.payload, paths.sigs);
      const args = [...base, '--kind', kind, '--version', String(version)];
      await rekorMain(['upload', ...args, '--url', url]);
      trustMain(['envelope', ...args]);
    }
  }
  const artifact = join(ledger, 'demo.txt');
  async function publish(sequence) {
    const dir = join(ledger, 'releases/demo/dev', String(sequence));
    const common = [...base, '--product', 'demo', '--channel', 'dev', '--sequence', String(sequence)];
    writeFileSync(artifact, 'build ' + sequence);
    draftMain([...common, '--version', String(sequence), '--artifact', artifact, '--repository',
      'https://github.com/example/demo', '--commit', String(sequence).repeat(40), '--builder-id', builder.id]);
    sign(v.RELEASE_PAYLOAD_TYPE, join(dir, 'statement.json'), join(dir, 'sigs'));
    const upload = () => rekorMain(['upload', ...common, '--url', url]);
    if (sequence === 2) {
      rollover = true;
      await assert.rejects(upload(), /E_REKOR_CHECKPOINT/);
      assert.equal(existsSync(join(dir, 'rekor.json')), false);
      rollover = false;
    }
    await upload();
    assembleMain([...common, '--trusted-root', root, '--require', process.env.E2E_REQUIRE || 'ts']);
    return readFileSync(join(dir, 'bundle.json'));
  }
  await metadata(1);
  const old = await publish(1);
  await publish(2);
  assert.equal(retries, 2);
  await publish(3); // both signers on the new shard, still using root 1 and targets 1
  await metadata(2);
  const current = await publish(4);
  assert.equal(first.size, 7);
  assert.equal(active.size, 9);
  assert.deepEqual(readFileSync(root), pin);
  const inputs = { trustedRoot: pin, product: 'demo', channel: 'dev', now: Math.floor(Date.now() / 1000),
    state: { rootVersion: 0, targetsVersion: 0, floor: 0 } };
  assert.equal(v.verifyBundle(old, inputs).ok, true);
  assert.equal(v.verifyBundle(current, inputs).ok, true);
});
