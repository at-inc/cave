import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as v from '../dist/index.js';
import { makeCheckpoint, makeEnvelope, makeWorld, newLog } from './fixture.mjs';

const service = 'rekor.sigstore.dev';
const first = service + ' - 1193050959916656506';
const next = service + ' - 4550998590437189948';
const pin = (log) => ({ rekorV1: service, public: log.entry.public });

test('a signed Rekor service pin binds the origin, key and note signer together', () => {
  const log = newLog(first);
  const other = newLog(next);
  const root = makeWorld().root1;
  const logs = (...entries) => {
    root['x-shipside'].logs = entries;
    return v.parseTrustedRoot(v.canonicalize(root)).logs;
  };
  const trusted = logs(pin(log));
  const hash = new Uint8Array(32);
  const note = (origin) => makeCheckpoint(log, 9, hash, { origin });
  const check = (n, pins = trusted) => v.verifyCheckpoint(n, pins, 9, hash);
  for (const id of ['1', '9223372036854775807', '1193050959916656506', '4550998590437189948']) {
    assert.equal(check(note(service + ' - ' + id)), true, id);
  }
  for (const id of ['', '0', '01', '-1', '+1', ' 1', '1 ', '1\r', '1.0', '١', '9223372036854775808', '12345678901234567890']) {
    assert.equal(check(note(service + ' - ' + id)), false, id);
  }
  for (const name of [service, 'REKOR.sigstore.dev - 1', service + '.evil - 1', service + '-1']) {
    assert.equal(check(note(name)), false, name);
  }
  const wrongName = Buffer.from(Buffer.from(note(next)).toString().replace('— ' + service, '— impostor'));
  assert.equal(check(wrongName), false);
  assert.equal(check(wrongName, logs({ ...log.entry, origin: next })), true); // legacy note name semantics
  assert.equal(check(note(next), logs({ ...log.entry, isRekorV1: true })), false);
  assert.equal(check(note(next), logs({ ...log.entry, origin: service })), false);
  assert.equal(check(note(next), logs(log.entry, pin(other))), false); // no policy/key mixing
  assert.equal(check(note(first), logs(log.entry, pin(other))), true);
  assert.equal(check(note(next), logs(pin(log), other.entry)), true);
  assert.equal(check(makeCheckpoint(other, 9, hash)), false);
  assert.equal(check(Buffer.from(Buffer.from(note(first)).toString().replace(first, next))), false);
  assert.equal(v.verifyCheckpoint(note(next), trusted, 8, hash), false);
  assert.equal(v.verifyCheckpoint(note(next), trusted, 9, v.sha256(hash)), false);
  for (const entry of [{ ...log.entry, rekorV1: service }, { ...pin(log), origin: false },
    { ...pin(log), rekorV1: false }, { ...pin(log), rekorV1: service + '.evil' }]) {
    assert.throws(() => logs(entry), { code: 'E_SCHEMA' });
  }
});

test('a new root cannot authorize its own transition to the new tree', () => {
  const w = makeWorld();
  w.root1['x-shipside'].logs = [{ ...w.log.entry, origin: first }];
  w.root2['x-shipside'].logs = [pin(w.log)];
  const tuf = (doc, signers, origin) => makeEnvelope(v.TUF_PAYLOAD_TYPE, v.canonicalize(doc), signers, { ...w.log, origin });
  const rotate = (origin) => tuf(w.root2, [w.r1[1], w.r2[1], w.r1[0]], origin);
  w.inputs.trustedRoot = v.canonicalize(w.root1);
  w.bundle.targets = tuf(w.targets, w.tk.slice(0, 2), next);
  w.bundle.release = makeEnvelope(v.RELEASE_PAYLOAD_TYPE, v.canonicalize(w.stmt), w.rk.slice(0, 2), { ...w.log, origin: next });
  w.bundle.root = [rotate(next)];
  assert.equal(v.verifyBundle(v.canonicalize(w.bundle), w.inputs).error, 'E_REKOR_CHECKPOINT');
  w.bundle.root = [rotate(first)];
  assert.equal(v.verifyBundle(v.canonicalize(w.bundle), w.inputs).ok, true);
});
