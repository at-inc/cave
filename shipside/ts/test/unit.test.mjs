import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { p256 } from '@noble/curves/nist.js';
import * as v from '../dist/index.js';
import * as f from './fixture.mjs';

const te = (s) => new TextEncoder().encode(s);
const td = (b) => new TextDecoder().decode(b);
const code = (fn) => {
  try {
    fn();
  } catch (e) {
    return e.code ?? 'plain';
  }
  return 'ok';
};
const parse = (s) => v.parseShipsideJson(typeof s === 'string' ? te(s) : s);

test('parser accepts the subset', () => {
  const o = parse(' \t\r\n{"b":[1,0,true,false,{}],"a":"x\\"y\\\\z","c":9007199254740991} ');
  assert.equal(o.a, 'x"y\\z');
  assert.equal(o.c, 9007199254740991);
  assert.deepEqual(o.b.slice(0, 4), [1, 0, true, false]);
  assert.equal(td(v.canonicalize(o)), '{"a":"x\\"y\\\\z","b":[1,0,true,false,{}],"c":9007199254740991}');
  const p = parse('{"__proto__":{"x":1},"constructor":2}');
  assert.equal(Object.keys(p).length, 2);
  assert.equal(td(v.canonicalize(p)), '{"__proto__":{"x":1},"constructor":2}');
  assert.equal(Object.getPrototypeOf(p), null);
});

test('parser rejects everything else', () => {
  const bad = [
    '', ' ', '[]', '"x"', '1', 'true', '{"a":null}', '{"a":1.0}', '{"a":-1}', '{"a":1e3}', '{"a":01}', '{"a":00}',
    '{"a":9007199254740992}', '{"a":12345678901234567}', '{"a":1,"a":2}', '{"a":"\\n"}', '{"a":"\\u0041"}', '{"a":"\\/"}',
    '{"a":"\t"}', '{"a":1,}', '{"a":[1,]}', '{,}', '{"a" 1}', '{"a":1}x', '{"a":1}{}', '{"a":tru}', '{"a":True}',
    '{a:1}', "{'a':1}", '{"a":"x}', '{"a":1', '\u000c{}', '{"a":[1 2]}', '{"a":"\\"}',
  ];
  for (const s of bad) assert.equal(code(() => parse(s)), 'E_PARSE', JSON.stringify(s));
  // Non-ASCII bytes inside and outside strings, BOM.
  assert.equal(code(() => parse(Uint8Array.from([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xc3, 0xa9, 0x22, 0x7d]))), 'E_PARSE');
  assert.equal(code(() => parse(Uint8Array.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d]))), 'E_PARSE');
  assert.equal(code(() => parse('{"a":"\x7f"}')), 'E_PARSE');
  assert.equal(code(() => parse('{"a":"\x00"}')), 'E_PARSE');
});

test('depth limit is 32 with the top-level object at depth 1', () => {
  const nest = (n) => '{"a":'.repeat(n - 1) + '{}' + '}'.repeat(n - 1);
  assert.equal(code(() => parse(nest(32))), 'ok');
  assert.equal(code(() => parse(nest(33))), 'E_PARSE');
  const arrs = (n) => '{"a":' + '['.repeat(n - 1) + ']'.repeat(n - 1) + '}';
  assert.equal(code(() => parse(arrs(32))), 'ok');
  assert.equal(code(() => parse(arrs(33))), 'E_PARSE');
  assert.equal(code(() => parse('['.repeat(100000))), 'E_PARSE');
  assert.throws(() => v.canonicalize(JSON.parse(nest(33))));
  assert.doesNotThrow(() => v.canonicalize(JSON.parse(nest(32))));
});

test('canonical payload check', () => {
  assert.equal(code(() => v.parseCanonicalPayload(te('{"a":1,"b":2}'))), 'ok');
  assert.equal(code(() => v.parseCanonicalPayload(te('{"b":2,"a":1}'))), 'E_NONCANONICAL');
  assert.equal(code(() => v.parseCanonicalPayload(te('{"a":1 }'))), 'E_NONCANONICAL');
  assert.equal(code(() => v.parseCanonicalPayload(te('{"a":1}\n'))), 'E_NONCANONICAL');
  assert.equal(code(() => v.parseCanonicalPayload(te('{"a":1,"a":1}'))), 'E_PARSE');
  // Byte order sorting: uppercase before lowercase, "_" between.
  assert.equal(td(v.canonicalize({ b: 1, _: 2, B: 3, a: 4, aa: 5 })), '{"B":3,"_":2,"a":4,"aa":5,"b":1}');
  assert.throws(() => v.canonicalize({ a: 1.5 }));
  assert.throws(() => v.canonicalize({ a: -1 }));
  assert.throws(() => v.canonicalize({ a: null }));
  assert.throws(() => v.canonicalize({ a: 'é' }));
  assert.throws(() => v.canonicalize({ a: '\n' }));
});

test('base64 strict re-encode rule', () => {
  assert.deepEqual(v.b64Decode(''), new Uint8Array(0));
  assert.deepEqual(v.b64Decode('QQ=='), te('A'));
  assert.deepEqual(v.b64Decode('QUI='), te('AB'));
  assert.deepEqual(v.b64Decode('QUJD'), te('ABC'));
  for (const s of ['QQ', 'QQ=', 'QR==', 'QUJ=', 'Q===', '====', 'QU I=', 'QUI=\n', 'QUJD\nQUJD', 'QU-_', 'QQ==QQ==', '=QQ=', 'QUI', 'QUJD====']) {
    assert.equal(v.b64DecodeOrNull(s), null, s);
  }
  const all = Uint8Array.from({ length: 256 }, (_, i) => i);
  assert.equal(v.b64Encode(all), Buffer.from(all).toString('base64'));
  for (let n = 0; n < 10; n++) {
    const b = all.slice(0, n);
    assert.deepEqual(v.b64Decode(v.b64Encode(b)), b);
  }
});

test('hex strict lowercase', () => {
  assert.deepEqual(v.hexDecode('00ff10'), Uint8Array.from([0, 255, 16]));
  for (const s of ['0', 'FF', '0g', 'aB', ' 00', '0x00']) assert.equal(v.hexDecodeOrNull(s), null, s);
  assert.equal(v.isHex('ab'.repeat(32), 32), true);
  assert.equal(v.isHex('ab'.repeat(31), 32), false);
});

test('timestamps', () => {
  assert.equal(v.parseTimestamp('1970-01-01T00:00:00Z'), 0);
  assert.equal(v.parseTimestamp('2000-02-29T12:34:56Z'), 951827696);
  assert.equal(v.parseTimestamp('2028-11-25T00:00:00Z'), 1858723200);
  assert.equal(v.parseTimestamp('9999-12-31T23:59:59Z'), 253402300799);
  for (const s of [
    '1969-12-31T23:59:59Z', '1900-02-29T00:00:00Z', '2001-02-29T00:00:00Z', '2000-13-01T00:00:00Z', '2000-00-01T00:00:00Z',
    '2000-04-31T00:00:00Z', '2000-01-00T00:00:00Z', '2000-01-01T24:00:00Z', '2000-01-01T00:60:00Z', '2000-01-01T00:00:60Z',
    '2000-01-01T00:00:00z', '2000-01-01 00:00:00Z', '2000-01-01T00:00:00+00:00', '2000-01-01T00:00:00.0Z', '2000-1-01T00:00:00Z',
    '20000-01-01T00:00:00Z', '2000-01-01T00:00:00Z\n', 5,
  ]) {
    assert.equal(v.parseTimestamp(s), null, String(s));
  }
  for (const t of [0, 951827696, 1858723200, 253402300799, 1234567890]) assert.equal(v.parseTimestamp(v.formatTimestamp(t)), t);
  // Cross-check against Date for many random instants.
  for (let i = 0; i < 2000; i++) {
    const t = Math.floor(Math.random() * 253402300800);
    const iso = new Date(t * 1000).toISOString().replace(/\.000Z$/, 'Z');
    assert.equal(v.parseTimestamp(iso), t, iso);
    assert.equal(v.formatTimestamp(t), iso);
  }
});

test('ids', () => {
  for (const s of ['cave', '0', 'a-b', 'a'.repeat(64)]) assert.equal(v.isId(s), true, s);
  for (const s of ['', '-a', 'A', 'a_b', 'a.b', 'a'.repeat(65), 'a\n']) assert.equal(v.isId(s), false, s);
});

const N = v.hexDecode('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const der = (r, s) => Uint8Array.from([0x30, r.length + s.length + 4, 0x02, r.length, ...r, 0x02, s.length, ...s]);

test('DER signature grammar', () => {
  const one = [1];
  assert.deepEqual(v.parseDerSignature(der(one, one)), v.concatBytes(new Uint8Array(31), Uint8Array.of(1), new Uint8Array(31), Uint8Array.of(1)));
  // 33-byte r with 00 pad for a high first byte.
  const high = [0, 0x80, ...new Array(31).fill(1)];
  assert.notEqual(v.parseDerSignature(der(high, one)), null);
  const nMinus1 = [0, ...N.slice(0, 31), N[31] - 1];
  assert.notEqual(v.parseDerSignature(der(nMinus1, nMinus1)), null);
  const invalid = [
    der([0], one), // zero
    der(one, [0]),
    der([0, 1], one), // non-minimal
    der([0x80], one), // negative
    der([0, ...N], one), // = n
    der([0, ...N.slice(0, 31), N[31] + 1], one), // > n
    der([1, ...new Array(32).fill(0)], one), // 33 bytes, no pad
    der([0, 0, 0x80, ...new Array(30).fill(1)], one), // 34 bytes
    v.concatBytes(der(one, one), Uint8Array.of(0)), // trailing
    Uint8Array.from([0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]), // L too big
    Uint8Array.from([0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]), // L too small
    Uint8Array.from([0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]), // long-form length
    Uint8Array.from([0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]),
    Uint8Array.from([0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01]),
    Uint8Array.from([0x30, 0x06, 0x02, 0x02, 0x01, 0x02, 0x01, 0x01]), // Lr overruns
    Uint8Array.from([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x00]),
    new Uint8Array(0),
  ];
  for (const [i, d] of invalid.entries()) assert.equal(v.parseDerSignature(d), null, `case ${i}`);
  // Round trip with noble DER.
  const k = f.newKey();
  const digest = v.sha256(te('x'));
  const nobleDer = p256.sign(digest, k.secret, { prehash: false, format: 'der' });
  assert.deepEqual(v.parseDerSignature(nobleDer), p256.Signature.fromBytes(nobleDer, 'der').toBytes('compact'));
  assert.equal(v.verifyDerOverDigest(nobleDer, digest, k.point), true);
  assert.equal(v.verifyDerOverDigest(nobleDer, v.sha256(te('y')), k.point), false);
  // High-S verifies here although noble's default (lowS) would reject it.
  const hs = f.signDigest(k, digest, { highS: true });
  assert.equal(v.verifyDerOverDigest(hs, digest, k.point), true);
  assert.equal(p256.verify(v.parseDerSignature(hs), digest, k.point, { prehash: false }), false);
  // The digest is the message hash: a signature over SHA-256(digest) must not verify.
  const doubleHashed = p256.sign(digest, k.secret, { prehash: true, format: 'der' });
  assert.equal(v.verifyDerOverDigest(doubleHashed, digest, k.point), false);
});

test('points and key ids', () => {
  const k = f.newKey();
  assert.equal(v.isValidPoint(k.point), true);
  const off = k.point.slice();
  off[64] ^= 1;
  assert.equal(v.isValidPoint(off), false);
  assert.equal(v.isValidPoint(p256.getPublicKey(k.secret, true)), false);
  assert.equal(v.isValidPoint(new Uint8Array(65).fill(0).fill(4, 0, 1)), false);
  assert.equal(k.id, v.hexEncode(v.sha256(v.canonicalize(k.obj))));
  assert.deepEqual(v.pointFromPem(te(v.pemFromSpki(v.spkiFromPoint(k.point)))), k.point);
  const pem = v.pemFromSpki(v.spkiFromPoint(k.point));
  assert.deepEqual(v.pointFromPem(te(pem.slice(0, -1))), k.point); // without final newline
  assert.equal(v.pointFromPem(te(pem + '\n')), null);
  assert.equal(v.pointFromPem(te(pem.replace('\n', '\r\n'))), null);
  assert.equal(v.pointFromPem(te(pem.replace('PUBLIC KEY', 'EC PUBLIC KEY'))), null);
  const oneLine = '-----BEGIN PUBLIC KEY-----\n' + v.b64Encode(v.spkiFromPoint(k.point)) + '\n-----END PUBLIC KEY-----';
  assert.deepEqual(v.pointFromPem(te(oneLine)), k.point);
});

test('pae and signing digest', () => {
  assert.equal(td(v.pae('t', te('hello'))), 'DSSEv1 1 t 5 hello');
  assert.equal(td(v.pae(v.RELEASE_PAYLOAD_TYPE, te(''))), `DSSEv1 40 ${v.RELEASE_PAYLOAD_TYPE} 0 `);
  assert.deepEqual(v.signingDigest('t', te('hello')), v.sha256(te('DSSEv1 1 t 5 hello')));
});

test('inclusion proofs (RFC 9162) against a reference tree', () => {
  for (let size = 1; size <= 33; size++) {
    const leaves = Array.from({ length: size }, (_, i) => v.leafHash(te('leaf ' + i)));
    const root = f.merkle.mth(leaves);
    for (let i = 0; i < size; i++) {
      const path = f.merkle.auditPath(i, leaves);
      assert.equal(v.verifyInclusion(i, size, leaves[i], path, root), true, `${i}/${size}`);
      if (path.length > 0) {
        assert.equal(v.verifyInclusion(i, size, leaves[i], path.slice(1), root), false);
        assert.equal(v.verifyInclusion(i, size, leaves[i], [...path, path[0]], root), false);
      }
      if (size > 1) assert.equal(v.verifyInclusion((i + 1) % size, size, leaves[i], path, root), false);
    }
    assert.equal(v.verifyInclusion(size, size, leaves[0], [], root), false);
  }
  // Large indices beyond 32 bits do not break shifting.
  const big = 2 ** 40 + 5;
  assert.equal(v.verifyInclusion(big, big + 1, new Uint8Array(32), new Array(41).fill(new Uint8Array(32)), new Uint8Array(32)), false);
  assert.equal(v.verifyInclusion(0, 1, v.leafHash(te('x')), [], v.leafHash(te('x'))), true);
  assert.equal(v.verifyInclusion(0, 0, v.leafHash(te('x')), [], v.leafHash(te('x'))), false);
});

test('checkpoints', () => {
  const log = f.newLog('log.example - 7');
  const root = v.sha256(te('root'));
  const logs = [{ origin: log.origin, public: log.point }];
  const note = f.makeCheckpoint(log, 10, root);
  assert.equal(v.verifyCheckpoint(note, logs, 10, root), true);
  assert.equal(v.verifyCheckpoint(note, logs, 11, root), false);
  assert.equal(v.verifyCheckpoint(note, logs, 10, v.sha256(te('other'))), false);
  assert.equal(v.verifyCheckpoint(note, [{ origin: 'x', public: log.point }], 10, root), false);
  const other = f.newLog(log.origin);
  assert.equal(v.verifyCheckpoint(note, [{ origin: log.origin, public: other.point }], 10, root), false);
  // A second trusted log with the same origin: either key may sign.
  assert.equal(v.verifyCheckpoint(note, [{ origin: log.origin, public: other.point }, ...logs], 10, root), true);
  const s = td(note);
  const swap = (a, b) => te(s.replace(a, b));
  assert.equal(v.verifyCheckpoint(swap('\n10\n', '\n010\n'), logs, 10, root), false);
  assert.equal(v.verifyCheckpoint(swap('— ', '- '), logs, 10, root), false);
  assert.equal(v.verifyCheckpoint(swap('\n\n', '\n'), logs, 10, root), false);
  // Two lines only.
  const t2 = `${log.origin}\n10\n\n`;
  assert.equal(v.verifyCheckpoint(te(t2), logs, 10, root), false);
  // Signature over the text without its final newline must fail.
  const text = `${log.origin}\n10\n${v.b64Encode(root)}`;
  const der = f.signDigest(log, v.sha256(te(text)));
  const bad = te(text + '\n\n— x ' + v.b64Encode(v.concatBytes(v.logKeyHint(log.point), der)) + '\n');
  assert.equal(v.verifyCheckpoint(bad, logs, 10, root), false);
  // Extra text lines are part of the signed text.
  const extra = `${log.origin}\n10\n${v.b64Encode(root)}\nextra\n`;
  const der2 = f.signDigest(log, v.sha256(te(extra)));
  const sigB64 = v.b64Encode(v.concatBytes(v.logKeyHint(log.point), der2));
  assert.equal(v.verifyCheckpoint(te(extra + '\n\u2014 name ' + sigB64), logs, 10, root), true);
  // Appendix B.9: the line needs a non-empty name without spaces and exactly one space before the base64.
  for (const line of [`\u2014 ${sigB64}`, `\u2014  ${sigB64}`, `\u2014 name with spaces ${sigB64}`, `\u2014 name  ${sigB64}`, `\u2014 name ${sigB64} `]) {
    assert.equal(v.verifyCheckpoint(te(extra + '\n' + line + '\n'), logs, 10, root), false, JSON.stringify(line));
    // An ignored line does not spoil a valid one after it.
    assert.equal(v.verifyCheckpoint(te(extra + '\n' + line + '\n\u2014 name ' + sigB64 + '\n'), logs, 10, root), true, JSON.stringify(line));
  }
});

test('nitro profile accessor', () => {
  const pcr = (c) => c.repeat(96);
  const st = (custom) => ({ ...v.parseStatement(v.parseShipsideJson(v.canonicalize(f.statementDoc({ custom })))) });
  const good = st({ nitro: { pcr0: pcr('a'), pcr1: pcr('b'), pcr2: pcr('0') } });
  assert.deepEqual(v.nitro(good), { ok: true, value: { pcr0: pcr('a'), pcr1: pcr('b'), pcr2: pcr('0') } });
  const bads = [
    {},
    { nitro: { pcr0: pcr('a'), pcr1: pcr('b') } },
    { nitro: { pcr0: pcr('a'), pcr1: pcr('b'), pcr2: pcr('c'), pcr3: pcr('d') } },
    { nitro: { pcr0: pcr('a'), pcr1: pcr('b'), pcr2: pcr('c') }, other: 1 },
    { nitro: { pcr0: pcr('A'), pcr1: pcr('b'), pcr2: pcr('c') } },
    { nitro: { pcr0: 'a'.repeat(95), pcr1: pcr('b'), pcr2: pcr('c') } },
    { nitro: { pcr0: 'a'.repeat(98), pcr1: pcr('b'), pcr2: pcr('c') } },
    { nitro: { pcr0: pcr('g'), pcr1: pcr('b'), pcr2: pcr('c') } },
    { nitro: { pcr0: 1, pcr1: pcr('b'), pcr2: pcr('c') } },
    { nitro: [pcr('a'), pcr('b'), pcr('c')] },
    { nitro: 'x' },
    { pcr0: pcr('a'), pcr1: pcr('b'), pcr2: pcr('c') },
  ];
  for (const c of bads) assert.deepEqual(v.nitro(st(c)), { ok: false, error: 'E_SCHEMA' }, JSON.stringify(c));
  assert.deepEqual(v.nitro({ custom: te('not json') }), { ok: false, error: 'E_SCHEMA' });
  assert.deepEqual(v.nitro(null), { ok: false, error: 'E_SCHEMA' });
});

test('statement schema rules', () => {
  const ok = (over) => code(() => v.parseStatement(v.parseShipsideJson(v.canonicalize(f.statementDoc(over)))));
  assert.equal(ok({}), 'ok');
  assert.equal(ok({ predecessors: [], source: { ...f.statementDoc().source, previousCommit: '' } }), 'ok');
  assert.equal(ok({ source: { ...f.statementDoc().source, previousCommit: '' } }), 'E_SCHEMA');
  assert.equal(ok({ floor: 18 }), 'E_SCHEMA');
  assert.equal(ok({ sequence: 0, floor: 0 }), 'E_SCHEMA');
  assert.equal(ok({ version: '' }), 'E_SCHEMA');
  assert.equal(ok({ product: 'Cave' }), 'E_SCHEMA');
  assert.equal(ok({ predecessors: ['e'.repeat(64), 'e'.repeat(64)] }), 'E_SCHEMA');
  assert.equal(ok({ artifacts: [] }), 'E_SCHEMA');
  assert.equal(ok({ artifacts: [{ name: 'a b', sha256: 'a'.repeat(64), size: 1 }] }), 'E_SCHEMA');
  assert.equal(ok({ artifacts: [{ name: 'cave.eif', sha256: 'a'.repeat(64), size: 1, x: 1 }] }), 'E_SCHEMA');
  assert.equal(ok({ builder: { id: f.BUILDER, provenance: [{ artifact: 'nope', sha256: 'a'.repeat(64) }] } }), 'E_SCHEMA');
  assert.equal(ok({ source: { ...f.statementDoc().source, repository: 'http://github.com/x' } }), 'E_SCHEMA');
  assert.equal(ok({ source: { ...f.statementDoc().source, extra: '' } }), 'E_SCHEMA');
  assert.equal(ok({ custom: { anything: { goes: [1, true] } } }), 'ok');
  const art = (name) => ({ artifacts: [{ name, sha256: 'a'.repeat(64), size: 1 }], builder: { id: f.BUILDER, provenance: [] } });
  assert.equal(ok(art('.')), 'E_SCHEMA');
  assert.equal(ok(art('..')), 'E_SCHEMA');
  assert.equal(ok(art('...')), 'ok');
  assert.equal(ok(art('.hidden')), 'ok');
  assert.equal(ok(art('a..b')), 'ok');
});

test('CLI', () => {
  const dir = mkdtempSync(join(tmpdir(), 'shipside-ts-'));
  try {
    const w = f.makeWorld();
    writeFileSync(join(dir, 'bundle.json'), w.bundleBytes);
    writeFileSync(join(dir, 'root.json'), w.inputs.trustedRoot);
    const bin = new URL('../bin/shipside-verify', import.meta.url).pathname;
    const base = ['--bundle', join(dir, 'bundle.json'), '--trusted-root', join(dir, 'root.json'), '--product', 'cave', '--channel', 'production', '--now', '1800000000'];
    const out = JSON.parse(execFileSync(bin, base, { encoding: 'utf8' }));
    const lib = v.verifyBundle(w.bundleBytes, w.inputs);
    assert.deepEqual(out, { ok: true, releaseId: lib.value.releaseId, sequence: 17, newState: { rootVersion: 2, targetsVersion: 3, floor: 12 } });
    const r = spawnSync(bin, [...base, '--floor', '18'], { encoding: 'utf8' });
    assert.equal(r.status, 1);
    assert.equal(r.stdout, '{"ok":false,"error":"E_FLOOR"}\n');
    const r2 = spawnSync(bin, [...base, '--root-version', '3'], { encoding: 'utf8' });
    assert.equal(r2.stdout, '{"ok":false,"error":"E_ROOT_ROLLBACK"}\n');
    assert.equal(spawnSync(bin, ['--bundle'], { encoding: 'utf8' }).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('delegations: unique role names and paths (§5.2, B.15)', () => {
  const rk = [f.newKey(), f.newKey()];
  const role = (name, paths) => ({ name, keyids: rk.map((k) => k.id), threshold: 2, paths, terminating: true });
  const parse = (roles) => {
    const t = f.targetsDoc({ releaseKeys: rk });
    t.delegations.roles = roles;
    return code(() => v.parseTargets(v.parseShipsideJson(v.canonicalize(t))));
  };
  assert.equal(parse([role('cave', ['cave']), role('browser', ['browser', 'extension'])]), 'ok');
  assert.equal(parse([]), 'ok');
  assert.equal(parse([role('cave', ['cave']), role('cave', ['other'])]), 'E_SCHEMA');
  assert.equal(parse([role('cave', ['cave']), role('cave2', ['cave'])]), 'E_SCHEMA');
  assert.equal(parse([role('cave', ['cave', 'cave'])]), 'E_SCHEMA');
  // Non-id path strings count too.
  assert.equal(parse([role('a', ['Not An Id']), role('b', ['Not An Id'])]), 'E_SCHEMA');
  assert.equal(parse([role('a', ['x', 'y']), role('b', ['z', 'x'])]), 'E_SCHEMA');
});

test('CLI reads files byte for byte (B.16)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'shipside-ts-'));
  try {
    const w = f.makeWorld();
    const bin = new URL('../bin/shipside-verify', import.meta.url).pathname;
    const runWith = (bundle, root) => {
      writeFileSync(join(dir, 'bundle.json'), bundle);
      writeFileSync(join(dir, 'root.json'), root);
      return spawnSync(bin, ['--bundle', join(dir, 'bundle.json'), '--trusted-root', join(dir, 'root.json'), '--product', 'cave', '--channel', 'production', '--now', '1800000000'], { encoding: 'utf8' }).stdout;
    };
    assert.match(runWith(w.bundleBytes, w.inputs.trustedRoot), /"ok":true/);
    // A trailing newline on the trusted root is not stripped: the root is no longer canonical.
    assert.equal(runWith(w.bundleBytes, v.concatBytes(w.inputs.trustedRoot, te('\n'))), '{"ok":false,"error":"E_NONCANONICAL"}\n');
    // Bundles need not be canonical, so a trailing newline there is fine.
    assert.match(runWith(v.concatBytes(w.bundleBytes, te('\n')), w.inputs.trustedRoot), /"ok":true/);
    // A UTF-8 byte order mark is not removed.
    assert.equal(runWith(v.concatBytes(Uint8Array.of(0xef, 0xbb, 0xbf), w.bundleBytes), w.inputs.trustedRoot), '{"ok":false,"error":"E_PARSE"}\n');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
