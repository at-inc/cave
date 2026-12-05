// Runs every shared vector in ../vectors/v1 (format: vectors/README.md). The vector files are
// read with this package's own Shipside JSON parser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import * as v from '../dist/index.js';

const dir = new URL('../../vectors/v1/', import.meta.url);
const load = (rel) => v.parseShipsideJson(new Uint8Array(readFileSync(new URL(rel, dir))));
const b64 = (s) => v.b64Decode(s);
const present = existsSync(new URL('bundles/', dir));
const skip = present ? false : 'vectors/v1 not present';

const counts = {};
const count = (set) => (counts[set] = (counts[set] ?? 0) + 1);

test('bundle vectors', { skip }, () => {
  const files = readdirSync(new URL('bundles/', dir)).filter((n) => n.endsWith('.json')).sort();
  assert.ok(files.length > 0);
  const failures = [];
  for (const file of files) {
    const vec = load('bundles/' + file);
    assert.equal(vec.name + '.json', file);
    const i = vec.input;
    const r = v.verifyBundle(b64(i.bundle), {
      trustedRoot: b64(i.trustedRoot),
      state: { rootVersion: i.state.rootVersion, targetsVersion: i.state.targetsVersion, floor: i.state.floor },
      now: i.now,
      product: i.product,
      channel: i.channel,
    });
    const got = r.ok
      ? { ok: true, releaseId: r.value.releaseId, sequence: r.value.statement.sequence, newState: { ...r.value.newState } }
      : { ok: false, error: r.error };
    const want = vec.expect.ok
      ? { ok: true, releaseId: vec.expect.releaseId, sequence: vec.expect.sequence, newState: { ...vec.expect.newState } }
      : { ok: false, error: vec.expect.error };
    try {
      assert.deepEqual(got, want);
      count('bundles');
    } catch {
      failures.push(`${vec.name}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
    }
  }
  assert.deepEqual(failures, []);
});

test('json vectors', { skip }, () => {
  const failures = [];
  for (const vec of load('json.json').vectors) {
    const input = b64(vec.input);
    let valid = true;
    let canonical = false;
    let form;
    try {
      const parsed = v.parseShipsideJson(input);
      form = v.canonicalize(parsed);
      canonical = v.bytesEqual(form, input);
    } catch (e) {
      if (e.code !== 'E_PARSE') throw e;
      valid = false;
    }
    const ok =
      valid === vec.valid &&
      (!valid || canonical === vec.canonical) &&
      (!valid || vec.canonicalForm === undefined || v.bytesEqual(form, b64(vec.canonicalForm)));
    // Payload view: E_PARSE / E_NONCANONICAL / ok must agree too.
    let payload;
    try {
      v.parseCanonicalPayload(input);
      payload = 'ok';
    } catch (e) {
      payload = e.code;
    }
    const wantPayload = !vec.valid ? 'E_PARSE' : vec.canonical ? 'ok' : 'E_NONCANONICAL';
    if (ok && payload === wantPayload) count('json');
    else failures.push(`${vec.name}: valid=${valid} canonical=${canonical} payload=${payload}`);
  }
  assert.deepEqual(failures, []);
});

test('encoding vectors', { skip }, () => {
  const e = load('encodings.json');
  const failures = [];
  const ascii = (b) => String.fromCharCode(...b);
  const check = (set, vec, ok) => (ok ? count('encodings') : failures.push(`${set}/${vec.name}`));
  for (const vec of e.base64) {
    const out = v.b64DecodeOrNull(ascii(b64(vec.input)));
    check('base64', vec, vec.valid ? out !== null && v.hexEncode(out) === vec.decoded : out === null);
  }
  for (const vec of e.hex) {
    const out = v.hexDecodeOrNull(ascii(b64(vec.input)));
    check('hex', vec, vec.valid ? out !== null && v.hexEncode(out) === vec.decoded : out === null);
  }
  for (const vec of e.timestamp) {
    const out = v.parseTimestamp(ascii(b64(vec.input)));
    check('timestamp', vec, vec.valid ? out === vec.unix : out === null);
  }
  for (const vec of e.der) {
    const out = v.parseDerSignature(b64(vec.input));
    check('der', vec, vec.valid ? out !== null && v.hexEncode(out) === vec.r + vec.s : out === null);
  }
  assert.deepEqual(failures, []);
});

test('merkle vectors', { skip }, () => {
  const failures = [];
  for (const vec of load('merkle.json').vectors) {
    const hashes = vec.hashes.map((h) => v.hexDecode(h));
    const got = v.verifyInclusion(vec.leafIndex, vec.treeSize, v.leafHash(b64(vec.leaf)), hashes, v.hexDecode(vec.rootHash));
    if (got === vec.valid) count('merkle');
    else failures.push(vec.name);
  }
  assert.deepEqual(failures, []);
});

test('artifact vectors', { skip }, () => {
  const a = load('artifacts.json');
  const statement = v.parseStatement(v.parseCanonicalPayload(b64(a.statement)));
  const failures = [];
  for (const vec of a.vectors) {
    const got = v.verifyArtifact(statement, vec.artifact, b64(vec.bytes));
    const want = vec.expect.ok ? { ok: true } : { ok: false, error: vec.expect.error };
    try {
      assert.deepEqual(got, want);
      count('artifacts');
    } catch {
      failures.push(vec.name);
    }
  }
  assert.deepEqual(failures, []);
});

test('nitro vectors', { skip }, () => {
  const a = load('artifacts.json');
  const base = v.parseCanonicalPayload(b64(a.statement));
  const failures = [];
  for (const vec of load('nitro.json').vectors) {
    const custom = v.parseCanonicalPayload(b64(vec.custom));
    const statement = v.parseStatement({ ...base, custom });
    const got = v.nitro(statement);
    const want = vec.expect.ok
      ? { ok: true, value: { pcr0: vec.expect.pcr0, pcr1: vec.expect.pcr1, pcr2: vec.expect.pcr2 } }
      : { ok: false, error: vec.expect.error };
    try {
      assert.deepEqual(got, want);
      count('nitro');
    } catch {
      failures.push(`${vec.name}: ${JSON.stringify(got)}`);
    }
  }
  assert.deepEqual(failures, []);
});

test('vector counts', { skip }, () => {
  console.log('vector passes: ' + JSON.stringify(counts));
});
