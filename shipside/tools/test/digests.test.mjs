import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { readDigests } from '../dist/draft.js';

test('readDigests accepts the builder output (a top-level array)', () => {
  const d = mkdtempSync(join(tmpdir(), 'digests-'));
  const f = join(d, 'digests.json');
  const sha = 'a'.repeat(64);
  writeFileSync(f, `[{"name":"cave.eif","sha256":"${sha}","size":12},{"name":"build-manifest.json","sha256":"${sha}","size":3}]\n`);
  const list = readDigests(f);
  assert.equal(list.length, 2);
  assert.equal(list[0].name, 'cave.eif');
});

test('readDigests rejects non-Shipside JSON and non-arrays', () => {
  const d = mkdtempSync(join(tmpdir(), 'digests-'));
  for (const body of ['[{"name":"a","size":1.5}]', '{"name":"a"}', '[{"name":"a","name":"b"}]', '[null]']) {
    const f = join(d, 'x.json');
    writeFileSync(f, body);
    assert.throws(() => readDigests(f));
  }
});
