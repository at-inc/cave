// Product policies (FORMAT §5.4) written into targets by `trust init` and `trust bump targets`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'shipside');
const ENV = { ...process.env, SHIPSIDE_VERIFY_TS: 'skip', SHIPSIDE_VERIFY_RUST: 'skip', SHIPSIDE_VERIFY_CPP: 'skip', SHIPSIDE_VERIFY_SWIFT: 'skip' };
const run = (args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: ENV });
const ok = (args) => {
  const r = run(args);
  assert.equal(r.status, 0, `${args.join(' ')}\n${r.stderr}`);
  return r;
};

const CAVE = { rebuild: { channels: ['production'], command: ['tools/build.sh'], compare: { kind: 'nitro-pcrs', path: 'enclave/out/pcrs.json' } } };

function init(dir, extra, channel = 'production') {
  const L = join(dir, 'ledger');
  const builder = ok(['trust', 'builder', 'dsse', '--name', 'dev-builder', '--image', 'a'.repeat(64), '--key', 'dev:builder', '--products', 'cave']).stdout.trim();
  const r = run(['trust', 'init', '--ledger', L, '--channel', channel, '--holder', 'alice=dev:signer-1', '--holder', 'bob=dev:signer-2', '--threshold', '2',
    '--dev-log', '--role', 'cave', '--role-key', 'dev:signer-1', '--role-key', 'dev:signer-2', '--role-threshold', '2', '--builder', builder, ...extra]);
  return { L, r };
}

test('trust init writes the product policy into targets 1', () => {
  const dir = mkdtempSync(join(tmpdir(), 'shipside-policy-test-'));
  try {
    const f = join(dir, 'cave.json');
    writeFileSync(f, JSON.stringify(CAVE));
    const { L, r } = init(dir, ['--product-policy', `cave=${f}`]);
    assert.equal(r.status, 0, r.stderr);
    assert.doesNotMatch(r.stderr, /does not list|no role/);
    const t = JSON.parse(readFileSync(join(L, 'trust/targets/1.payload.json')));
    assert.deepEqual(t['x-shipside'].products, { cave: CAVE });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('malformed policies are refused before anything is written', () => {
  const bad = [
    [{ rebuild: { ...CAVE.rebuild, command: [] } }, /non-empty argv/],
    [{ rebuild: { ...CAVE.rebuild, env: { PATH: 'channel' } } }, /must not map PATH/],
    [{ rebuild: { ...CAVE.rebuild, env: { PROFILE: 'commit' } } }, /must name channel, sequence, product or version/],
    [{ rebuild: { ...CAVE.rebuild, compare: { kind: 'nitro-pcrs', path: '../pcrs.json' } } }, /relative path inside the checkout/],
    [{ rebuild: { ...CAVE.rebuild, compare: { kind: 'sha256', artifacts: {} } } }, /map artifact names/],
    [{ rebuild: { ...CAVE.rebuild, chanels: ['production'] } }, /unknown member rebuild.chanels/],
    [{ rebild: CAVE.rebuild }, /unknown member rebild/],
  ];
  for (const [p, re] of bad) {
    const dir = mkdtempSync(join(tmpdir(), 'shipside-policy-test-'));
    try {
      const { r } = init(dir, ['--product-policy', `cave=${JSON.stringify(p)}`]);
      assert.notEqual(r.status, 0, JSON.stringify(p));
      assert.match(r.stderr, re);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('a policy that skips the targets channel or names an undelegated product is noted', () => {
  const dir = mkdtempSync(join(tmpdir(), 'shipside-policy-test-'));
  try {
    const p = { rebuild: { ...CAVE.rebuild, channels: ['staging'] } };
    const { r } = init(dir, ['--product-policy', `cave=${JSON.stringify(p)}`, '--product-policy', `other=${JSON.stringify(CAVE)}`]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stderr, /cave rebuild policy does not list this targets' channel production/);
    assert.match(r.stderr, /no role is delegated product other/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a targets bump keeps the policy, and --remove-product-policy drops it', () => {
  const dir = mkdtempSync(join(tmpdir(), 'shipside-policy-test-'));
  try {
    // sign-dev signs only dev and staging metadata.
    const { L, r } = init(dir, ['--product-policy', `cave=${JSON.stringify(CAVE)}`], 'staging');
    assert.equal(r.status, 0, r.stderr);
    ok(['devlog', 'init', '--dir', join(L, 'devlog')]);
    for (const kind of ['root', 'targets']) {
      for (const l of ['signer-1', 'signer-2']) ok(['sign-dev', 'metadata', '--label', l, '--ledger', L, '--kind', kind, '--version', '1']);
      ok(['rekor', 'upload', '--ledger', L, '--kind', kind, '--version', '1']);
      ok(['trust', 'envelope', '--ledger', L, '--kind', kind, '--version', '1']);
    }
    ok(['trust', 'bump', 'targets', '--ledger', L, '--channel', 'staging']);
    assert.deepEqual(JSON.parse(readFileSync(join(L, 'trust/targets/2.payload.json')))['x-shipside'].products, { cave: CAVE });
    ok(['trust', 'bump', 'targets', '--ledger', L, '--channel', 'staging', '--remove-product-policy', 'cave', '--force']);
    assert.equal(JSON.parse(readFileSync(join(L, 'trust/targets/2.payload.json')))['x-shipside'].products, undefined);
    const missing = run(['trust', 'bump', 'targets', '--ledger', L, '--channel', 'staging', '--remove-product-policy', 'other', '--force']);
    assert.notEqual(missing.status, 0);
    assert.match(missing.stderr, /has no policy for other/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
