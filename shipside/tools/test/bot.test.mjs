// The bot's Block Kit messages: payload snapshots for every event, Slack's limits, and the D8 rules
// (escaped values, validated URLs, no shell syntax from the ledger in commands).
// Run: npm test. After an intended change to the messages: UPDATE_SNAPSHOTS=1 npm test, and review
// the diff of test/snapshots/bot/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { releaseMessage, monitorMessage, testMessage, buildMessage, signSteps } from '../dist/bot.js';
import { renderText } from '../dist/blocks.js';

const SNAP = join(dirname(fileURLToPath(import.meta.url)), 'snapshots', 'bot');
const UPDATE = process.env.UPDATE_SNAPSHOTS === '1';

const hex = (c, n = 64) => c.repeat(n);
const RID = '7f31745e72db48ce73060407cdc150afb4a41302070f6e718aa85089621b5fa2';

function rel({ product = 'cave', channel = 'production', sequence = 17, version = '1.4.0', first = false, ...over } = {}) {
  return {
    product,
    channel,
    sequence,
    releaseId: RID,
    statement: {
      _type: 'shipside/release/v1',
      product,
      channel,
      version,
      sequence,
      floor: 12,
      artifacts: [
        { name: 'cave.eif', sha256: hex('ab'), size: 412345678 },
        { name: 'build-manifest.json', sha256: hex('cd'), size: 512 },
      ],
      source: {
        repository: 'https://github.com/at-inc/cave',
        commit: hex('1', 40),
        previousCommit: first ? '' : hex('2', 40),
        ref: 'refs/heads/main',
      },
      builder: { id: `github:at-inc/shipside/.github/workflows/build.yml@${hex('3', 40)}`, provenance: [] },
      predecessors: first ? [] : [hex('9')],
      ...over,
    },
  };
}

const OK0 = { ok: true, notes: ['signatures: 0 of 2 holders'], count: 0, threshold: 2 };
const OK1 = { ok: true, notes: ['signatures: 1 of 2 holders'], count: 1, threshold: 2 };
const OK2 = { ok: true, notes: ['signatures meet the threshold; not logged yet'], count: 2, threshold: 2 };
const OKDONE = { ok: true, notes: [], count: 2, threshold: 2 };
const FAIL = { ok: false, code: 'E_BUILDER', notes: [] };
const LINKS = {
  pr: 'https://github.com/at-inc/cave/pull/42',
  run: 'https://github.com/at-inc/cave/actions/runs/123456',
  repo: 'https://github.com/at-inc/cave',
};
const BUILT = 'Built on `ubuntu-24.04-arm` (GitHub-hosted) in docker mode (network on; relies on hash-pinned inputs).';

const CASES = {
  'draft-staging': () =>
    releaseMessage('draft', { r: rel({ channel: 'staging', sequence: 11, version: '0.11.0' }), v: OK0, ...LINKS, ledgerPath: 'ledger', ledgerUrl: LINKS.repo, builtOn: BUILT }),
  'draft-production-rebuild': () =>
    releaseMessage('draft', { r: rel(), v: OK0, ...LINKS, ledgerPath: 'ledger', ledgerUrl: LINKS.repo, builtOn: BUILT, rebuild: { targetsVersion: 5, payloadFile: true } }),
  'draft-first-release-failed-check': () =>
    releaseMessage('draft', { r: rel({ sequence: 1, first: true }), v: FAIL, ...LINKS, ledgerPath: 'ledger', ledgerUrl: LINKS.repo, rebuild: { targetsVersion: 5, payloadFile: false } }),
  'draft-dry-run': () => releaseMessage('draft', { r: rel({ channel: 'dev', sequence: 3 }), v: OK0, ...LINKS, ledgerPath: '.', dryRun: true }),
  'signature-1-of-2': () => releaseMessage('signature', { r: rel(), v: OK1, ...LINKS, newKeys: [hex('e')] }),
  'signature-2-of-2': () => releaseMessage('signature', { r: rel(), v: OK2, ...LINKS, newKeys: [hex('f')] }),
  threshold: () => releaseMessage('threshold', { r: rel(), v: OK2, ...LINKS }),
  rekor: () => releaseMessage('rekor', { r: rel(), v: OKDONE, ...LINKS, logIndex: 987654321 }),
  published: () => releaseMessage('published', { r: rel(), v: OKDONE, ...LINKS }),
  'deploy-start': () => releaseMessage('deploy', { r: rel(), v: OKDONE, ...LINKS, status: 'start' }),
  'deploy-success': () => releaseMessage('deploy', { r: rel(), v: OKDONE, ...LINKS, status: 'success' }),
  'deploy-failure': () => releaseMessage('deploy', { r: rel(), v: OKDONE, ...LINKS, status: 'failure', detail: 'stack update failed (rollback complete)' }),
  'monitor-alarm': () =>
    monitorMessage(
      [
        { kind: 'unexplained', logIndex: 4242, digest: hex('a') },
        { kind: 'fork', digest: hex('b') },
        { kind: '<!channel> injected', note: 'ignored' },
      ],
      'https://github.com/at-inc/cave/issues/7',
      LINKS.run,
    ),
  test: () => testMessage(LINKS.run),
  'release-unreadable': () => buildMessage('signature', { ledger: '/nonexistent/ledger', product: 'cave', channel: 'production', sequence: '17', run: LINKS.run }),
};

/** Slack's Block Kit limits and the shapes the bot uses (https://docs.slack.dev/reference/block-kit). */
function checkLimits(m) {
  assert.equal(typeof m.text, 'string');
  assert.ok(m.text.length > 0 && m.text.length <= 3000);
  assert.doesNotMatch(m.text, /:[a-z_]+:/, 'no emoji codes in the notification text');
  assert.ok(m.blocks.length >= 2 && m.blocks.length <= 50);
  assert.equal(m.blocks[0].type, 'header', 'every message starts with a header');
  const ids = new Set();
  for (const b of m.blocks) {
    switch (b.type) {
      case 'header':
        assert.equal(b.text.type, 'plain_text');
        assert.ok(b.text.text.length <= 150);
        assert.doesNotMatch(b.text.text, /[<>&]/);
        break;
      case 'section':
        if (b.text) assert.ok(b.text.type === 'mrkdwn' && b.text.text.length <= 3000);
        else {
          assert.ok(b.fields.length >= 1 && b.fields.length <= 10);
          for (const f of b.fields) assert.ok(f.type === 'mrkdwn' && f.text.length <= 2000);
        }
        break;
      case 'context':
        assert.ok(b.elements.length >= 1 && b.elements.length <= 10);
        for (const e of b.elements) assert.ok(e.type === 'mrkdwn' && e.text.length <= 2000);
        break;
      case 'actions':
        assert.ok(b.elements.length >= 1 && b.elements.length <= 25);
        for (const e of b.elements) {
          assert.equal(e.type, 'button');
          assert.ok(e.text.text.length <= 75);
          assert.match(e.url, /^(https|shipside):\/\//);
          assert.ok(!ids.has(e.action_id), 'action ids are unique');
          ids.add(e.action_id);
        }
        break;
      case 'divider':
        break;
      default:
        assert.fail(`unexpected block ${b.type}`);
    }
  }
}

for (const [name, build] of Object.entries(CASES)) {
  test(`bot message snapshot: ${name}`, () => {
    const m = build();
    checkLimits(m);
    const file = join(SNAP, `${name}.json`);
    const got = JSON.stringify(m, null, 2) + '\n';
    if (UPDATE || !existsSync(file)) {
      mkdirSync(SNAP, { recursive: true });
      writeFileSync(file, got);
      if (!UPDATE) assert.fail(`wrote missing snapshot ${name}.json; review it and run again`);
    } else assert.equal(got, readFileSync(file, 'utf8'), `snapshot ${name}.json differs (UPDATE_SNAPSHOTS=1 after review)`);
  });
}

test('bot: the independent check reads as passed or failed, at a glance', () => {
  const ok = JSON.stringify(CASES['signature-1-of-2']());
  assert.match(ok, /:white_check_mark: \*Independent check passed\.\*/);
  const bad = CASES['draft-first-release-failed-check']();
  assert.match(JSON.stringify(bad), /:x: \*Independent check failed\* \(`E_BUILDER`\)\. Do not sign/);
  assert.match(bad.text, /Independent check FAILED \(E_BUILDER\)/);
  assert.match(JSON.stringify(CASES['signature-1-of-2']()), /:large_green_square::white_large_square:  \*1 of 2 holders signed\.\* 1 more holder needed/);
});

test('bot: the draft names the exact commands, with the rebuild elsewhere when the policy asks', () => {
  const plain = renderText(CASES['draft-staging']());
  assert.match(plain, /shipside-signer sign --ledger \.\/ledger --product cave --channel staging --sequence 11 --release 7f31745e[0-9a-f]+ --label &lt;your dev key label&gt; --devlog \.\/ledger\/devlog/);
  assert.match(plain, /Review on iPhone>/);

  const prod = renderText(CASES['draft-production-rebuild']());
  assert.match(prod, /cp \.\/ledger\/trust\/targets\/5\.payload\.json targets-5\.payload\.json/);
  assert.match(prod, /separate machine with none of your signer material/);
  assert.match(
    prod,
    /shipside-signer rebuild --source-url https:\/\/github\.com\/at-inc\/cave --commit 1{40} --product cave --channel production --sequence 17 --version 1\.4\.0 --policy-from targets-5\.payload\.json --out rebuild-17\.json/,
  );
  assert.match(prod, /shipside-signer sign --ledger \.\/ledger --product cave --channel production --sequence 17 --release [0-9a-f]{64} --yubikey --rebuild-output rebuild-17\.json/);
  assert.doesNotMatch(prod, /Review on iPhone|shipside:\/\//, 'the iPhone app cannot sign a release that needs a rebuild');
  assert.match(prod, /iPhone app cannot sign this release/);

  // Without a payload file in the ledger, the payload is taken out of the signed envelope.
  assert.match(renderText(CASES['draft-first-release-failed-check']()), /jq -j \.payload \.\/ledger\/trust\/targets\/5\.json \| base64 -d &gt; targets-5\.payload\.json/);
});

test('bot: ledger values are escaped, and never reach a shell command unvetted', () => {
  const hostile = '1.0 <!channel> & $(touch /tmp/x)';
  const m = releaseMessage('draft', {
    r: rel({ version: hostile, source: { repository: "https://github.com/at-inc/cave';id;'", commit: hex('1', 40), previousCommit: hex('2', 40), ref: '' } }),
    v: { ok: false, code: 'E_X', notes: ['<@U123> & <https://evil|click>'] },
    pr: 'https://github.com/o/r/pull/1|<evil>',
    run: 'javascript:alert(1)',
    ledgerPath: 'ledger',
    ledgerUrl: 'https://evil|x',
    rebuild: { targetsVersion: 5, payloadFile: true },
  });
  checkLimits(m);
  const all = JSON.stringify(m);
  assert.doesNotMatch(all, /<!channel>|<@U123>|<https:\/\/evil/);
  assert.match(all, /&lt;!channel&gt; &amp; \$\(touch \/tmp\/x\)/);
  assert.doesNotMatch(all, /pull\/1\||javascript:|evil\|x/);
  const rebuild = signSteps(rel({ version: hostile, source: { repository: "https://x/';id;'", commit: hex('1', 40), previousCommit: '', ref: '' } }), 'ledger', { targetsVersion: 5, payloadFile: true });
  const cmd = rebuild.map((s) => s.code).join('\n');
  assert.doesNotMatch(cmd, /\$\(|;id;/);
  assert.match(cmd, /--source-url <source repository from your review> .* --version <version from your review>/);
  // No buttons for URLs that failed validation.
  assert.ok(!m.blocks.some((b) => b.type === 'actions'));
});

test('bot: the CLI prints text, or the Slack payload with --json, and sends nothing with --no-send', async () => {
  const { spawnSync } = await import('node:child_process');
  const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'shipside');
  const env = { ...process.env, SLACK_BOT_TOKEN: '', SLACK_NOTIFY_USERS: '', SLACK_RELEASE_WEBHOOK: '' };
  const t = spawnSync(process.execPath, [CLI, 'bot', 'test', '--no-send'], { encoding: 'utf8', env });
  assert.equal(t.status, 0, t.stderr);
  assert.match(t.stdout, /^\*:wave: Test message from Shipside Releases\*\n/);
  const j = spawnSync(process.execPath, [CLI, 'bot', 'test', '--json', '--no-send'], { encoding: 'utf8', env });
  assert.equal(j.status, 0, j.stderr);
  const p = JSON.parse(j.stdout);
  assert.equal(p.blocks[0].type, 'header');
  assert.equal(p.text, 'Test message from Shipside Releases. Nothing to do.');
});
