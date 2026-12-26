// Test retries without a Git checkout, credentials, Docker or a running enclave.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

const channel = 'production-cloud';
const mocks = String.raw`
git() { [ "$*" = "worktree prune" ]; }
cargo() {
  [[ "$*" == *'--example verify-bundle'* ]] || exit 81
  cat "$TMP/verified.json"
}
aws() {
  echo "$*" >> "$TMP/calls"
  case "$1 $2" in
    's3api list-objects-v2')
      [ "$CASE" != unreadable ] || return 82
      if [ "$6" = current ]; then
        case "$CASE" in partial|missing) echo None ;; *) echo current ;; esac
      else
        echo "releases/production-cloud-$N/cave.eif"
      fi ;;
    's3 cp')
      if [[ "$4" == */current ]]; then
        case "$CASE" in newer) echo production-cloud-3 ;; previous) echo production-cloud-1 ;; *) echo "production-cloud-$N" ;; esac
      else
        cp "$TMP/stored.json" "$5"
      fi ;;
    *) echo unexpected >> "$TMP/calls"; return 83 ;;
  esac
}
`;

for (const [n, scenario] of [
  [1, 'current'], [2, 'current'], [1, 'partial'], [2, 'previous'], [1, 'newer'],
  [2, 'missing'], [1, 'wrong'], [1, 'genesis'], [1, 'unreadable'],
]) test(`Cloud record retry for sequence ${n} with ${scenario} state`, t => {
  const dir = mkdtempSync(join(tmpdir(), 'cloud-record-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = name => join(dir, name);
  const release = `ledger/releases/cave/${channel}/${n}`;
  for (const sub of ['tools', 'enclave', release]) mkdirSync(file(sub), { recursive: true });
  copyFileSync(join(import.meta.dirname, 'deploy.sh'), file('tools/deploy.sh'));
  writeFileSync(file('fake.sh'), mocks);
  writeFileSync(file(release + '/bundle.json'), JSON.stringify({ release: {}, attachments: { proof: true } }));
  const fields = { channel, releaseId: 'id', pcr0: 'pcr' };
  writeFileSync(file('verified.json'), JSON.stringify({ ...fields, ok: true, sequence: n, predecessors: n === 1 ? [] : ['previous'] }));
  const stored = { ...fields, profile: channel, version: n, bundle: { release: scenario === 'wrong' ? { other: true } : {} } };
  if (scenario === 'genesis') stored.genesis = true;
  writeFileSync(file('stored.json'), JSON.stringify(stored));
  const result = spawnSync('bash', ['tools/deploy.sh', channel, String(n)], {
    cwd: dir,
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH, BASH_ENV: file('fake.sh'), TMP: dir, N: String(n), CASE: scenario,
      PREDECESSOR_INSTANCE: n === 1 ? '' : 'parent', PRODUCTION_CLOUD_LEDGER: 'ledger',
    },
  });
  const record = file(`deployments/${channel}/${n}/release.json`);
  assert.equal(result.status === 0, scenario === 'current', result.stdout + result.stderr);
  const calls = readFileSync(file('calls'), 'utf8');
  assert.doesNotMatch(calls, /unexpected|kms |ssm |put-object/);
  if (scenario === 'partial' || scenario === 'previous') assert.match(result.stderr, /partial .* deployment/);
  if (scenario === 'current') assert.equal(readFileSync(record, 'utf8'), JSON.stringify(stored));
  else assert.equal(existsSync(record), false);
});
