// Runs a bundle through @shipside/verify in-process and through every other available verifier
// CLI (Rust, C++, Swift, and the TypeScript CLI), and compares their one-line outputs exactly.

import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyBundle, type State } from '@shipside/verify';
import { exists, note } from './util.js';

/** The repository root (tools/dist/.. /..). */
export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

export type Check = { bundle: Uint8Array; trustedRoot: Uint8Array; product: string; channel: string; now: number; state?: State };

/** The canonical one-line result every verifier CLI prints. */
export function libLine(c: Check): string {
  const state = c.state ?? { rootVersion: 0, targetsVersion: 0, floor: 0 };
  const r = verifyBundle(c.bundle, { trustedRoot: c.trustedRoot, state, now: c.now, product: c.product, channel: c.channel });
  if (!r.ok) return JSON.stringify({ ok: false, error: r.error });
  const s = r.value.newState;
  return JSON.stringify({
    ok: true,
    releaseId: r.value.releaseId,
    sequence: r.value.statement.sequence,
    newState: { rootVersion: s.rootVersion, targetsVersion: s.targetsVersion, floor: s.floor },
  });
}

export type Cli = { name: string; argv: string[] };

const CANDIDATES: Record<string, string[][]> = {
  ts: [['ts/bin/shipside-verify']],
  rust: [['rust/target/release/shipside-verify'], ['rust/target/debug/shipside-verify']],
  cpp: [['cpp/bin/shipside-verify'], ['cpp/out/shipside-verify'], ['cpp/build/shipside-verify']],
  swift: [
    ['swift/.build/release/shipside-verify'],
    ['swift/.build/release/shipside-signer', 'verify'],
    ['swift/.build/debug/shipside-verify'],
    ['swift/.build/debug/shipside-signer', 'verify'],
  ],
};

/** Finds verifier CLIs: env SHIPSIDE_VERIFY_<LANG> (a command, words split on spaces) or the build outputs. */
export function findClis(): { found: Cli[]; missing: string[] } {
  const found: Cli[] = [];
  const missing: string[] = [];
  for (const [name, cands] of Object.entries(CANDIDATES)) {
    const env = process.env[`SHIPSIDE_VERIFY_${name.toUpperCase()}`];
    if (env === 'skip') {
      missing.push(name);
      continue;
    }
    if (env) {
      found.push({ name, argv: env.split(' ').filter(Boolean) });
      continue;
    }
    const hit = cands.find((c) => exists(join(REPO_ROOT, c[0]!)));
    if (hit) found.push({ name, argv: [join(REPO_ROOT, hit[0]!), ...hit.slice(1)] });
    else missing.push(name);
  }
  return { found, missing };
}

export type CrossResult = { line: string; results: { name: string; line: string; exit: number | null }[]; missing: string[]; agree: boolean };

export function crossCheck(c: Check, require: string[] = []): CrossResult {
  const line = libLine(c);
  const { found, missing } = findClis();
  for (const r of require) if (missing.includes(r)) throw new Error(`required verifier ${r} is not available`);
  const tmp = mkdtempSync(join(tmpdir(), 'shipside-check-'));
  const results: CrossResult['results'] = [];
  try {
    const b = join(tmp, 'bundle.json');
    const t = join(tmp, 'root.json');
    writeFileSync(b, c.bundle);
    writeFileSync(t, c.trustedRoot);
    const state = c.state ?? { rootVersion: 0, targetsVersion: 0, floor: 0 };
    for (const cli of found) {
      const args = [
        ...cli.argv.slice(1),
        '--bundle', b, '--trusted-root', t, '--product', c.product, '--channel', c.channel, '--now', String(c.now),
        '--root-version', String(state.rootVersion), '--targets-version', String(state.targetsVersion), '--floor', String(state.floor),
      ];
      const r = spawnSync(cli.argv[0]!, args, { encoding: 'utf8', timeout: 120_000 });
      const out = (r.stdout ?? '').trim();
      if (r.status === 2 || r.error) note(`${cli.name}: ${(r.stderr ?? '').trim() || r.error?.message}`);
      results.push({ name: cli.name, line: out, exit: r.status });
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  const agree = results.every((r) => r.line === line);
  return { line, results, missing, agree };
}

export function reportCross(x: CrossResult): void {
  note(`@shipside/verify (library): ${x.line}`);
  for (const r of x.results) note(`${r.line === x.line ? 'agree   ' : 'DISAGREE'} ${r.name.padEnd(5)} exit ${r.exit}: ${r.line}`);
  for (const m of x.missing) note(`!!! SKIPPED ${m}: no shipside-verify CLI built for ${m} (set SHIPSIDE_VERIFY_${m.toUpperCase()} or build it)`);
}
