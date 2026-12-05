// `shipside collect`: gathers signatures for a drafted release from sigs/*.json and from comment
// lines `shipside-sig/v1 <release id> <key id> <base64 sig>` (a file or stdin, e.g. PR comments),
// verifies each against the statement and the product role in the newest targets, writes the
// valid ones to sigs/<keyid>.json and prints "n of t" (distinct public keys, FORMAT §3).
// Who posted a comment does not matter: a signature verifies or it does not.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonicalText, checkSignature, delegationFor, Ledger, validSignatures } from './ledger.js';
import { holderMap } from './holders.js';
import { die, exists, flag, need, needInt, note, opts, readText, str, writeFile } from './util.js';

export const SIG_LINE_RE = /^shipside-sig\/v1 ([0-9a-f]{64}) ([0-9a-f]{64}) ([A-Za-z0-9+/]{4,2048}={0,2})$/;

/** Parses comment text: only whole lines in the exact format count. */
export function parseSigLines(textIn: string): { releaseId: string; keyid: string; sig: string }[] {
  const out: { releaseId: string; keyid: string; sig: string }[] = [];
  for (const raw of textIn.split('\n')) {
    const line = raw.replace(/\r$/, '').trim();
    const m = SIG_LINE_RE.exec(line);
    if (m) out.push({ releaseId: m[1]!, keyid: m[2]!, sig: m[3]! });
  }
  return out;
}

export type CollectResult = { count: number; threshold: number; written: string[]; rejected: string[]; releaseId: string; keys: number };

export function collect(ledgerDir: string, product: string, channel: string, sequence: number, comments: string | undefined): CollectResult {
  const l = new Ledger(ledgerDir);
  const r = l.release(product, channel, sequence);
  if (r.hasBundle) note(`note: ${product}/${channel}/${sequence} is already published`);
  const T = l.newestTargets().targets;
  const role = delegationFor(T, product) ?? die(`targets ${T.version} delegates no role for ${product}`);
  const keys = T.delegations.keys;
  const candidates: { keyid: string; sig: string; from: string }[] = [];
  const rejected: string[] = [];
  for (const f of l.sigFiles(r.dir)) {
    if (f.entry) candidates.push({ ...f.entry, from: f.file });
    else rejected.push(`${f.file}: ${f.problem}`);
  }
  if (comments !== undefined) {
    for (const s of parseSigLines(comments)) {
      if (s.releaseId !== r.releaseId) {
        rejected.push(`comment line for release ${s.releaseId.slice(0, 16)}...: not this release`);
        continue;
      }
      candidates.push({ keyid: s.keyid, sig: s.sig, from: 'comment' });
    }
  }
  const written: string[] = [];
  for (const c of candidates) {
    const v = checkSignature(c, role, keys, r.digest);
    if (!v.ok) {
      rejected.push(`${c.from} (key ${c.keyid.slice(0, 16)}...): ${v.reason}`);
      continue;
    }
    const path = join(r.dir, 'sigs', `${c.keyid}.json`);
    const body = canonicalText({ keyid: c.keyid, sig: c.sig }) + '\n';
    // Keep an existing valid signature by the same key; ECDSA signatures differ per signing.
    if (exists(path)) {
      const cur = readText(path);
      if (cur === body) continue;
      try {
        const old = JSON.parse(cur);
        if (checkSignature(old, role, keys, r.digest).ok) continue;
      } catch {
        /* replace an unreadable file */
      }
    }
    writeFile(path, body);
    written.push(path);
  }
  const all = l.sigFiles(r.dir).flatMap((f) => (f.entry ? [f.entry] : []));
  // Thresholds count holders, resolved with the newest root's registry (FORMAT §3.1).
  const v = validSignatures(all, role, keys, r.digest, holderMap(l.newestRoot().opened.value));
  return { count: v.distinct, threshold: role.threshold, written, rejected, releaseId: r.releaseId, keys: v.points };
}

export function collectMain(argv: string[]): void {
  const { values: o } = opts(argv, {
    ledger: { type: 'string' },
    product: { type: 'string' },
    channel: { type: 'string' },
    sequence: { type: 'string' },
    comments: { type: 'string' },
    json: { type: 'boolean' },
    'require-threshold': { type: 'boolean' },
  });
  const c = str(o, 'comments');
  const comments = c === undefined ? undefined : c === '-' ? readFileSync(0, 'utf8') : readText(c);
  const res = collect(need(o, 'ledger'), need(o, 'product'), need(o, 'channel'), needInt(o, 'sequence', 1), comments);
  for (const w of res.written) note(`wrote ${w}`);
  for (const r of res.rejected) note(`ignored ${r}`);
  if (flag(o, 'json')) process.stdout.write(JSON.stringify({ count: res.count, threshold: res.threshold, met: res.count >= res.threshold, holders: res.count, keys: res.keys, releaseId: res.releaseId, written: res.written.length }) + '\n');
  else process.stdout.write(`${res.count} of ${res.threshold} holders\n`);
  if (res.keys > res.count) note(`(${res.keys} keys signed; keys of one holder count once)`);
  if (flag(o, 'require-threshold') && res.count < res.threshold) process.exitCode = 1;
}
