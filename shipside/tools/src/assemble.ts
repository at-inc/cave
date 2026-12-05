// `shipside assemble`: builds the bundle (FORMAT §7.1) for a release from the ledger and checks it
// with @shipside/verify and every other available verifier CLI, failing on any disagreement.
//
//   shipside assemble --ledger DIR --product P --channel C --sequence N
//     [--trusted-root FILE] [--require rust,cpp,...] [--out FILE] [--now N]

import { join } from 'node:path';
import { b64Encode, BUNDLE_MEDIA_TYPE, RELEASE_PAYLOAD_TYPE } from '@shipside/verify';
import { canonicalText, channelProblem, delegationFor, Ledger, readShipside, validSignatures } from './ledger.js';
import { holderMap } from './holders.js';
import { crossCheck, reportCross } from './verifiers.js';
import { die, exists, int, isDir, listDir, need, needInt, note, nowSeconds, opts, readBytes, str, utf8, writeFile } from './util.js';

/** Builds the bundle object of a release from ledger files (nothing is written). */
export function buildBundle(l: Ledger, product: string, channel: string, sequence: number, rekorOverride?: unknown) {
  const r = l.release(product, channel, sequence);
  const T = l.newestTargets();
  const role = delegationFor(T.targets, product) ?? die(`targets ${T.version} delegates no role for ${product}`);
  const sigs = l.sigFiles(r.dir).flatMap((f) => (f.entry ? [f.entry] : []));
  const v = validSignatures(sigs, role, T.targets.delegations.keys, r.digest, holderMap(l.newestRoot().opened.value));
  const rekorPath = join(r.dir, 'rekor.json');
  const rekor = rekorOverride ?? (exists(rekorPath) ? readShipside(rekorPath) : undefined);
  const attachments: Record<string, string> = {};
  const pdir = join(r.dir, 'provenance');
  if (isDir(pdir)) {
    for (const f of listDir(pdir)) {
      const m = /^(.+)\.sigstore\.json$/.exec(f);
      if (m && r.statement.artifacts.some((a) => a.name === m[1])) attachments[m[1]!] = b64Encode(readBytes(join(pdir, f)));
    }
  }
  const envOf = (o: { envelope: any }) => {
    const e = o.envelope;
    return { payloadType: e.payloadType, payload: e.payload, signatures: e.signatures, ...(e.rekor ? { rekor: e.rekor } : {}) };
  };
  const bundle: any = {
    mediaType: BUNDLE_MEDIA_TYPE,
    root: l.roots().map((x) => envOf(x.opened)),
    targets: envOf(T.opened),
    release: {
      payloadType: RELEASE_PAYLOAD_TYPE,
      payload: b64Encode(r.payload),
      // Only valid signatures by the role, in key id order.
      signatures: v.valid,
      ...(rekor ? { rekor } : {}),
    },
  };
  if (Object.keys(attachments).length) bundle.attachments = attachments;
  return { bundle, release: r, count: v.distinct, threshold: role.threshold, hasRekor: rekor !== undefined };
}

/** The pinned root payload: --trusted-root or SHIPSIDE_TRUSTED_ROOT. Never taken from the ledger. */
export function trustedRootBytes(path?: string): Uint8Array {
  const p = path ?? process.env.SHIPSIDE_TRUSTED_ROOT;
  if (!p) die('a pinned root is required: --trusted-root FILE or SHIPSIDE_TRUSTED_ROOT (the root payload from the ceremony record, never the ledger\'s)');
  return readBytes(p);
}

export function assembleMain(argv: string[]): void {
  const { values: o } = opts(argv, {
    ledger: { type: 'string' },
    product: { type: 'string' },
    channel: { type: 'string' },
    sequence: { type: 'string' },
    'trusted-root': { type: 'string' },
    require: { type: 'string' },
    out: { type: 'string' },
    now: { type: 'string' },
  });
  const l = new Ledger(need(o, 'ledger'));
  const product = need(o, 'product');
  const channel = need(o, 'channel');
  const sequence = needInt(o, 'sequence', 1);
  const b = buildBundle(l, product, channel, sequence);
  if (b.count < b.threshold) die(`${b.count} of ${b.threshold} holders signed: below threshold (keys of one holder count once)`);
  if (!b.hasRekor) die(`no rekor.json for ${product}/${channel}/${sequence}: run shipside rekor upload first`);
  const cp = channelProblem(l.newestRoot().opened.value, l.newestTargets().opened.value, b.release.statement.channel);
  for (const m of cp.missing) note(`WARNING: ${m} (FORMAT §8.1 channel binding)`);
  if (cp.mismatch.length) die(`channel binding: ${cp.mismatch.join('; ')}`);
  const bytes = utf8(canonicalText(b.bundle) + '\n');
  const require = (str(o, 'require') ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  let x;
  try {
    x = crossCheck({ bundle: bytes, trustedRoot: trustedRootBytes(str(o, 'trusted-root')), product, channel, now: int(o, 'now') ?? nowSeconds() }, require);
  } catch (e) {
    return die((e as Error).message);
  }
  reportCross(x);
  if (!x.agree) die('verifiers DISAGREE: not writing the bundle');
  if (!x.line.startsWith('{"ok":true')) die(`the bundle does not verify: ${x.line}`);
  const out = str(o, 'out') ?? join(b.release.dir, 'bundle.json');
  writeFile(out, bytes);
  note(`wrote ${out} (verified by library${x.results.map((r) => `, ${r.name}`).join('')})`);
  process.stdout.write(`${x.line}\n`);
}
