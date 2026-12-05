// `shipside bot <event>`: the "Shipside Releases" chat bot (DESIGN D8).
//
// Two jobs: approval UX (tell the signers a release is waiting, with the exact commands and a
// deep link for the iOS signer) and an UNTRUSTED second verifier: at every event it re-checks
// independently what exists so far and posts whether that check passed or failed (with the code).
// Its output is never read by anything and it never approves. Every message is built only from
// values this tool parsed itself (Shipside JSON is printable ASCII) plus URLs it validated.
// Messages are Slack Block Kit blocks with a one-line `text` for notifications (blocks.ts).
//
// Delivery: DMs to each member id in SLACK_NOTIFY_USERS (comma-separated) with SLACK_BOT_TOKEN
// (scopes chat:write, im:write) via conversations.open + chat.postMessage; falls back to the
// incoming webhook SLACK_RELEASE_WEBHOOK. If Slack refuses the blocks, the same content goes again
// as plain mrkdwn text. A failed post never fails the step unless --strict.
//
// --print writes the message as text, --json writes the Slack payload ({text, blocks}).
//
// Events: draft | signature | threshold | rekor | published | deploy --status start|success|failure
//         | monitor-alarm --report F | test

import { join } from 'node:path';
import { hexEncode, verifyBundle, type ErrorCode } from '@shipside/verify';
import { buildBundle, trustedRootBytes } from './assemble.js';
import { channelProblem, codeOf, delegationFor, Ledger, parseShipsideBytes, readShipside, type ReleaseFiles } from './ledger.js';
import { checkProvenance } from './provenance.js';
import { isPublicRekor } from './rekor.js';
import { exists, flag, isDevChannel, sha256Hex, list, need, needInt, note, nowSeconds, opts, readBytes, str, ToolError, usage, utf8, type Opts } from './util.js';
import { canonicalText } from './ledger.js';
import { actions, button, context, divider, fields, header, message, renderText, section, type Block, type Button, type Message } from './blocks.js';

// ---- safe text --------------------------------------------------------------------------

const esc = (s: string): string => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const code = (s: string): string => '`' + esc(s.replace(/`/g, "'")) + '`';
const URL_RE = /^(https:\/\/|shipside:\/\/)[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]{1,1000}$/;
export function safeUrl(u: string | undefined): string | undefined {
  return u !== undefined && URL_RE.test(u) && !u.includes('|') ? u : undefined;
}
const link = (u: string | undefined, label: string): string => {
  const s = safeUrl(u);
  return s ? `<${s}|${esc(label)}>` : esc(label);
};
const short = (h: string, n = 12): string => h.slice(0, n);
const DETAIL_RE = /^[A-Za-z0-9 ._:,()/-]{0,200}$/;

function repoUrl(): string | undefined {
  const server = process.env.GITHUB_SERVER_URL || 'https://github.com';
  const repo = process.env.GITHUB_REPOSITORY;
  if (!repo || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) return undefined;
  return safeUrl(`${server}/${repo}`);
}

function runUrl(o: Opts): string | undefined {
  const given = str(o, 'run');
  if (given) return safeUrl(given);
  const base = repoUrl();
  const id = process.env.GITHUB_RUN_ID;
  return base && id && /^[0-9]+$/.test(id) ? `${base}/actions/runs/${id}` : undefined;
}

// ---- independent check ------------------------------------------------------------------

export type Verdict = { ok: boolean; code?: string; notes: string[]; count?: number; threshold?: number };

const E_RE = /\b(E_[A-Z_]+)\b/;

/** Re-verifies, independently, everything that exists so far for a release. */
export function independentCheck(l: Ledger, product: string, channel: string, sequence: number, o: Opts): Verdict {
  const notes: string[] = [];
  let r: ReleaseFiles;
  try {
    r = l.release(product, channel, sequence);
  } catch (e) {
    return { ok: false, code: E_RE.exec(codeOf(e))?.[1] ?? 'statement', notes: [codeOf(e)] };
  }
  let trustedRoot: Uint8Array;
  try {
    trustedRoot = trustedRootBytes(str(o, 'trusted-root'));
  } catch (e) {
    return { ok: false, code: 'trusted-root', notes: [codeOf(e)] };
  }
  const now = nowSeconds();
  // Channel binding of the trust metadata (FORMAT §8.1): verifiers ignore it, signers refuse.
  const cp = channelProblem(l.newestRoot().opened.value, l.newestTargets().opened.value, r.statement.channel);
  if (cp.mismatch.length) return { ok: false, code: 'channel-binding', notes: cp.mismatch };
  for (const m of cp.missing) notes.push(`warning: ${m}`);
  // Targets: delegation and builder approval (verifiers check the builder only after Rekor).
  const T = l.newestTargets().targets;
  const role = delegationFor(T, product);
  if (!role) return { ok: false, code: 'E_NO_DELEGATION', notes };
  if (!T.builders.some((b) => b.id === r.statement.builder.id && b.products.includes(product))) return { ok: false, code: 'E_BUILDER', notes };

  // Predecessor link (FORMAT §8 step 2).
  if (r.statement.predecessors.length === 0) notes.push('first release: no predecessor to link');
  else {
    let linked = false;
    for (const id of r.statement.predecessors) {
      const p = l.findRelease(product, channel, id);
      if (!p || !p.hasBundle) continue;
      // Historical check (FORMAT §9): now = 0, the predecessor's metadata may have expired since.
      const v = verifyBundle(readBytes(join(p.dir, 'bundle.json')), { trustedRoot, state: { rootVersion: 0, targetsVersion: 0, floor: 0 }, now: 0, product, channel });
      if (!v.ok || v.value.releaseId !== id) continue;
      if (p.statement.source.commit === r.statement.source.previousCommit && p.sequence < r.sequence) linked = true;
    }
    if (!linked) return { ok: false, code: 'predecessor', notes: ['no verified predecessor with source.commit == previousCommit and a lower sequence'] };
  }

  // Provenance (FORMAT §5.3), with gh when the artifacts are at hand.
  const prov = checkProvenance(l, r, str(o, 'artifacts'));
  const bad = prov.find((p) => !p.ok);
  if (bad) return { ok: false, code: 'provenance', notes: [`${bad.artifact}: ${bad.detail}`] };
  if (prov.some((p) => p.partial)) notes.push('provenance: bundle hash and subject digest only (no artifact files here for the certificate check)');

  // Signatures and the bundle, with the TypeScript verifier. Until the release is logged, a
  // placeholder rekor object stands in, and the expected first failure tells how far it got.
  const PLACEHOLDER = { logIndex: 0, leafIndex: 0, treeSize: 1, rootHash: '00'.repeat(32), hashes: [], body: 'e30=', checkpoint: 'eA==' };
  const b = buildBundle(l, product, channel, sequence);
  const bytes = utf8(canonicalText(b.hasRekor ? b.bundle : { ...b.bundle, release: { ...b.bundle.release, signatures: b.bundle.release.signatures.length ? b.bundle.release.signatures : [{ keyid: '', sig: '' }], rekor: PLACEHOLDER } }));
  const v = verifyBundle(bytes, { trustedRoot, state: { rootVersion: 0, targetsVersion: 0, floor: 0 }, now, product, channel });
  const base = { count: b.count, threshold: b.threshold };
  let expected: ErrorCode | 'ok';
  if (b.count < b.threshold) expected = 'E_RELEASE_SIGNATURES';
  else if (!b.hasRekor) expected = 'E_REKOR_ENTRY';
  else expected = 'ok';
  const got = v.ok ? 'ok' : v.error;
  if (got !== expected) return { ok: false, code: v.ok ? 'unexpected-ok' : v.error, notes, ...base };
  if (v.ok && v.value.releaseId !== r.releaseId) return { ok: false, code: 'release-id', notes, ...base };
  if (expected === 'E_RELEASE_SIGNATURES') notes.push(`signatures: ${b.count} of ${b.threshold} holders`);
  if (expected === 'E_REKOR_ENTRY') notes.push('signatures meet the threshold; not logged yet');

  // A published bundle must verify as written.
  if (r.hasBundle) {
    const pv = verifyBundle(readBytes(join(r.dir, 'bundle.json')), { trustedRoot, state: { rootVersion: 0, targetsVersion: 0, floor: 0 }, now, product, channel });
    if (!pv.ok) return { ok: false, code: pv.error, notes: ['bundle.json does not verify'], ...base };
    if (pv.value.releaseId !== r.releaseId) return { ok: false, code: 'release-id', notes: ['bundle.json is for another release'], ...base };
  }
  return { ok: true, notes, ...base };
}

// ---- messages -----------------------------------------------------------------------------
//
// Every message is Block Kit blocks plus a one-line `text` for notifications. The header says what
// happened and what the reader should do; facts go in fields; the independent check is its own line
// (passed or failed, never "trust this"); links are buttons. All values come from the parsed
// statement or the ledger's own files, escaped, and URLs pass safeUrl.

/** What a message needs from a release (a subset of ReleaseFiles, so tests can build one). */
export type ReleaseInfo = Pick<ReleaseFiles, 'product' | 'channel' | 'sequence' | 'releaseId' | 'statement'>;

/** The rebuild a signer must do elsewhere before signing (FORMAT §5.4, §8.2). */
export type RebuildHint = {
  /** Version of the newest targets, whose product policy asks for the rebuild. */
  targetsVersion: number;
  /** Whether the ledger has `trust/targets/<v>.payload.json` (else the payload is extracted). */
  payloadFile: boolean;
};

/** Everything a release message shows, gathered once (buildMessage) or given directly (tests). */
export type ReleaseContext = {
  r: ReleaseInfo;
  v: Verdict;
  pr?: string;
  run?: string;
  repo?: string;
  /** draft */
  ledgerPath?: string;
  ledgerUrl?: string;
  dryRun?: boolean;
  builtOn?: string;
  rebuild?: RebuildHint;
  /** signature: key ids (64 hex) of the new signatures */
  newKeys?: string[];
  /** rekor */
  logIndex?: number;
  /** deploy */
  status?: 'start' | 'success' | 'failure';
  detail?: string;
};

const title = (r: ReleaseInfo): string => `${r.product} ${r.channel} #${r.sequence}`;
const plural = (n: number, one: string, many = one + 's'): string => `${n} ${n === 1 ? one : many}`;

/** A row of squares, one per holder needed: green for each that signed. */
function progressBar(count: number, threshold: number): string {
  if (threshold < 1 || threshold > 10 || count < 0) return '';
  const done = Math.min(count, threshold);
  return ':large_green_square:'.repeat(done) + ':white_large_square:'.repeat(threshold - done) + '  ';
}

function progressLine(v: Verdict): string {
  if (v.count === undefined || v.threshold === undefined) return ':grey_question: *Could not count the signatures.*';
  return `${progressBar(v.count, v.threshold)}*${v.count} of ${plural(v.threshold, 'holder')} signed.*`;
}

/** The independent check as one line, with its notes underneath. */
function checkBlocks(v: Verdict): Block[] {
  const line = v.ok
    ? ':white_check_mark: *Independent check passed.* The bot re-verified what exists so far. It is a second opinion only: it approves nothing.'
    : `:x: *Independent check failed* (${code(v.code ?? 'unknown')}). Do not sign until someone has found out why.`;
  return [section(line), ...(v.notes.length ? [context(v.notes.map(esc).join(' · '))] : [])];
}

const checkText = (v: Verdict): string => (v.ok ? 'Independent check passed.' : `Independent check FAILED (${esc(v.code ?? 'unknown')}).`);

function commitsField(r: ReleaseInfo): string {
  const s = r.statement.source;
  const repo = safeUrl(s.repository);
  if (!s.previousCommit) return `${link(repo && `${repo}/commit/${s.commit}`, short(s.commit))} (first release)`;
  return link(repo && `${repo}/compare/${s.previousCommit}...${s.commit}`, `${short(s.previousCommit, 7)}...${short(s.commit, 7)}`);
}

function facts(r: ReleaseInfo, more: [string, string][] = []): Block {
  return fields([
    ['Product', code(r.product)],
    ['Channel', code(r.channel)],
    ['Sequence', String(r.statement.sequence)],
    ['Version', code(r.statement.version)],
    ['Release', code(short(r.releaseId))],
    ...more,
  ]);
}

const releaseIdLine = (r: ReleaseInfo): string => `Release id ${code(r.releaseId)}`;

/** Runner and mode from build-manifest.json, if it is a statement artifact and the file matches. */
export function buildManifestNote(r: ReleaseFiles, artifactsDir: string | undefined): string {
  const a = r.statement.artifacts.find((x) => x.name === 'build-manifest.json');
  if (!a) return '';
  const p = exists(join(r.dir, a.name)) ? join(r.dir, a.name) : artifactsDir ? join(artifactsDir, a.name) : '';
  if (!p || !exists(p)) return ':warning: *build-manifest.json is listed but missing from the ledger.*';
  const bytes = readBytes(p);
  if (sha256Hex(bytes) !== a.sha256) return ':warning: *build-manifest.json does not match the statement.*';
  try {
    const m = parseShipsideBytes<any>(bytes, 'build-manifest.json');
    const runner = typeof m.runner === 'string' && /^[a-z0-9.-]{1,64}$/.test(m.runner) ? m.runner : '?';
    const hosted = m.hostedRunner === true ? 'GitHub-hosted' : '*not confirmed GitHub-hosted*';
    const mode = m.docker === true ? 'docker mode (network on; relies on hash-pinned inputs)' : 'a network-off container';
    return `Built on ${code(runner)} (${hosted}) in ${mode}.`;
  } catch {
    return ':warning: *build-manifest.json is unreadable.*';
  }
}

export function deepLink(ledgerUrl: string | undefined, r: ReleaseInfo): string | undefined {
  if (!ledgerUrl) return undefined;
  const q = [
    `ledger=${encodeURIComponent(ledgerUrl)}`,
    `product=${encodeURIComponent(r.statement.product)}`,
    `channel=${encodeURIComponent(r.statement.channel)}`,
    `sequence=${r.statement.sequence}`,
    `release=${r.releaseId}`,
  ].join('&');
  return `shipside://review?${q}`;
}

/** The newest targets' product policy, when it asks for a rebuild elsewhere (not dev or staging). */
export function rebuildHint(l: Ledger, product: string, channel: string): RebuildHint | undefined {
  if (isDevChannel(channel)) return undefined; // the signer rebuilds in-process there
  try {
    const t = l.newestTargets();
    const policy = t.opened.value?.['x-shipside']?.products?.[product]?.rebuild;
    if (!policy || !Array.isArray(policy.channels) || !policy.channels.includes(channel)) return undefined;
    return { targetsVersion: t.version, payloadFile: exists(join(l.dir, 'trust/targets', `${t.version}.payload.json`)) };
  } catch {
    return undefined;
  }
}

// Values pasted into a shell must not carry shell syntax. Statement values that are not plainly
// safe become placeholders the signer fills in from their own review.
const SHELL_URL_RE = /^https:\/\/[A-Za-z0-9._~/-]{1,200}$/;
const SHELL_VERSION_RE = /^[A-Za-z0-9._+-]{1,64}$/;
const SHELL_ID_RE = /^[a-z0-9-]{1,64}$/;

export type SignStep = { title: string; code: string; after?: string };

/** The exact commands a signer runs on a Mac (and on a rebuild machine when the policy asks). */
export function signSteps(r: ReleaseInfo, ledgerPath: string, rebuild?: RebuildHint): SignStep[] {
  const s = r.statement;
  if (!SHELL_ID_RE.test(s.product) || !SHELL_ID_RE.test(s.channel)) usage('product or channel is not a plain id');
  const branch = `shipside/${s.product}/${s.channel}/${s.sequence}`;
  const ledger = ledgerPath === '.' ? '.' : `./${ledgerPath}`;
  const keyFlag = isDevChannel(s.channel) ? '--label <your dev key label>' : '--yubikey';
  const fetch = `git fetch origin ${branch} && git switch ${branch}`;
  // No trust flags: the signer's tool uses the root it pinned at enrollment
  // (shipside-signer config --channel C --root FILE), never one from a chat message.
  // Dev/staging: the dev log origin has no URL, so the signer reads the ledger's dev log for its
  // log search; production uses the Rekor URL derived from the root's log origin.
  const sign =
    `shipside-signer sign --ledger ${ledger} --product ${s.product} --channel ${s.channel} --sequence ${s.sequence} --release ${r.releaseId} ${keyFlag}` +
    (isDevChannel(s.channel) ? ` --devlog ${ledger}/devlog` : '');
  const after = `Then push \`sigs/\` to \`${branch}\`, or paste the printed \`shipside-sig/v1\` line as a comment on the PR.`;
  if (!rebuild) return [{ title: 'Sign on your Mac', code: `${fetch}\n${sign}`, after }];

  const v = rebuild.targetsVersion;
  const policy = `targets-${v}.payload.json`;
  const out = `rebuild-${s.sequence}.json`;
  const getPolicy = rebuild.payloadFile
    ? `cp ${ledger}/trust/targets/${v}.payload.json ${policy}`
    : `jq -j .payload ${ledger}/trust/targets/${v}.json | base64 -d > ${policy}`;
  const repo = SHELL_URL_RE.test(s.source.repository) ? s.source.repository : '<source repository from your review>';
  const version = SHELL_VERSION_RE.test(s.version) ? s.version : '<version from your review>';
  const commit = /^[0-9a-f]{40}$/.test(s.source.commit) ? s.source.commit : '<source commit from your review>';
  return [
    { title: '1. On your signing Mac, get the release and its build policy', code: `${fetch}\n${getPolicy}` },
    {
      title: `2. On a separate machine with none of your signer material, rebuild (copy \`${policy}\` there first)`,
      code:
        `shipside-signer rebuild --source-url ${repo} --commit ${commit} --product ${s.product} --channel ${s.channel} ` +
        `--sequence ${s.sequence} --version ${version} --policy-from ${policy} --out ${out}`,
    },
    { title: `3. Back on your signing Mac, sign with the rebuild output (copy \`${out}\` back)`, code: `${sign} --rebuild-output ${out}`, after },
  ];
}

/** The sign command as one text block (the shape the README shows). */
export function signCommand(r: ReleaseInfo, ledgerPath: string, rebuild?: RebuildHint): string {
  return signSteps(r, ledgerPath, rebuild)
    .map((st) => `# ${st.title}\n${st.code}`)
    .join('\n');
}

const codeBlock = (s: string): string => '```\n' + esc(s) + '\n```';

function prButton(c: ReleaseContext, primary = false): Button | undefined {
  return button('Open pull request', safeUrl(c.pr), 'pr', primary ? 'primary' : undefined);
}
const runButton = (run: string | undefined): Button | undefined => button('View run', safeUrl(run), 'run');

function draftMessage(c: ReleaseContext): Message {
  const { r, v } = c;
  const ledgerPath = c.ledgerPath ?? '.';
  const first = r.statement.predecessors.length === 0;
  const needs = v.threshold !== undefined ? plural(v.threshold, 'holder') : 'the required holders';
  const iosCanSign = !c.rebuild;
  const dl = iosCanSign && !c.dryRun ? deepLink(safeUrl(c.ledgerUrl), r) : undefined;
  const where = c.rebuild ? 'on your Mac, after a rebuild on a separate machine' : 'on your Mac or iPhone';
  const blocks: Block[] = [
    header(c.dryRun ? `Dry run: ${title(r)}, nothing to sign` : `:writing_hand: ${title(r)} is ready for your signature`),
    section(
      c.dryRun
        ? 'This is a dry run of the release pipeline. Nothing to sign.'
        : `This release needs ${needs} to sign (two keys of one person count once). Review the changes, then sign ${where}.`,
    ),
  ];
  if (first)
    blocks.push(
      section(
        ':warning: *This is a first release: there is no earlier release to compare with.* Review the whole source tree, not a diff. ' +
          'Your signer will warn you and ask for its first-release flag; add it only if you expected a first release.',
      ),
    );
  blocks.push(
    facts(r, [
      ['Commits', commitsField(r)],
      ['Floor', String(r.statement.floor)],
      ['Signatures', v.count !== undefined && v.threshold !== undefined ? `${v.count} of ${v.threshold} holders` : 'unknown'],
    ]),
    context(...[releaseIdLine(r), `Builder ${code(r.statement.builder.id)}`, c.builtOn].filter((x): x is string => !!x)),
    section(
      '*Artifacts*\n' +
        r.statement.artifacts.map((a) => `• ${code(a.name)}: ${a.size} bytes, sha256 ${code(short(a.sha256, 16))}`).join('\n'),
    ),
    divider(),
    ...checkBlocks(v),
    divider(),
  );
  if (!c.dryRun) for (const st of signSteps(r, ledgerPath, c.rebuild)) blocks.push(section(`*${esc(st.title)}*\n${codeBlock(st.code)}${st.after ? `\n${st.after}` : ''}`));
  if (c.dryRun) blocks.push(context('Nothing to sign in a dry run, so there are no signing steps.'));
  else if (c.rebuild) blocks.push(context(':iphone: The iPhone app cannot sign this release, because it needs a rebuild. Sign it on a Mac.'));
  else if (dl) blocks.push(context(`:iphone: On iPhone, tap *Review on iPhone*, or open ${code(dl)}`));
  else blocks.push(context(':iphone: No ledger URL is known, so there is no iPhone link for this release.'));
  blocks.push(
    ...actions(prButton(c, v.ok && !c.dryRun), runButton(c.run), button('Review on iPhone', dl, 'ios')),
    context('Everything here is a hint. Your signer shows only what it parsed and verified itself: go by what it shows.'),
  );
  const what = c.dryRun ? `Dry run of ${title(r)}: nothing to sign.` : `${title(r)} (${esc(r.statement.version)}) is ready for your signature.`;
  return message(`${what} ${checkText(v)}`, blocks);
}

function signatureMessage(c: ReleaseContext): Message {
  const { r, v } = c;
  const met = v.count !== undefined && v.threshold !== undefined && v.count >= v.threshold;
  const left = v.count !== undefined && v.threshold !== undefined ? v.threshold - v.count : undefined;
  const keys = (c.newKeys ?? []).filter((s) => /^[0-9a-f]{64}$/.test(s)).map((s) => code(short(s, 16)));
  const next = met
    ? 'That is enough: publishing runs next. Nothing for you to do.'
    : left !== undefined
      ? `${plural(left, 'more holder')} needed. If you have not signed yet, the draft message has the steps.`
      : 'If you have not signed yet, the draft message has the steps.';
  return message(`New signature on ${title(r)}: ${v.count ?? '?'} of ${v.threshold ?? '?'} holders signed. ${checkText(v)}`, [
    header(`:inbox_tray: New signature on ${title(r)}`),
    section(`${progressLine(v)} ${next}`),
    ...(keys.length ? [context(`From key ${keys.join(', ')}`)] : []),
    facts(r),
    ...checkBlocks(v),
    ...actions(prButton(c), runButton(c.run)),
  ]);
}

function thresholdMessage(c: ReleaseContext): Message {
  const { r, v } = c;
  return message(`${title(r)} has enough signatures; publishing runs next. ${checkText(v)}`, [
    header(`:tada: ${title(r)} has enough signatures`),
    section(`${progressLine(v)} Publishing runs next: log entry, bundle and tag. Nothing for you to do.`),
    facts(r),
    ...checkBlocks(v),
    ...actions(prButton(c), runButton(c.run)),
  ]);
}

function rekorMessage(c: ReleaseContext): Message {
  const { r, v } = c;
  const dev = isDevChannel(r.statement.channel);
  const idx = c.logIndex;
  const entry = !dev && idx !== undefined ? safeUrl(`https://search.sigstore.dev/?logIndex=${idx}`) : undefined;
  const where = dev ? `the dev log at index ${idx ?? '?'}` : `Rekor at index ${idx !== undefined ? link(entry, String(idx)) : '?'}`;
  return message(`${title(r)} is in the transparency log. ${checkText(v)}`, [
    header(`:scroll: ${title(r)} is in the transparency log`),
    section(`Logged in ${where}. Nothing for you to do.`),
    facts(r),
    ...checkBlocks(v),
    ...actions(button('View log entry', entry, 'log'), runButton(c.run)),
  ]);
}

function publishedMessage(c: ReleaseContext): Message {
  const { r, v } = c;
  const tag = `shipside/${r.product}/${r.channel}/${r.sequence}`;
  const tagUrl = c.repo ? safeUrl(`${c.repo}/releases/tag/${tag}`) : undefined;
  return message(`${title(r)} is published as ${esc(tag)}. ${checkText(v)}`, [
    header(`:rocket: ${title(r)} is published`),
    section(`Tagged ${tagUrl ? link(tagUrl, tag) : code(tag)}. Nothing for you to do.`),
    facts(r),
    context(releaseIdLine(r)),
    ...checkBlocks(v),
    ...actions(button('View tag', tagUrl, 'tag'), runButton(c.run)),
  ]);
}

function deployMessage(c: ReleaseContext): Message {
  const { r, v } = c;
  const d = c.detail !== undefined && DETAIL_RE.test(c.detail) ? esc(c.detail) : undefined;
  const copy = {
    start: { head: `:hourglass_flowing_sand: Deploying ${title(r)}`, body: 'The deploy started. Another message follows when it ends.', text: `Deploying ${title(r)}.` },
    success: { head: `:white_check_mark: ${title(r)} is deployed`, body: 'The deploy finished. Nothing for you to do.', text: `${title(r)} is deployed.` },
    failure: { head: `:rotating_light: Deploy of ${title(r)} failed`, body: '*The deploy failed.* Open the run to see what went wrong.', text: `Deploy of ${title(r)} FAILED.` },
  }[c.status ?? 'start'];
  return message(`${copy.text} ${checkText(v)}`, [
    header(copy.head),
    section(copy.body),
    ...(d ? [context(`Detail: ${d}`)] : []),
    facts(r),
    ...checkBlocks(v),
    ...actions(button('View run', safeUrl(c.run), 'run', c.status === 'failure' ? 'danger' : undefined)),
  ]);
}

/** Builds the message for a release event from its gathered context. */
export function releaseMessage(event: string, c: ReleaseContext): Message {
  switch (event) {
    case 'draft':
      return draftMessage(c);
    case 'signature':
      return signatureMessage(c);
    case 'threshold':
      return thresholdMessage(c);
    case 'rekor':
      return rekorMessage(c);
    case 'published':
      return publishedMessage(c);
    case 'deploy':
      return deployMessage(c);
    default:
      return usage(`unknown event ${event}`);
  }
}

const MONITOR_KINDS = ['unexplained', 'unlisted-log', 'unverified-envelope', 'bad-envelope', 'bad-tag', 'conflict', 'fork', 'holder-change', 'few-holders', 'stale-trust', 'trust-order', 'unlogged', 'channel-mismatch', 'no-endpoint', 'log-change'];

/** The monitor's alarm, from its report's findings (only the kind, log index and digest are shown). */
export function monitorMessage(findings: unknown[], issue: string | undefined, run: string | undefined): Message {
  const lines = findings.slice(0, 8).map((x: any) => {
    const kind = MONITOR_KINDS.includes(x?.kind) ? x.kind : 'finding';
    const idx = Number.isSafeInteger(x?.logIndex) ? `, log index ${x.logIndex}` : '';
    const digest = typeof x?.digest === 'string' && /^[0-9a-f]{64}$/.test(x.digest) ? `, digest ${code(short(x.digest, 16))}` : '';
    return `• ${code(kind)}${idx}${digest}`;
  });
  if (findings.length > 8) lines.push(`• and ${findings.length - 8} more`);
  const n = plural(findings.length, 'finding');
  return message(`Shipside monitor alarm: ${n}. Stop and investigate.`, [
    header(`:rotating_light: Monitor alarm: ${n}`),
    section(
      '*Something was signed or tagged outside the published, verified chain.* Stop and investigate before you sign anything else. ' +
        'Findings are log entries under watched keys that no release explains, envelopes that do not verify, or forks.',
    ),
    ...(lines.length ? [section(lines.join('\n'))] : []),
    ...actions(button('Open monitor issue', safeUrl(issue), 'issue', 'danger'), runButton(run)),
  ]);
}

export function testMessage(run: string | undefined): Message {
  return message('Test message from Shipside Releases. Nothing to do.', [
    header(':wave: Test message from Shipside Releases'),
    section('This is a test, so there is nothing to do. If you can read this, release notices will reach you here.'),
    ...actions(runButton(run)),
  ]);
}

/** A release event whose release could not be read: still tell the humans. */
function unreadableMessage(event: string, o: Opts, error: string, run: string | undefined): Message {
  const sel = [str(o, 'product'), str(o, 'channel'), str(o, 'sequence')].map((x) => (x && /^[a-z0-9-]{1,64}$/.test(x) ? x : '?'));
  const name = `${sel[0]} ${sel[1]} #${sel[2]}`;
  const v: Verdict = { ok: false, code: E_RE.exec(error)?.[1] ?? 'statement', notes: [] };
  return message(`Could not read ${name} (${esc(event)} event). ${checkText(v)}`, [
    header(`:x: Could not read ${name}`),
    section(`The bot got a ${code(event)} event, but could not read the release from the ledger.`),
    ...checkBlocks(v),
    ...actions(button('Open pull request', safeUrl(str(o, 'pr')), 'pr'), runButton(run)),
  ]);
}

function release(o: Opts): { l: Ledger; r: ReleaseFiles } | { error: string } {
  try {
    const l = new Ledger(need(o, 'ledger'));
    return { l, r: l.release(need(o, 'product'), need(o, 'channel'), needInt(o, 'sequence', 1)) };
  } catch (e) {
    return { error: codeOf(e) };
  }
}

export function buildMessage(event: string, o: Opts): Message {
  const run = runUrl(o);
  if (event === 'test') return testMessage(run);
  if (event === 'monitor-alarm') {
    const rep = readShipside<any>(need(o, 'report'));
    return monitorMessage(Array.isArray(rep?.findings) ? rep.findings : [], str(o, 'issue'), run);
  }
  if (event === 'deploy') {
    const status = need(o, 'status');
    if (!['start', 'success', 'failure'].includes(status)) usage('--status start|success|failure');
  }
  const ledgerPath = str(o, 'ledger-path') ?? '.';
  if (event === 'draft' && (!/^(\.|[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*)$/.test(ledgerPath) || ledgerPath.split('/').includes('..'))) usage('bad --ledger-path');
  const got = release(o);
  if ('error' in got) return unreadableMessage(event, o, got.error, run);
  const { l, r } = got;
  const c: ReleaseContext = { r, v: independentCheck(l, r.product, r.channel, r.sequence, o), pr: str(o, 'pr'), run, repo: repoUrl() };
  switch (event) {
    case 'draft':
      Object.assign(c, {
        ledgerPath,
        ledgerUrl: str(o, 'ledger-url') ?? repoUrl(),
        dryRun: flag(o, 'dry-run'),
        builtOn: buildManifestNote(r, str(o, 'artifacts')) || undefined,
        rebuild: rebuildHint(l, r.product, r.channel),
      });
      break;
    case 'signature':
      c.newKeys = list(o, 'new').flatMap((s) => s.split(','));
      break;
    case 'rekor': {
      const rekorPath = join(r.dir, 'rekor.json');
      const rk = exists(rekorPath) ? readShipside<any>(rekorPath) : undefined;
      if (rk && Number.isSafeInteger(rk.logIndex)) c.logIndex = rk.logIndex;
      break;
    }
    case 'deploy':
      c.status = need(o, 'status') as ReleaseContext['status'];
      c.detail = str(o, 'detail');
      break;
  }
  return releaseMessage(event, c);
}

// ---- delivery -----------------------------------------------------------------------------

async function slack(method: string, token: string, body: unknown): Promise<any> {
  const res = await fetch(`https://slack.com/api/${method}`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json; charset=utf-8' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30_000),
  });
  const json: any = await res.json().catch(() => ({ ok: false, error: `http ${res.status}` }));
  if (!json.ok) throw new Error(`${method}: ${String(json.error).replace(/[^a-z0-9_ ]/gi, '')}`);
  return json;
}

const BLOCKS_REFUSED = /invalid_blocks|invalid_attachments|invalid_payload|invalid_arguments|msg_too_long/;

/** Sends `msg`; returns the number of failed deliveries. Never prints the token. */
export async function send(msg: Message, strict: boolean): Promise<number> {
  const token = process.env.SLACK_BOT_TOKEN;
  const users = (process.env.SLACK_NOTIFY_USERS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const plain = renderText(msg);
  let failed = 0;
  if (token && users.length) {
    for (const [i, user] of users.entries()) {
      const which = `DM ${i + 1} of ${users.length}`;
      if (!/^[A-Z0-9]{5,20}$/.test(user)) {
        failed++;
        note('bot: a SLACK_NOTIFY_USERS entry is not a member id; skipped');
        continue;
      }
      try {
        const { channel } = await slack('conversations.open', token, { users: user });
        const post = { channel: channel.id, unfurl_links: false, unfurl_media: false };
        try {
          await slack('chat.postMessage', token, { ...post, text: msg.text, blocks: msg.blocks });
          note(`bot: ${which} ok`);
        } catch (e) {
          if (!BLOCKS_REFUSED.test((e as Error).message)) throw e;
          await slack('chat.postMessage', token, { ...post, text: plain });
          note(`bot: ${which} ok as plain text (${(e as Error).message})`);
        }
      } catch (e) {
        failed++;
        note(`bot: ${which} failed: ${(e as Error).message}`);
      }
    }
  } else if (process.env.SLACK_RELEASE_WEBHOOK) {
    const hook = process.env.SLACK_RELEASE_WEBHOOK;
    const post = async (body: unknown) => {
      const res = await fetch(hook, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(30_000) });
      return { ok: res.ok, status: res.status, body: res.ok ? '' : (await res.text().catch(() => '')).replace(/[^a-z0-9_ ]/gi, '').slice(0, 64) };
    };
    try {
      let res = await post({ text: msg.text, blocks: msg.blocks });
      if (!res.ok && BLOCKS_REFUSED.test(res.body)) res = await post({ text: plain });
      if (res.ok) note('bot: webhook ok');
      else {
        failed++;
        note(`bot: webhook failed: http ${res.status}`);
      }
    } catch (e) {
      failed++;
      note(`bot: webhook failed: ${(e as Error).name}`);
    }
  } else {
    note('bot: SLACK_BOT_TOKEN + SLACK_NOTIFY_USERS (or SLACK_RELEASE_WEBHOOK) not set; skipped');
    if (strict) failed++;
  }
  return failed;
}

export async function botMain(argv: string[]): Promise<void> {
  const event = argv[0];
  const EVENTS = ['draft', 'signature', 'threshold', 'rekor', 'published', 'deploy', 'monitor-alarm', 'test'];
  if (!event || !EVENTS.includes(event)) usage(`shipside bot ${EVENTS.join('|')} ...`);
  const { values: o } = opts(argv.slice(1), {
    ledger: { type: 'string' },
    'ledger-path': { type: 'string' },
    'ledger-url': { type: 'string' },
    product: { type: 'string' },
    channel: { type: 'string' },
    sequence: { type: 'string' },
    'trusted-root': { type: 'string' },
    artifacts: { type: 'string' },
    pr: { type: 'string' },
    run: { type: 'string' },
    issue: { type: 'string' },
    new: { type: 'string', multiple: true },
    status: { type: 'string' },
    detail: { type: 'string' },
    report: { type: 'string' },
    strict: { type: 'boolean' },
    print: { type: 'boolean' },
    json: { type: 'boolean' },
    'dry-run': { type: 'boolean' },
    'no-send': { type: 'boolean' },
  });
  const strict = flag(o, 'strict');
  let msg: Message;
  try {
    msg = buildMessage(event, o);
  } catch (e) {
    if (e instanceof ToolError && e.exitCode === 2) throw e;
    note(`bot: could not build the message: ${codeOf(e)}`);
    if (strict) throw e;
    return;
  }
  if (flag(o, 'json')) process.stdout.write(JSON.stringify(msg, null, 2) + '\n');
  else if (flag(o, 'print') || flag(o, 'no-send')) process.stdout.write(renderText(msg) + '\n');
  if (flag(o, 'no-send')) return;
  const failed = await send(msg, strict).catch((e) => {
    note(`bot: ${(e as Error).message}`);
    return 1;
  });
  if (strict && failed) process.exitCode = 1;
}

export { hexEncode, isPublicRekor };
