// `shipside <command>`: entry point.

import { assembleMain } from './assemble.js';
import { botMain } from './bot.js';
import { collectMain } from './collect.js';
import { devlogMain } from './devlog.js';
import { draftMain } from './draft.js';
import { Ledger } from './ledger.js';
import { monitorMain } from './monitor.js';
import { provenanceMain } from './provenance.js';
import { rekorMain } from './rekor.js';
import { signDevMain } from './signdev.js';
import { trustMain } from './trust.js';
import { findClis } from './verifiers.js';
import { ToolError, isDevChannel, need, needInt, opts, str, usage } from './util.js';

const HELP = `shipside: release tooling for Shipside (see tools/README.md)

  draft             write releases/<product>/<channel>/<sequence>/statement.json from build outputs
  collect           verify signatures (sigs/*.json, shipside-sig/v1 comment lines); print "n of t"
  rekor upload|proof    log an envelope's signing digest; write the FORMAT §4 rekor object
  devlog init|append|entry|checkpoint|serve   file-backed dev/staging log
  assemble          build bundle.json and cross-check it with every verifier
  sign-dev          DEV ONLY public test keys (dev/staging under a dev root only)
  trust init|bump|envelope|builder   ceremony helpers (payloads to sign; never signs)
  provenance check  verify provenance against the approved builder entry
  monitor           flag log entries under signer keys not explained by shipside/* tags
  bot <event>       chat notifications with an independent check
  verifiers         list the verifier CLIs found (name, command)
  info              print parsed release fields (for workflows), from a branch name or selectors
`;

/** `shipside info --branch shipside/P/C/N --ledger D`: validated key=value lines for $GITHUB_OUTPUT. */
function infoMain(argv: string[]): void {
  const { values: o } = opts(argv, {
    branch: { type: 'string' },
    ledger: { type: 'string' },
    product: { type: 'string' },
    channel: { type: 'string' },
    sequence: { type: 'string' },
  });
  let product: string, channel: string, sequence: number;
  const branch = str(o, 'branch');
  if (branch !== undefined) {
    const m = /^shipside\/([a-z0-9][a-z0-9-]{0,63})\/([a-z0-9][a-z0-9-]{0,63})\/([1-9][0-9]{0,15})$/.exec(branch);
    if (!m) usage('branch is not shipside/<product>/<channel>/<sequence>');
    [product, channel, sequence] = [m[1]!, m[2]!, Number(m[3])];
  } else {
    [product, channel, sequence] = [need(o, 'product'), need(o, 'channel'), needInt(o, 'sequence', 1)];
  }
  const out = [`product=${product}`, `channel=${channel}`, `sequence=${sequence}`];
  const ledger = str(o, 'ledger');
  if (ledger !== undefined) {
    const l = new Ledger(ledger);
    const r = l.release(product, channel, sequence);
    // Everything below comes from the parsed statement bytes.
    out.push(
      `release_id=${r.releaseId}`,
      `dev=${isDevChannel(r.statement.channel)}`,
      `commit=${r.statement.source.commit}`,
      `published=${r.hasBundle}`,
      `first=${r.statement.predecessors.length === 0}`,
      `release_dir=${r.dir}`,
    );
  }
  process.stdout.write(out.join('\n') + '\n');
}

async function main(argv: string[]): Promise<void> {
  const [cmd, ...rest] = argv;
  switch (cmd) {
    case 'draft':
      return draftMain(rest);
    case 'collect':
      return collectMain(rest);
    case 'rekor':
      return rekorMain(rest);
    case 'devlog':
      return devlogMain(rest);
    case 'assemble':
      return assembleMain(rest);
    case 'sign-dev':
      return signDevMain(rest);
    case 'trust':
      return trustMain(rest);
    case 'provenance':
      return provenanceMain(rest);
    case 'monitor':
      return monitorMain(rest);
    case 'bot':
      return botMain(rest);
    case 'info':
      return infoMain(rest);
    case 'verifiers': {
      // name<TAB>command for every verifier CLI found (used by tools/e2e-dev.sh)
      const { found, missing } = findClis();
      for (const c of found) process.stdout.write(`${c.name}\t${c.argv.join(' ')}\n`);
      for (const m of missing) process.stderr.write(`missing\t${m}\n`);
      return;
    }
    case undefined:
    case '-h':
    case '--help':
    case 'help':
      process.stdout.write(HELP);
      return;
    default:
      usage(`unknown command ${cmd}\n${HELP}`);
  }
}

main(process.argv.slice(2)).catch((e) => {
  const cmd = process.argv[2] ?? '';
  if (e instanceof ToolError) {
    process.stderr.write(`shipside ${cmd}: ${e.message}\n`);
    process.exit(e.exitCode);
  }
  process.stderr.write(`shipside ${cmd}: internal error: ${(e as Error)?.stack ?? String(e)}\n`);
  process.exit(3);
});
