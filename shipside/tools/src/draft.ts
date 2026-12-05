// `shipside draft`: writes the release statement (FORMAT §6) for build outputs into the ledger.
//
//   shipside draft --ledger DIR --product P --channel C --version V
//     (--artifacts-dir DIR | --artifact FILE ... | --digests FILE)
//     [--provenance FILE | --provenance NAME=FILE ...]
//     --repository https://github.com/OWNER/REPO --commit SHA [--ref REF] --builder-id ID
//     [--sequence N] [--floor N] [--custom FILE]
//
// The predecessor is the newest release of P/C in the ledger that has a bundle: its release id
// goes into `predecessors` and its `source.commit` into `previousCommit`. Prints the release id.

import { copyFileSync, mkdirSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { canonicalize, hexEncode, parseShipsideJson, parseCanonicalPayload, parseStatement, RELEASE_PAYLOAD_TYPE, signingDigest, type JsonValue } from '@shipside/verify';
import { codeOf, delegationFor, Ledger, readShipside } from './ledger.js';
import { MANIFEST } from './provenance.js';
import {
  checkArtifactName,
  checkId,
  die,
  exists,
  flag,
  HEX40_RE,
  int,
  isDir,
  list,
  listDir,
  need,
  note,
  opts,
  sha256File,
  str,
  usage,
  ToolError,
  writeFile,
} from './util.js';

export function draftMain(argv: string[]): void {
  const { values: o } = opts(argv, {
    ledger: { type: 'string' },
    product: { type: 'string' },
    channel: { type: 'string' },
    version: { type: 'string' },
    'artifacts-dir': { type: 'string' },
    artifact: { type: 'string', multiple: true },
    digests: { type: 'string' },
    provenance: { type: 'string', multiple: true },
    repository: { type: 'string' },
    commit: { type: 'string' },
    ref: { type: 'string' },
    'builder-id': { type: 'string' },
    sequence: { type: 'string' },
    floor: { type: 'string' },
    custom: { type: 'string' },
    force: { type: 'boolean' },
    'allow-unapproved-builder': { type: 'boolean' },
  });
  const ledgerDir = need(o, 'ledger');
  const product = checkId(need(o, 'product'), '--product');
  const channel = checkId(need(o, 'channel'), '--channel');
  const version = need(o, 'version');
  const repository = need(o, 'repository');
  const commit = need(o, 'commit');
  if (!HEX40_RE.test(commit)) usage('--commit must be 40 lowercase hex');
  const builderId = need(o, 'builder-id');
  const l = new Ledger(ledgerDir);

  // Artifacts: from files (hashed here) and/or the build job's digest list (cross-checked).
  const files = new Map<string, string>();
  const dir = str(o, 'artifacts-dir');
  if (dir !== undefined) {
    if (!isDir(dir)) die(`${dir} is not a directory`);
    for (const f of listDir(dir)) files.set(checkArtifactName(f), join(dir, f));
  }
  for (const f of list(o, 'artifact')) files.set(checkArtifactName(basename(f)), f);
  const artifacts = new Map<string, { name: string; sha256: string; size: number }>();
  for (const [name, path] of files) artifacts.set(name, { name, ...sha256File(path) });
  const dg = str(o, 'digests');
  if (dg !== undefined) {
    let list: any[] = [];
    try {
      list = readDigests(dg);
    } catch (e) {
      die(`${dg}: ${codeOf(e)}: expected a JSON array of {name, sha256, size}`);
    }
    if (!Array.isArray(list)) die(`${dg}: expected an array of {name, sha256, size}`);
    for (const a of list) {
      const name = checkArtifactName(String(a?.name));
      const have = artifacts.get(name);
      if (have && (have.sha256 !== a.sha256 || have.size !== a.size)) die(`${name}: file does not match the build job's digest`);
      if (!have && files.size > 0) die(`${name} is in ${dg} but not among the artifact files`);
      artifacts.set(name, { name, sha256: String(a.sha256), size: Number(a.size) });
    }
    if (files.size > 0) for (const n of files.keys()) if (!list.some((a) => a.name === n)) die(`${n} is not in ${dg}`);
  }
  if (artifacts.size === 0) usage('no artifacts: give --artifacts-dir, --artifact or --digests');

  // Provenance: NAME=FILE for one artifact, or FILE for every artifact (one bundle, many subjects).
  const prov = new Map<string, string>();
  let common: string | undefined;
  for (const p of list(o, 'provenance')) {
    const i = p.indexOf('=');
    if (i > 0 && artifacts.has(p.slice(0, i))) prov.set(p.slice(0, i), p.slice(i + 1));
    else common = p;
  }
  if (common !== undefined) for (const n of artifacts.keys()) if (!prov.has(n)) prov.set(n, common);

  // Predecessor and sequence.
  const prev = l.latestPublished(product, channel);
  const existing = l.sequences(product, channel);
  const auto = Math.max(prev?.sequence ?? 0, ...existing, 0) + 1;
  const sequence = int(o, 'sequence', 1) ?? auto;
  if (prev && sequence <= prev.sequence) die(`sequence ${sequence} is not above the predecessor's ${prev.sequence}`);
  const floor = int(o, 'floor') ?? prev?.statement.floor ?? 0;
  if (floor > sequence) die('floor exceeds sequence');
  if (!prev) note(`WARNING: no published release of ${product}/${channel} in the ledger: this is a FIRST release (no predecessor)`);

  // The builder must be approved for the product in the newest targets.
  const T = l.newestTargets().targets;
  if (!delegationFor(T, product)) die(`targets ${T.version} delegates no role for ${product}`);
  if (!T.builders.some((b) => b.id === builderId && b.products.includes(product))) {
    if (!flag(o, 'allow-unapproved-builder')) die(`builder ${builderId} is not approved for ${product} in targets ${T.version}`);
    note(`WARNING: builder ${builderId} is not approved for ${product}; verifiers will refuse (E_BUILDER)`);
  }

  // github-actions builders: the attested build-manifest.json is listed as an artifact, has
  // provenance, and is stored in the ledger next to the statement (FORMAT §9).
  const rawBuilder = (l.newestTargets().opened.value['x-shipside']?.builders ?? []).find((b: any) => b.id === builderId);
  let manifestPath: string | undefined;
  if (rawBuilder?.kind === 'github-actions') {
    manifestPath = files.get(MANIFEST);
    if (!manifestPath || !artifacts.has(MANIFEST)) die(`builder ${builderId} is github-actions: the attested ${MANIFEST} must be among the artifact files`);
    if (!prov.has(MANIFEST)) die(`${MANIFEST} has no provenance (attest it with the outputs)`);
    try {
      const m = readShipside<any>(manifestPath);
      if (m.hostedRunner !== true) die(`${MANIFEST}: hostedRunner is not true`);
      if (!(rawBuilder.github?.modes ?? []).some((x: any) => x.runner === m.runner && x.docker === m.docker)) die(`${MANIFEST}: runner ${m.runner}, docker ${m.docker} is not an approved mode of ${builderId}`);
    } catch (e) {
      if (e instanceof ToolError) throw e;
      die(`${MANIFEST}: ${(e as Error).message}`);
    }
  }

  const custom = str(o, 'custom') ? readShipside(str(o, 'custom')!) : {};
  const provenance = [...prov.entries()].map(([artifact, path]) => ({ artifact, sha256: sha256File(path).sha256 }));
  provenance.sort((a, b) => (a.artifact < b.artifact ? -1 : 1));
  const statement = {
    _type: 'shipside/release/v1',
    product,
    channel,
    version,
    sequence,
    floor,
    artifacts: [...artifacts.values()].sort((a, b) => (a.name < b.name ? -1 : 1)),
    source: { repository, commit, previousCommit: prev ? prev.statement.source.commit : '', ref: str(o, 'ref') ?? '' },
    builder: { id: builderId, provenance },
    predecessors: prev ? [prev.releaseId] : [],
    custom,
  };
  let payload: Uint8Array;
  try {
    payload = canonicalize(statement as unknown as JsonValue);
    parseStatement(parseCanonicalPayload(payload));
  } catch (e) {
    return die(`the statement would be invalid: ${codeOf(e)}`);
  }

  const rdir = l.releaseDir(product, channel, sequence);
  if (exists(join(rdir, 'statement.json')) && !flag(o, 'force')) die(`${rdir}/statement.json exists`);
  if (exists(join(rdir, 'bundle.json'))) die(`${rdir} is already published`);
  writeFile(join(rdir, 'statement.json'), payload);
  mkdirSync(join(rdir, 'sigs'), { recursive: true });
  writeFile(join(rdir, 'sigs', '.gitkeep'), '');
  for (const [name, path] of prov) {
    mkdirSync(join(rdir, 'provenance'), { recursive: true });
    copyFileSync(path, join(rdir, 'provenance', `${name}.sigstore.json`));
  }
  if (manifestPath) copyFileSync(manifestPath, join(rdir, MANIFEST));
  const id = hexEncode(signingDigest(RELEASE_PAYLOAD_TYPE, payload));
  note(`wrote ${rdir}/statement.json (${product}/${channel} sequence ${sequence}, version ${version})`);
  process.stdout.write(`${id}\n`);
}

/** Reads the reusable builder's `digests` output: a top-level JSON array of {name, sha256, size}. Shipside JSON
 *  requires an object at the top, so the array is parsed strictly inside a wrapper object. */
export function readDigests(path: string): any[] {
  const raw = readFileSync(path, 'utf8').trim();
  const v = (parseShipsideJson(new TextEncoder().encode(`{"digests":${raw}}`)) as any).digests;
  if (!Array.isArray(v)) throw new Error('E_SCHEMA: digests is not an array');
  return v;
}
