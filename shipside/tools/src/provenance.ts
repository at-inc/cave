// `shipside provenance check`: verifies each artifact's provenance against the builder entry of the
// newest targets (FORMAT §5.3, §8 step 4).
//
// github-actions builders: `gh attestation verify <artifact> --bundle F --repo <source repo>
// --signer-workflow <workflow> ... --format json` does the Sigstore part (certificate chain,
// transparency, timestamps); then every certificate field Shipside relies on is checked again
// explicitly from gh's output, so a gh default or flag change cannot silently weaken the policy.
// dsse-key builders: checked with @shipside/verify primitives (envelope, threshold of distinct
// builder keys, Rekor proof under one of them against the trusted root's logs).

import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import {
  b64DecodeOrNull,
  checkRekor,
  countThreshold,
  hexDecode,
  keyId,
  parseCanonicalPayload,
  parseKeyMap,
  type JsonObject,
  type JsonValue,
} from '@shipside/verify';
import { keyObject } from './keys.js';
import { codeOf, Ledger, openValue, parseShipsideBytes, type ReleaseFiles } from './ledger.js';
import { INTOTO_PAYLOAD_TYPE } from './signdev.js';
import { builderProblem } from './trust.js';
import { exists, flag, need, needInt, note, opts, readBytes, sha256Hex, str, text } from './util.js';

export type ProvResult = { artifact: string; ok: boolean; detail: string; partial?: boolean };

function repoSlug(repository: string): string | undefined {
  const m = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)$/.exec(repository);
  return m ? m[1] : undefined;
}

/** Explicit checks of gh's verification result against the builder entry and the statement. */
export function checkGhResult(json: any, b: any, r: ReleaseFiles, artifactSha: string, manifestSha?: string): string | undefined {
  if (!Array.isArray(json) || json.length === 0) return 'gh returned no verified attestation';
  const g = b.github;
  for (const item of json) {
    const vr = item?.verificationResult;
    const cert = vr?.signature?.certificate;
    if (!cert) continue;
    const problems: string[] = [];
    if (cert.issuer !== g.issuer) problems.push(`issuer ${cert.issuer}`);
    if (typeof cert.buildSignerURI !== 'string' || !cert.buildSignerURI.startsWith(`https://github.com/${g.workflow}@`)) problems.push(`build signer URI ${cert.buildSignerURI}`);
    if (cert.buildSignerDigest !== g.commit) problems.push(`build signer digest ${cert.buildSignerDigest} (approved ${g.commit})`);
    if (cert.runnerEnvironment !== g.runnerEnvironment) problems.push(`runner environment ${cert.runnerEnvironment}`);
    if (cert.sourceRepositoryURI !== r.statement.source.repository) problems.push(`source repository ${cert.sourceRepositoryURI}`);
    if (cert.sourceRepositoryDigest !== r.statement.source.commit) problems.push(`source repository digest ${cert.sourceRepositoryDigest} (statement ${r.statement.source.commit})`);
    const st = vr.statement;
    if (st?.predicateType !== 'https://slsa.dev/provenance/v1') problems.push(`predicate type ${st?.predicateType}`);
    if (!Array.isArray(st?.subject) || !st.subject.some((s: any) => s?.digest?.sha256 === artifactSha)) problems.push('no subject with the artifact digest');
    // The build manifest must be a subject of this same attestation, by name AND digest (FORMAT §8.2 step 4).
    if (manifestSha !== undefined && !manifestBound(Array.isArray(st?.subject) ? st.subject.map(subjectOf) : [], manifestSha)) problems.push('the attestation has no single subject named build-manifest.json with the manifest digest');
    if (problems.length === 0) return undefined;
    return problems.join('; ');
  }
  return 'no attestation with certificate fields';
}

export type Subject = { name: string; sha256: string };
const subjectOf = (x: any): Subject => ({ name: typeof x?.name === 'string' ? x.name : '', sha256: typeof x?.digest?.sha256 === 'string' ? x.digest.sha256 : '' });

/** Exactly one subject is named build-manifest.json, and its digest is the manifest's. */
export function manifestBound(subjects: Subject[], manifestSha: string): boolean {
  const named = subjects.filter((x) => x.name === MANIFEST);
  return named.length === 1 && named[0]!.sha256 === manifestSha;
}

/** Subjects of each attestation in a Sigstore bundle file (one list per bundle; JSON or JSONL). No signature check. */
export function sigstoreSubjectSets(bytes: Uint8Array): Subject[][] {
  const out: Subject[][] = [];
  try {
    const textIn = text(bytes).trim();
    const docs = textIn.startsWith('{') && !textIn.includes('\n{') ? [textIn] : textIn.split('\n').filter((l) => l.trim());
    for (const l of docs) {
      const b = JSON.parse(l);
      const p = b?.dsseEnvelope?.payload;
      const st = JSON.parse(Buffer.from(String(p), 'base64').toString('utf8'));
      out.push((Array.isArray(st.subject) ? st.subject : []).map(subjectOf));
    }
  } catch {
    return [];
  }
  return out;
}

function checkGithub(b: any, r: ReleaseFiles, artifact: { name: string; sha256: string }, file: string, bytes: Uint8Array, artifactsDir?: string): ProvResult {
  const manifestSha = r.statement.artifacts.find((x) => x.name === MANIFEST)?.sha256;
  const sets = sigstoreSubjectSets(bytes);
  const has = (set: Subject[]) => set.some((x) => x.sha256 === artifact.sha256);
  if (!sets.some(has)) return { artifact: artifact.name, ok: false, detail: 'bundle has no in-toto subject with the artifact digest' };
  if (manifestSha === undefined) return { artifact: artifact.name, ok: false, detail: 'the statement lists no build-manifest.json' };
  // One attestation must name both this artifact and the manifest (FORMAT §8.2 step 4).
  if (!sets.some((set) => has(set) && manifestBound(set, manifestSha))) {
    return { artifact: artifact.name, ok: false, detail: 'no attestation names this artifact and exactly one subject build-manifest.json with the manifest digest' };
  }
  const repo = repoSlug(r.statement.source.repository);
  if (!repo) return { artifact: artifact.name, ok: false, detail: `source repository ${r.statement.source.repository} is not a github.com repository` };
  const path = artifactsDir ? join(artifactsDir, artifact.name) : undefined;
  if (!path || !exists(path)) {
    return { artifact: artifact.name, ok: true, partial: true, detail: 'bundle hash and subject digest match; certificate not checked (artifact file not available to gh)' };
  }
  if (sha256Hex(readBytes(path)) !== artifact.sha256) return { artifact: artifact.name, ok: false, detail: 'artifact file does not match the statement digest' };
  const args = [
    'attestation', 'verify', path,
    '--bundle', file,
    '--repo', repo,
    '--signer-workflow', b.github.workflow,
    '--signer-digest', b.github.commit,
    '--source-digest', r.statement.source.commit,
    '--cert-oidc-issuer', b.github.issuer,
    '--deny-self-hosted-runners',
    '--predicate-type', 'https://slsa.dev/provenance/v1',
    '--format', 'json',
  ];
  if (b.github.sigstore === 'github') args.push('--no-public-good');
  const run = spawnSync(process.env.SHIPSIDE_GH ?? 'gh', args, { encoding: 'utf8', timeout: 180_000 });
  if (run.error) return { artifact: artifact.name, ok: false, detail: `gh not runnable: ${run.error.message}` };
  if (run.status !== 0) return { artifact: artifact.name, ok: false, detail: `gh attestation verify failed: ${(run.stderr || '').trim().split('\n').slice(-1)[0]}` };
  let json: unknown;
  try {
    json = JSON.parse(run.stdout);
  } catch {
    return { artifact: artifact.name, ok: false, detail: 'gh output is not JSON' };
  }
  const p = checkGhResult(json, b, r, artifact.sha256, manifestSha);
  return p ? { artifact: artifact.name, ok: false, detail: p } : { artifact: artifact.name, ok: true, detail: 'gh attestation verify and certificate fields match the builder entry' };
}

function checkDsse(b: any, r: ReleaseFiles, artifact: { name: string; sha256: string }, bytes: Uint8Array, l: Ledger): ProvResult {
  const fail = (detail: string): ProvResult => ({ artifact: artifact.name, ok: false, detail });
  let env;
  try {
    env = openValue(parseShipsideBytes(bytes, 'provenance'), INTOTO_PAYLOAD_TYPE, 'provenance');
  } catch (e) {
    return fail(codeOf(e));
  }
  // Builder keys as a key map, so the shared threshold code counts distinct points.
  const keys: Record<string, unknown> = {};
  const keyids: string[] = [];
  for (const p of b.dsse.keys as string[]) {
    const k = keyObject(hexDecode(p));
    const id = keyId(k as unknown as JsonObject);
    keys[id] = k;
    keyids.push(id);
  }
  // Signatures may name the key by any id; map each to the builder key id of its point when possible.
  const km = parseKeyMap(keys as unknown as JsonValue, 'builder keys');
  const sigs = env.envelope.signatures.flatMap((s) => keyids.map((id) => ({ keyid: id, sig: s.sig })));
  const c = countThreshold(sigs, keyids, km, env.digest);
  if (c.count < b.dsse.threshold) return fail(`${c.count} of ${b.dsse.threshold} builder signatures`);
  if (!env.envelope.rekor) return fail('no rekor proof');
  try {
    checkRekor(env.envelope.rekor as JsonObject, env.digest, c.points, l.newestRoot().root.logs);
  } catch (e) {
    return fail(`rekor: ${codeOf(e)}`);
  }
  let st: any;
  try {
    st = JSON.parse(text(env.payload));
    parseCanonicalPayload(env.payload);
  } catch (e) {
    return fail(`payload: ${codeOf(e)}`);
  }
  if (st._type !== 'https://in-toto.io/Statement/v1') return fail('not an in-toto Statement v1');
  if (st.predicateType !== 'https://slsa.dev/provenance/v1') return fail(`predicate type ${st.predicateType}`);
  if (st.predicate?.runDetails?.builder?.id !== b.id) return fail('runDetails.builder.id is not the builder id');
  const repo = r.statement.source.repository;
  const deps = st.predicate?.buildDefinition?.resolvedDependencies;
  const okDep = Array.isArray(deps) && deps.some((d: any) => {
    const uri = String(d?.uri ?? '');
    const base = uri.replace(/^git\+/, '').replace(/@.*$/, '');
    return base === repo && (d?.digest?.gitCommit === r.statement.source.commit || d?.digest?.sha1 === r.statement.source.commit);
  });
  if (!okDep) return fail('resolvedDependencies do not name source.repository at source.commit');
  if (!Array.isArray(st.subject) || !st.subject.some((s: any) => s?.digest?.sha256 === artifact.sha256)) return fail('no subject with the artifact digest');
  return { artifact: artifact.name, ok: true, detail: `dsse-key provenance: ${c.count} of ${b.dsse.threshold} builder keys, logged` };
}

export const MANIFEST = 'build-manifest.json';

/**
 * The attested build-manifest.json {runner, docker, hostedRunner, inputsSha256} (FORMAT §5.3): its
 * mode must be one of the builder's approved github.modes and hostedRunner must be true. Its
 * attestation (same workflow identity) is checked like every other artifact's.
 */
export function checkManifest(b: any, r: ReleaseFiles, artifactsDir?: string): ProvResult {
  const a = r.statement.artifacts.find((x) => x.name === MANIFEST);
  if (!a) return { artifact: MANIFEST, ok: false, detail: 'the statement lists no build-manifest.json: the build mode is not attested' };
  if (!r.statement.builder.provenance.some((p) => p.artifact === MANIFEST)) return { artifact: MANIFEST, ok: false, detail: 'build-manifest.json has no provenance' };
  // Stored in the ledger next to the statement (FORMAT §9); an artifacts directory may also hold it.
  const inLedger = join(r.dir, MANIFEST);
  const path = exists(inLedger) ? inLedger : artifactsDir ? join(artifactsDir, MANIFEST) : undefined;
  if (!path || !exists(path)) return { artifact: MANIFEST, ok: false, detail: `${MANIFEST} is listed but missing from the ledger (${inLedger})` };
  const bytes = readBytes(path);
  if (sha256Hex(bytes) !== a.sha256) return { artifact: MANIFEST, ok: false, detail: 'build-manifest.json does not match the statement digest' };
  let m: any;
  try {
    m = parseShipsideBytes(bytes, MANIFEST);
  } catch (e) {
    return { artifact: MANIFEST, ok: false, detail: codeOf(e) };
  }
  if (typeof m.runner !== 'string' || typeof m.docker !== 'boolean' || typeof m.inputsSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(m.inputsSha256) ||
      (m.inputsPath !== undefined && (typeof m.inputsPath !== 'string' || !/^[A-Za-z0-9_][A-Za-z0-9._-]*(\/[A-Za-z0-9_][A-Za-z0-9._-]*)*$/.test(m.inputsPath)))) {
    return { artifact: MANIFEST, ok: false, detail: 'build-manifest.json is malformed' };
  }
  if (m.hostedRunner !== true) return { artifact: MANIFEST, ok: false, detail: 'build-manifest.json: hostedRunner is not true' };
  const modes: any[] = b.github?.modes ?? [];
  if (!modes.some((x) => x.runner === m.runner && x.docker === m.docker)) {
    return { artifact: MANIFEST, ok: false, detail: `build mode runner ${m.runner}, docker ${m.docker} is not an approved mode of the builder` };
  }
  const inputs = m.inputsPath ? `, inputs ${m.inputsPath} sha256 ${m.inputsSha256.slice(0, 16)}... (check against source.commit)` : '';
  return { artifact: MANIFEST, ok: true, detail: `approved mode: runner ${m.runner}, docker ${m.docker}, GitHub-hosted${inputs}` };
}

/** Checks every artifact's provenance. Empty `builder.provenance` fails: nothing proves the build. */
export function checkProvenance(l: Ledger, r: ReleaseFiles, artifactsDir?: string): ProvResult[] {
  const T = l.newestTargets();
  const b = (T.opened.value['x-shipside']?.builders ?? []).find((x: any) => x.id === r.statement.builder.id);
  if (!b) return [{ artifact: '*', ok: false, detail: `builder ${r.statement.builder.id} is not in targets ${T.version}` }];
  if (!b.products?.includes(r.statement.product)) return [{ artifact: '*', ok: false, detail: `builder is not approved for ${r.statement.product}` }];
  const p = builderProblem(b);
  if (p) return [{ artifact: '*', ok: false, detail: `builder entry: ${p}` }];
  const out: ProvResult[] = [];
  for (const a of r.statement.artifacts) {
    const entry = r.statement.builder.provenance.find((x) => x.artifact === a.name);
    if (!entry) {
      out.push({ artifact: a.name, ok: false, detail: 'statement lists no provenance for this artifact' });
      continue;
    }
    const file = join(r.dir, 'provenance', `${a.name}.sigstore.json`);
    if (!exists(file)) {
      out.push({ artifact: a.name, ok: false, detail: `missing ${file}` });
      continue;
    }
    const bytes = readBytes(file);
    if (sha256Hex(bytes) !== entry.sha256) {
      out.push({ artifact: a.name, ok: false, detail: 'provenance file does not hash to builder.provenance[].sha256' });
      continue;
    }
    out.push(b.kind === 'github-actions' ? checkGithub(b, r, a, file, bytes, artifactsDir) : checkDsse(b, r, a, bytes, l));
  }
  if (b.kind === 'github-actions') out.push(checkManifest(b, r, artifactsDir));
  return out;
}

export function provenanceMain(argv: string[]): void {
  if (argv[0] !== 'check') {
    process.stderr.write('shipside provenance check --ledger D --product P --channel C --sequence N [--artifacts DIR]\n');
    process.exit(2);
  }
  const { values: o } = opts(argv.slice(1), {
    ledger: { type: 'string' },
    product: { type: 'string' },
    channel: { type: 'string' },
    sequence: { type: 'string' },
    artifacts: { type: 'string' },
    'allow-partial': { type: 'boolean' },
  });
  const l = new Ledger(need(o, 'ledger'));
  const r = l.release(need(o, 'product'), need(o, 'channel'), needInt(o, 'sequence', 1));
  const res = checkProvenance(l, r, str(o, 'artifacts'));
  let bad = false;
  for (const x of res) {
    const ok = x.ok && (!x.partial || flag(o, 'allow-partial'));
    if (!ok) bad = true;
    process.stdout.write(`${ok ? 'OK  ' : x.partial ? 'PART' : 'FAIL'} ${x.artifact}: ${x.detail}\n`);
  }
  if (bad) {
    note('provenance check FAILED');
    process.exitCode = 1;
  }
}

export { b64DecodeOrNull };
