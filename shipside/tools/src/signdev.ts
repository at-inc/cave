// `shipside sign-dev`: DEV ONLY signing with the public test keys of keys.ts
// (secret = SHA-256("shipside-dev/<label>")). For tests and the dev e2e. It refuses unless the
// material is dev material: a release statement whose parsed channel is dev or staging under a
// dev root, or root/targets payloads of a dev root. Real signers use shipside-signer with
// hardware keys; nothing here can produce a signature that counts under a production root.
//
//   sign-dev key --label L                                   print the key object and key id
//   sign-dev release --label L --ledger D --product P --channel C --sequence N
//   sign-dev metadata --label L --ledger D --kind root|targets --version N
//   sign-dev provenance --label L --ledger D --builder-id ID --artifact FILE... --repository URL --commit SHA --out F [--devlog DIR]
//   sign-dev hashedrekord --label L --digest HEX             a hashedrekord entry (monitor tests)

import { basename, join } from 'node:path';
import { b64Encode, canonicalize, checkRekor, hexDecode, hexEncode, parseCanonicalPayload, parseRoot, signingDigest, type JsonObject, type JsonValue } from '@shipside/verify';
import { DevLog } from './devlog.js';
import { devKeyObject, devPoint, devSecret, keyIdOf, signDigestB64 } from './keys.js';
import { canonicalText, codeOf, delegationFor, Ledger, metadataChannel, writeJson } from './ledger.js';
import { hashedRekord, toRekorObject } from './rekor.js';
import { draftPaths, isDevRoot, trustSubject } from './trust.js';
import { die, HEX40_RE, isDevChannel, list, need, needInt, note, opts, readBytes, sha256File, str, usage } from './util.js';

export const INTOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json';

function requireDevLedger(l: Ledger, what: string): void {
  const R = l.newestRoot().root;
  if (!isDevRoot(R)) die(`sign-dev refuses: root ${R.version} of this ledger is not a dev root (${what})`);
}

export function signDevMain(argv: string[]): void {
  const sub = argv[0];
  const { values: o } = opts(argv.slice(1), {
    label: { type: 'string' },
    ledger: { type: 'string' },
    product: { type: 'string' },
    channel: { type: 'string' },
    sequence: { type: 'string' },
    kind: { type: 'string' },
    version: { type: 'string' },
    digest: { type: 'string' },
    'builder-id': { type: 'string' },
    artifact: { type: 'string', multiple: true },
    repository: { type: 'string' },
    commit: { type: 'string' },
    out: { type: 'string' },
    devlog: { type: 'string' },
  });
  const label = need(o, 'label');
  const secret = devSecret(label);
  const key = devKeyObject(label);
  const kid = keyIdOf(key);
  switch (sub) {
    case 'key':
      process.stdout.write(canonicalText({ keyid: kid, key }) + '\n');
      return;
    case 'release': {
      const l = new Ledger(need(o, 'ledger'));
      const r = l.release(need(o, 'product'), need(o, 'channel'), needInt(o, 'sequence', 1));
      if (!isDevChannel(r.statement.channel)) die(`sign-dev refuses: the statement's channel is ${r.statement.channel}, not dev or staging`);
      requireDevLedger(l, 'release');
      const T = l.newestTargets().targets;
      const role = delegationFor(T, r.statement.product) ?? die('no delegation for the product');
      // The role's key id for this point (a delegated key object may carry x-shipside-review).
      const point = hexEncode(devPoint(label));
      const rkid = role.keyids.find((id) => { const k = T.delegations.keys.get(id); return k !== undefined && hexEncode(k.public) === point; });
      if (!rkid) die(`dev key ${label} (${kid.slice(0, 16)}...) is not in the ${role.name} role`);
      const sig = signDigestB64(secret, r.digest);
      writeJson(join(r.dir, 'sigs', `${rkid}.json`), { keyid: rkid, sig });
      note(`wrote ${join(r.dir, 'sigs', `${rkid}.json`)}`);
      process.stdout.write(`shipside-sig/v1 ${r.releaseId} ${rkid} ${sig}\n`);
      return;
    }
    case 'metadata': {
      const ledger = need(o, 'ledger');
      const kind = need(o, 'kind');
      if (kind !== 'root' && kind !== 'targets') usage('--kind root|targets');
      const version = needInt(o, 'version', 1);
      const t = trustSubject(ledger, kind, version);
      const bound = metadataChannel(JSON.parse(Buffer.from(t.payload).toString('utf8')));
      if (bound === undefined || !isDevChannel(bound)) die(`sign-dev refuses: ${kind} ${version} is bound to channel ${bound ?? '(none)'}, not dev or staging`);
      if (!t.dev) die(`sign-dev refuses: ${kind} ${version} is not dev material (its root lists non-dev keys or logs)`);
      if (!t.checks.some((c) => c.role.keyids.includes(kid))) die(`dev key ${label} is not in a role that signs ${kind} ${version}`);
      const sig = signDigestB64(secret, t.digest);
      const path = join(draftPaths(ledger, kind, version).sigs, `${kid}.json`);
      writeJson(path, { keyid: kid, sig });
      note(`wrote ${path}`);
      process.stdout.write(`shipside-sig/v1 ${hexEncode(t.digest)} ${kid} ${sig}\n`);
      return;
    }
    case 'provenance': {
      const l = new Ledger(need(o, 'ledger'));
      requireDevLedger(l, 'provenance');
      const builderId = need(o, 'builder-id');
      const raw = (l.newestTargets().opened.value['x-shipside']?.builders ?? []).find((b: any) => b.id === builderId);
      if (!raw || raw.kind !== 'dsse-key') die(`builder ${builderId} is not a dsse-key builder in the newest targets`);
      const point = hexEncode(devPoint(label));
      if (!raw.dsse.keys.includes(point)) die(`dev key ${label} is not a key of builder ${builderId}`);
      const repository = need(o, 'repository');
      const commit = need(o, 'commit');
      if (!HEX40_RE.test(commit)) usage('--commit must be 40 hex');
      const subject = list(o, 'artifact').map((f) => ({ name: basename(f), digest: { sha256: sha256File(f).sha256 } }));
      if (!subject.length) usage('--artifact is required');
      const statement = {
        _type: 'https://in-toto.io/Statement/v1',
        subject,
        predicateType: 'https://slsa.dev/provenance/v1',
        predicate: {
          buildDefinition: {
            buildType: 'https://github.com/at-inc/shipside/dev-build/v1',
            externalParameters: {},
            resolvedDependencies: [{ uri: `git+${repository}`, digest: { gitCommit: commit } }],
          },
          runDetails: { builder: { id: builderId }, metadata: {} },
        },
      };
      const payload = canonicalize(statement as unknown as JsonValue);
      const digest = signingDigest(INTOTO_PAYLOAD_TYPE, payload);
      const sig = signDigestB64(secret, digest);
      const env: any = { payloadType: INTOTO_PAYLOAD_TYPE, payload: b64Encode(payload), signatures: [{ keyid: kid, sig }] };
      const devlogDir = str(o, 'devlog') ?? join(l.dir, 'devlog');
      const log = new DevLog(devlogDir);
      const { index } = log.append(hashedRekord(hexEncode(digest), sig, devPoint(label)));
      env.rekor = toRekorObject(log.logEntry(index));
      checkRekor(env.rekor as JsonObject, digest, [devPoint(label)], l.newestRoot().root.logs);
      writeJson(need(o, 'out'), env);
      note(`wrote ${need(o, 'out')} (dev provenance, dev log index ${index})`);
      return;
    }
    case 'hashedrekord': {
      const d = need(o, 'digest');
      if (!/^[0-9a-f]{64}$/.test(d)) usage('--digest must be 64 hex');
      process.stdout.write(canonicalText(hashedRekord(d, signDigestB64(secret, hexDecode(d)), devPoint(label))) + '\n');
      return;
    }
    default:
      usage('shipside sign-dev key|release|metadata|provenance|hashedrekord --label L ...');
  }
}

export { parseRoot, parseCanonicalPayload, readBytes, codeOf };
