// `shipside devlog`: a file-backed, append-only Merkle log for dev and staging that speaks the
// shapes of Rekor v1 (hashedrekord v0.0.1 bodies, RFC 6962 trees, C2SP signed-note checkpoints,
// the /api/v1 LogEntry JSON), so the whole chain runs offline. Its checkpoint key is the PUBLIC
// dev key "log" (see keys.ts): anyone can forge its checkpoints, which is fine for dev and is
// why only dev roots list it.
//
// Layout of a log directory:
//   config.json     {"origin":"shipside-dev-log - 0","keyLabel":"log"}
//   entries.jsonl   one line per entry: {"body":"<base64 entry body>","integratedTime":N}

import { appendFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { join } from 'node:path';
import { p256 } from '@noble/curves/nist.js';
import {
  b64Decode,
  b64DecodeOrNull,
  b64Encode,
  canonicalize,
  entrySigner,
  hexEncode,
  isEntryFor,
  leafHash,
  nodeHash,
  parseShipsideJson,
  pointFromPem,
  sha256,
  spkiFromPoint,
  hexDecodeOrNull,
  type JsonObject,
} from '@shipside/verify';
import { devSecret, DEV_LOG_ORIGIN, signNoteLine } from './keys.js';
import { canonicalText, codeOf, parseShipsideBytes, readShipside } from './ledger.js';
import { die, exists, flag, int, need, note, nowSeconds, opts, readText, str, text, usage, utf8, writeFile } from './util.js';

export type LogEntryJson = {
  body: string;
  integratedTime: number;
  logID: string;
  logIndex: number;
  verification: {
    inclusionProof: { checkpoint: string; hashes: string[]; logIndex: number; rootHash: string; treeSize: number };
    signedEntryTimestamp: string;
  };
};

/** RFC 6962 Merkle tree hash over leaf hashes. */
function mth(leaves: Uint8Array[], lo: number, hi: number): Uint8Array {
  const n = hi - lo;
  if (n === 0) return sha256(new Uint8Array());
  if (n === 1) return leaves[lo]!;
  const k = largestPow2Below(n);
  return nodeHash(mth(leaves, lo, lo + k), mth(leaves, lo + k, hi));
}

function largestPow2Below(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** RFC 6962 audit path PATH(m, D[lo:hi]), leaf-side first. */
function path(leaves: Uint8Array[], m: number, lo: number, hi: number): Uint8Array[] {
  const n = hi - lo;
  if (n <= 1) return [];
  const k = largestPow2Below(n);
  if (m < k) return [...path(leaves, m, lo, lo + k), mth(leaves, lo + k, hi)];
  return [...path(leaves, m - k, lo + k, hi), mth(leaves, lo, lo + k)];
}

export class DevLog {
  readonly origin: string;
  readonly keyLabel: string;
  private entries: { body: string; integratedTime: number }[];

  constructor(readonly dir: string) {
    const cfg = join(dir, 'config.json');
    if (!exists(cfg)) die(`${dir} is not a dev log (no config.json); run shipside devlog init --dir ${dir}`);
    const c = readShipside<{ origin: string; keyLabel: string }>(cfg);
    this.origin = c.origin;
    this.keyLabel = c.keyLabel;
    const f = join(dir, 'entries.jsonl');
    this.entries = exists(f)
      ? readText(f)
          .split('\n')
          .filter((l) => l.length > 0)
          .map((l) => parseShipsideBytes(utf8(l), 'devlog entry'))
      : [];
  }

  static init(dir: string, origin = DEV_LOG_ORIGIN, keyLabel = 'log'): void {
    const cfg = join(dir, 'config.json');
    if (exists(cfg)) die(`${cfg} exists`);
    writeFile(cfg, canonicalText({ origin, keyLabel }) + '\n');
    writeFile(join(dir, 'entries.jsonl'), '');
  }

  get size(): number {
    return this.entries.length;
  }

  publicPoint(): Uint8Array {
    return p256.getPublicKey(devSecret(this.keyLabel), false);
  }

  logID(): string {
    return hexEncode(sha256(spkiFromPoint(this.publicPoint())));
  }

  private leaves(): Uint8Array[] {
    return this.entries.map((e) => leafHash(b64Decode(e.body)));
  }

  uuidOf(index: number): string {
    return hexEncode(leafHash(b64Decode(this.entries[index]!.body)));
  }

  /** Appends a hashedrekord body after checking it like Rekor does (valid signature). Idempotent. */
  append(entry: JsonObject): { index: number; created: boolean } {
    const body = canonicalize(entry);
    const digestHex = (entry as any)?.spec?.data?.hash?.value;
    const digest = typeof digestHex === 'string' ? hexDecodeOrNull(digestHex) : null;
    if (digest === null || digest.length !== 32 || !isEntryFor(entry, digest)) die('devlog: not a hashedrekord v0.0.1 sha256 entry');
    if (entrySigner(entry, digest) === null) die('devlog: entry signature does not verify under its public key');
    const b64 = b64Encode(body);
    const existing = this.entries.findIndex((e) => e.body === b64);
    if (existing >= 0) return { index: existing, created: false };
    const line = { body: b64, integratedTime: nowSeconds() };
    appendFileSync(join(this.dir, 'entries.jsonl'), canonicalText(line) + '\n');
    this.entries.push(line);
    return { index: this.entries.length - 1, created: true };
  }

  checkpoint(treeSize = this.size): string {
    const root = mth(this.leaves(), 0, treeSize);
    const body = `${this.origin}\n${treeSize}\n${b64Encode(root)}\n`;
    // Like Rekor ("rekor.sigstore.dev - <tree id>" signed as "rekor.sigstore.dev"), the key name is
    // the origin's first word: signature-line names have no spaces (FORMAT Appendix B.9).
    return `${body}\n${signNoteLine(devSecret(this.keyLabel), this.origin.split(' ')[0]!, utf8(body))}`;
  }

  logEntry(index: number, treeSize = this.size): LogEntryJson {
    if (index < 0 || index >= treeSize || treeSize > this.size) die(`devlog: no entry ${index} in a tree of ${treeSize}`);
    const leaves = this.leaves();
    return {
      body: this.entries[index]!.body,
      integratedTime: this.entries[index]!.integratedTime,
      logID: this.logID(),
      logIndex: index,
      verification: {
        inclusionProof: {
          checkpoint: this.checkpoint(treeSize),
          hashes: path(leaves, index, 0, treeSize).map(hexEncode),
          logIndex: index,
          rootHash: hexEncode(mth(leaves, 0, treeSize)),
          treeSize,
        },
        signedEntryTimestamp: '',
      },
    };
  }

  indexOfUuid(uuid: string): number {
    const leaf = uuid.length > 64 ? uuid.slice(-64) : uuid;
    return this.leaves().findIndex((l) => hexEncode(l) === leaf);
  }

  /** Entries whose hashedrekord public key is `point` (the /api/v1/index/retrieve search). */
  searchByKey(point: Uint8Array): number[] {
    const out: number[] = [];
    const want = hexEncode(point);
    this.entries.forEach((e, i) => {
      const p = signerPointOfBody(b64Decode(e.body));
      if (p !== null && hexEncode(p) === want) out.push(i);
    });
    return out;
  }

  searchByHash(digestHex: string): number[] {
    const out: number[] = [];
    this.entries.forEach((e, i) => {
      try {
        const v = JSON.parse(text(b64Decode(e.body)));
        if (v?.spec?.data?.hash?.value === digestHex) out.push(i);
      } catch {
        /* not JSON: never matches */
      }
    });
    return out;
  }
}

/** The PEM public key point named in a hashedrekord body (no signature check). */
export function signerPointOfBody(body: Uint8Array): Uint8Array | null {
  try {
    parseShipsideJson(body);
    const v = JSON.parse(text(body));
    const pk = v?.spec?.signature?.publicKey?.content;
    const pem = typeof pk === 'string' ? b64DecodeOrNull(pk) : null;
    return pem === null ? null : pointFromPem(pem);
  } catch {
    return null;
  }
}

// ---- HTTP server speaking the Rekor v1 API subset Shipside uses -------------------------

async function readBody(req: IncomingMessage): Promise<Uint8Array> {
  const chunks: Buffer[] = [];
  let n = 0;
  for await (const c of req) {
    n += (c as Buffer).length;
    if (n > 1 << 20) throw new Error('body too large');
    chunks.push(c as Buffer);
  }
  return new Uint8Array(Buffer.concat(chunks));
}

function send(res: ServerResponse, status: number, value: unknown, headers: Record<string, string> = {}): void {
  const body = typeof value === 'string' ? value : JSON.stringify(value);
  res.writeHead(status, { 'content-type': typeof value === 'string' ? 'text/plain' : 'application/json', ...headers });
  res.end(body);
}

export function serve(dir: string, port: number, host = '127.0.0.1'): Promise<{ close: () => void; port: number }> {
  const server = createServer(async (req, res) => {
    try {
      const log = new DevLog(dir); // re-read on each request: the file is the source of truth
      const url = new URL(req.url ?? '/', 'http://devlog');
      const p = url.pathname;
      const entryMap = (i: number) => ({ [log.uuidOf(i)]: log.logEntry(i) });
      if (req.method === 'POST' && p === '/api/v1/log/entries') {
        const v = parseShipsideBytes(await readBody(req), 'proposed entry');
        const { index, created } = log.append(v);
        if (!created) return send(res, 409, { code: 409, message: 'an equivalent entry already exists in the transparency log' }, { location: `/api/v1/log/entries/${log.uuidOf(index)}` });
        return send(res, 201, entryMap(index), { location: `/api/v1/log/entries/${log.uuidOf(index)}` });
      }
      if (req.method === 'GET' && p === '/api/v1/log/entries') {
        const i = Number(url.searchParams.get('logIndex'));
        if (!Number.isSafeInteger(i) || i < 0 || i >= log.size) return send(res, 404, { code: 404, message: 'not found' });
        return send(res, 200, entryMap(i));
      }
      const m = /^\/api\/v1\/log\/entries\/([0-9a-f]{64,80})$/.exec(p);
      if (req.method === 'GET' && m) {
        const i = log.indexOfUuid(m[1]!);
        if (i < 0) return send(res, 404, { code: 404, message: 'not found' });
        return send(res, 200, entryMap(i));
      }
      if (req.method === 'POST' && p === '/api/v1/log/entries/retrieve') {
        const q = JSON.parse(text(await readBody(req)));
        const idx: number[] = [];
        for (const u of q.entryUUIDs ?? []) idx.push(log.indexOfUuid(String(u)));
        for (const i of q.logIndexes ?? []) idx.push(Number(i));
        return send(res, 200, idx.filter((i) => Number.isSafeInteger(i) && i >= 0 && i < log.size).map(entryMap));
      }
      if (req.method === 'POST' && p === '/api/v1/index/retrieve') {
        const q = JSON.parse(text(await readBody(req)));
        let idx: number[] = [];
        if (q.publicKey?.content) {
          const pem = b64DecodeOrNull(String(q.publicKey.content));
          const point = pem === null ? null : pointFromPem(pem);
          if (point === null) return send(res, 400, { code: 400, message: 'unsupported public key' });
          idx = log.searchByKey(point);
        } else if (typeof q.hash === 'string') {
          idx = log.searchByHash(q.hash.replace(/^sha256:/, ''));
        } else return send(res, 400, { code: 400, message: 'need publicKey or hash' });
        return send(res, 200, idx.map((i) => log.uuidOf(i)));
      }
      if (req.method === 'GET' && p === '/api/v1/log') {
        return send(res, 200, { treeSize: log.size, rootHash: log.size ? log.logEntry(log.size - 1).verification.inclusionProof.rootHash : hexEncode(sha256(new Uint8Array())), signedTreeHead: log.checkpoint(), treeID: '0' });
      }
      if (req.method === 'GET' && p === '/api/v1/log/publicKey') {
        const spki = b64Encode(spkiFromPoint(log.publicPoint()));
        return send(res, 200, `-----BEGIN PUBLIC KEY-----\n${spki.match(/.{1,64}/g)!.join('\n')}\n-----END PUBLIC KEY-----\n`);
      }
      return send(res, 404, { code: 404, message: 'not found' });
    } catch (e) {
      return send(res, 400, { code: 400, message: codeOf(e) });
    }
  });
  return new Promise((resolve) => {
    server.listen(port, host, () => {
      const addr = server.address();
      resolve({ close: () => server.close(), port: typeof addr === 'object' && addr ? addr.port : port });
    });
  });
}

export async function devlogMain(argv: string[]): Promise<void> {
  const sub = argv[0];
  const { values: o } = opts(argv.slice(1), {
    dir: { type: 'string' },
    origin: { type: 'string' },
    'key-label': { type: 'string' },
    port: { type: 'string' },
    index: { type: 'string' },
    'tree-size': { type: 'string' },
    entry: { type: 'string' },
    json: { type: 'boolean' },
  });
  const dir = need(o, 'dir');
  switch (sub) {
    case 'init':
      DevLog.init(dir, str(o, 'origin') ?? DEV_LOG_ORIGIN, str(o, 'key-label') ?? 'log');
      note(`dev log at ${dir}`);
      return;
    case 'append': {
      const log = new DevLog(dir);
      const r = log.append(readShipside(need(o, 'entry')));
      // Rekor responses carry the checkpoint note (with its em dash): plain JSON, not Shipside JSON.
      process.stdout.write(JSON.stringify({ [log.uuidOf(r.index)]: log.logEntry(r.index) }) + '\n');
      return;
    }
    case 'entry': {
      const log = new DevLog(dir);
      const i = int(o, 'index') ?? usage('--index is required');
      process.stdout.write(JSON.stringify({ [log.uuidOf(i)]: log.logEntry(i, int(o, 'tree-size', 1) ?? log.size) }) + '\n');
      return;
    }
    case 'checkpoint':
      process.stdout.write(new DevLog(dir).checkpoint());
      return;
    case 'serve': {
      new DevLog(dir);
      const s = await serve(dir, int(o, 'port') ?? 3000);
      note(`devlog serving ${dir} on http://127.0.0.1:${s.port} (Rekor v1 API subset); Ctrl-C to stop`);
      if (flag(o, 'json')) process.stdout.write(JSON.stringify({ url: `http://127.0.0.1:${s.port}` }) + '\n');
      await new Promise(() => {});
      return;
    }
    default:
      usage('shipside devlog init|append|entry|checkpoint|serve --dir DIR');
  }
}
