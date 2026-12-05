// Small helpers shared by every subcommand: argument parsing, files, errors, logging.

import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { parseArgs } from 'node:util';
import { createHash } from 'node:crypto';

/** A refusal or usage error: printed as `shipside <cmd>: <message>` and exits with `code`. */
export class ToolError extends Error {
  readonly exitCode: number;
  constructor(message: string, exitCode = 1) {
    super(message);
    this.name = 'ToolError';
    this.exitCode = exitCode;
  }
}

export function die(message: string, exitCode = 1): never {
  throw new ToolError(message, exitCode);
}

export function usage(message: string): never {
  throw new ToolError(message, 2);
}

/** Diagnostics go to stderr so stdout stays machine-readable. */
export function note(message: string): void {
  process.stderr.write(`${message}\n`);
}

export type OptSpec = Record<string, { type: 'string' | 'boolean'; multiple?: boolean; short?: string; default?: string | boolean }>;
export type Opts = Record<string, string | boolean | string[] | undefined>;

/** Strict option parsing (unknown options are usage errors). */
export function opts(argv: string[], spec: OptSpec, allowPositionals = false): { values: Opts; positionals: string[] } {
  try {
    const r = parseArgs({ args: argv, options: spec as never, strict: true, allowPositionals });
    return { values: r.values as Opts, positionals: r.positionals };
  } catch (e) {
    return usage((e as Error).message);
  }
}

export function str(o: Opts, name: string): string | undefined {
  const v = o[name];
  if (v === undefined) return undefined;
  if (typeof v !== 'string') usage(`--${name} takes a value`);
  return v;
}

export function need(o: Opts, name: string): string {
  const v = str(o, name);
  if (v === undefined || v === '') usage(`--${name} is required`);
  return v;
}

export function list(o: Opts, name: string): string[] {
  const v = o[name];
  if (v === undefined) return [];
  return Array.isArray(v) ? v : [String(v)];
}

export function flag(o: Opts, name: string): boolean {
  return o[name] === true;
}

export function int(o: Opts, name: string, min = 0): number | undefined {
  const v = str(o, name);
  if (v === undefined) return undefined;
  if (!/^(0|[1-9][0-9]{0,15})$/.test(v) || !Number.isSafeInteger(Number(v)) || Number(v) < min) {
    usage(`--${name} must be an integer >= ${min}`);
  }
  return Number(v);
}

export function needInt(o: Opts, name: string, min = 0): number {
  const v = int(o, name, min);
  if (v === undefined) usage(`--${name} is required`);
  return v;
}

export function readBytes(path: string): Uint8Array {
  try {
    return new Uint8Array(readFileSync(path));
  } catch (e) {
    return die(`cannot read ${path}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}`);
  }
}

export function readText(path: string): string {
  return Buffer.from(readBytes(path)).toString('utf8');
}

/** Writes atomically (temp file + rename), creating parent directories. */
export function writeFile(path: string, data: Uint8Array | string): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, data);
  renameSync(tmp, path);
}

export function exists(path: string): boolean {
  return existsSync(path);
}

export function isDir(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

export function listDir(path: string): string[] {
  if (!isDir(path)) return [];
  return readdirSync(path).sort();
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash('sha256').update(data).digest('hex');
}

export function sha256File(path: string): { sha256: string; size: number } {
  const b = readBytes(path);
  return { sha256: sha256Hex(b), size: b.length };
}

export const utf8 = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'utf8'));
export const text = (b: Uint8Array): string => Buffer.from(b).toString('utf8');

export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/** Names usable as path components (ids, artifact names, integers). */
export const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
export const ARTIFACT_RE = /^[A-Za-z0-9._-]{1,128}$/;
export const HEX64_RE = /^[0-9a-f]{64}$/;
export const HEX40_RE = /^[0-9a-f]{40}$/;

export function checkId(value: string, what: string): string {
  if (!ID_RE.test(value)) usage(`${what} must match [a-z0-9][a-z0-9-]{0,63}`);
  return value;
}

export function checkArtifactName(value: string): string {
  if (!ARTIFACT_RE.test(value) || value === '.' || value === '..') die(`artifact name ${JSON.stringify(value)} is not allowed`);
  return value;
}

export function releaseDir(ledger: string, product: string, channel: string, sequence: number): string {
  return join(ledger, 'releases', checkId(product, 'product'), checkId(channel, 'channel'), String(sequence));
}

/** Channels where dev software keys and the dev log are acceptable. */
export const DEV_CHANNELS = ['dev', 'staging'] as const;
export function isDevChannel(channel: string): boolean {
  return (DEV_CHANNELS as readonly string[]).includes(channel);
}
