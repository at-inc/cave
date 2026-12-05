// Shipside JSON (FORMAT.md §2): a strict subset of RFC 8259, parsed from bytes, and its
// canonical form. JSON.parse is never used: it accepts duplicate keys, null, floats and escapes.

import { fail } from './errors.js';

export type JsonValue = string | number | boolean | JsonArray | JsonObject;
export interface JsonArray extends ReadonlyArray<JsonValue> {}
/** Parsed objects have a null prototype, so any key (including `__proto__`) is an own property. */
export interface JsonObject {
  readonly [key: string]: JsonValue;
}

export const MAX_DEPTH = 32;
export const MAX_SAFE = 9007199254740991;
const MAX_SAFE_STR = '9007199254740991';

const isWs = (c: number): boolean => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;

class Parser {
  private pos = 0;
  constructor(private readonly b: Uint8Array) {}

  parseDocument(): JsonObject {
    this.ws();
    if (this.b[this.pos] !== 0x7b) fail('E_PARSE', 'top-level value must be an object');
    const v = this.object(1);
    this.ws();
    if (this.pos !== this.b.length) fail('E_PARSE', 'trailing bytes');
    return v;
  }

  private ws(): void {
    const b = this.b;
    while (this.pos < b.length && isWs(b[this.pos]!)) this.pos++;
  }

  private value(depth: number): JsonValue {
    const c = this.b[this.pos];
    switch (c) {
      case 0x7b:
        return this.object(depth + 1);
      case 0x5b:
        return this.array(depth + 1);
      case 0x22:
        return this.string();
      case 0x74:
        return this.literal('true', true);
      case 0x66:
        return this.literal('false', false);
      default:
        if (c !== undefined && c >= 0x30 && c <= 0x39) return this.number();
        return fail('E_PARSE', 'unexpected byte');
    }
  }

  private literal(word: string, v: boolean): boolean {
    for (let i = 0; i < word.length; i++) {
      if (this.b[this.pos + i] !== word.charCodeAt(i)) fail('E_PARSE', 'bad literal');
    }
    this.pos += word.length;
    return v;
  }

  private number(): number {
    const b = this.b;
    const start = this.pos;
    if (b[this.pos] === 0x30) {
      this.pos++;
      const n = b[this.pos];
      if (n !== undefined && n >= 0x30 && n <= 0x39) fail('E_PARSE', 'leading zero');
      return 0;
    }
    while (this.pos < b.length && b[this.pos]! >= 0x30 && b[this.pos]! <= 0x39) {
      this.pos++;
      if (this.pos - start > 16) fail('E_PARSE', 'number too large');
    }
    let s = '';
    for (let i = start; i < this.pos; i++) s += String.fromCharCode(b[i]!);
    if (s.length === 16 && s > MAX_SAFE_STR) fail('E_PARSE', 'number too large');
    return Number(s);
  }

  private string(): string {
    const b = this.b;
    this.pos++; // opening quote
    let out = '';
    let segStart = this.pos;
    for (;;) {
      const c = b[this.pos];
      if (c === undefined) fail('E_PARSE', 'unterminated string');
      if (c === 0x22) {
        out += sliceAscii(b, segStart, this.pos);
        this.pos++;
        return out;
      }
      if (c === 0x5c) {
        out += sliceAscii(b, segStart, this.pos);
        const e = b[this.pos + 1];
        if (e !== 0x22 && e !== 0x5c) fail('E_PARSE', 'bad escape');
        out += e === 0x22 ? '"' : '\\';
        this.pos += 2;
        segStart = this.pos;
        continue;
      }
      if (c < 0x20 || c > 0x7e) fail('E_PARSE', 'byte not allowed in string');
      this.pos++;
    }
  }

  private object(depth: number): JsonObject {
    if (depth > MAX_DEPTH) fail('E_PARSE', 'nesting too deep');
    const b = this.b;
    this.pos++; // {
    const obj: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>;
    this.ws();
    if (b[this.pos] === 0x7d) {
      this.pos++;
      return obj;
    }
    for (;;) {
      if (b[this.pos] !== 0x22) fail('E_PARSE', 'expected key');
      const key = this.string();
      if (Object.prototype.hasOwnProperty.call(obj, key)) fail('E_PARSE', 'duplicate key');
      this.ws();
      if (b[this.pos] !== 0x3a) fail('E_PARSE', 'expected colon');
      this.pos++;
      this.ws();
      const v = this.value(depth);
      Object.defineProperty(obj, key, { value: v, enumerable: true, writable: true, configurable: true });
      this.ws();
      const c = b[this.pos];
      if (c === 0x2c) {
        this.pos++;
        this.ws();
        continue;
      }
      if (c === 0x7d) {
        this.pos++;
        return obj;
      }
      fail('E_PARSE', 'expected , or }');
    }
  }

  private array(depth: number): JsonArray {
    if (depth > MAX_DEPTH) fail('E_PARSE', 'nesting too deep');
    const b = this.b;
    this.pos++; // [
    const arr: JsonValue[] = [];
    this.ws();
    if (b[this.pos] === 0x5d) {
      this.pos++;
      return arr;
    }
    for (;;) {
      arr.push(this.value(depth));
      this.ws();
      const c = b[this.pos];
      if (c === 0x2c) {
        this.pos++;
        this.ws();
        continue;
      }
      if (c === 0x5d) {
        this.pos++;
        return arr;
      }
      fail('E_PARSE', 'expected , or ]');
    }
  }
}

function sliceAscii(b: Uint8Array, start: number, end: number): string {
  let out = '';
  const CHUNK = 8192;
  for (let i = start; i < end; i += CHUNK) {
    out += String.fromCharCode.apply(null, Array.from(b.subarray(i, Math.min(end, i + CHUNK))));
  }
  return out;
}

/**
 * Parses Shipside JSON bytes. The top-level value must be an object.
 * Throws ShipsideError('E_PARSE') on any deviation.
 */
export function parseShipsideJson(bytes: Uint8Array): JsonObject {
  if (!(bytes instanceof Uint8Array)) fail('E_PARSE', 'input must be bytes');
  return new Parser(bytes).parseDocument();
}

/** True for a JSON object value (not an array). */
export function isJsonObject(v: unknown): v is JsonObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
}

function serString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) throw new Error('string is not printable ASCII');
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else out += s[i];
  }
  return out + '"';
}

function ser(v: unknown, depth: number, out: string[]): void {
  if (typeof v === 'string') {
    out.push(serString(v));
  } else if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) throw new Error('number is not a non-negative safe integer');
    out.push(String(v));
  } else if (typeof v === 'boolean') {
    out.push(v ? 'true' : 'false');
  } else if (Array.isArray(v)) {
    if (depth + 1 > MAX_DEPTH) throw new Error('nesting too deep');
    out.push('[');
    for (let i = 0; i < v.length; i++) {
      if (i > 0) out.push(',');
      ser(v[i], depth + 1, out);
    }
    out.push(']');
  } else if (isJsonObject(v)) {
    if (depth + 1 > MAX_DEPTH) throw new Error('nesting too deep');
    // Keys are printable ASCII, so UTF-16 code unit order is byte order.
    const keys = Object.keys(v).sort();
    out.push('{');
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i]!;
      const val = (v as Record<string, unknown>)[k];
      if (val === undefined) throw new Error('undefined member');
      if (i > 0) out.push(',');
      out.push(serString(k), ':');
      ser(val, depth + 1, out);
    }
    out.push('}');
  } else {
    throw new Error('value is not Shipside JSON');
  }
}

/**
 * Canonical form (FORMAT §2, equal to RFC 8785 for this subset) as a string.
 * Throws a plain Error if the value is not representable in Shipside JSON.
 */
export function canonicalizeToString(value: JsonValue): string {
  const out: string[] = [];
  ser(value, 0, out);
  return out.join('');
}

/** Canonical form (FORMAT §2) as bytes. */
export function canonicalize(value: JsonValue): Uint8Array {
  const s = canonicalizeToString(value);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

/**
 * Parses a payload: Shipside JSON (E_PARSE) that is byte-for-byte canonical (E_NONCANONICAL).
 */
export function parseCanonicalPayload(bytes: Uint8Array): JsonObject {
  const v = parseShipsideJson(bytes);
  const c = canonicalize(v);
  if (c.length !== bytes.length) fail('E_NONCANONICAL');
  for (let i = 0; i < c.length; i++) if (c[i] !== bytes[i]) fail('E_NONCANONICAL');
  return v;
}

/** Own-property lookup that never consults a prototype chain. */
export function getMember(obj: JsonObject, key: string): JsonValue | undefined {
  return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}
