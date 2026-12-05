// Product profiles (FORMAT.md Appendix A): strict typed accessors for `custom`.

import { isHex } from './encoding.js';
import { getMember, isJsonObject, parseShipsideJson } from './json.js';
import type { Statement } from './schema.js';

export type NitroPcrs = { pcr0: string; pcr1: string; pcr2: string };

function exactKeys(o: object, keys: readonly string[]): boolean {
  const own = Object.keys(o);
  return own.length === keys.length && keys.every((k) => own.includes(k));
}

/**
 * A.1 `nitro`: succeeds only when `custom` is exactly {"nitro":{"pcr0","pcr1","pcr2"}}, each
 * 96 lowercase hex characters. Reads the statement's canonical `custom` bytes. Never throws.
 */
export function nitro(statement: Statement): { ok: true; value: NitroPcrs } | { ok: false; error: 'E_SCHEMA' } {
  const bad = { ok: false, error: 'E_SCHEMA' } as const;
  try {
    const custom = parseShipsideJson(statement.custom);
    if (!exactKeys(custom, ['nitro'])) return bad;
    const n = getMember(custom, 'nitro');
    if (!isJsonObject(n) || !exactKeys(n, ['pcr0', 'pcr1', 'pcr2'])) return bad;
    const pcr0 = getMember(n, 'pcr0');
    const pcr1 = getMember(n, 'pcr1');
    const pcr2 = getMember(n, 'pcr2');
    if (!isHex(pcr0, 48) || !isHex(pcr1, 48) || !isHex(pcr2, 48)) return bad;
    return { ok: true, value: { pcr0, pcr1, pcr2 } };
  } catch {
    return bad;
  }
}
