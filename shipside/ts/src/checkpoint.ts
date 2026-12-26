// C2SP signed-note checkpoints as Rekor serves them (FORMAT.md §4.3).

import { b64DecodeOrNull, bytesEqual, bytesToBinary } from './encoding.js';
import { logKeyHint, parseDerSignature, sha256, verifyDigest } from './crypto.js';

export const REKOR_V1_SERVICE = 'rekor.sigstore.dev';

// Exact origins stay exact, even if their name or key equals the service's.
// Only an explicit rekorV1 entry in the signed root enables service matching.
export type TrustedLog = { origin: string; public: Uint8Array; isRekorV1?: true };

function isService(log: TrustedLog): boolean {
  return Object.hasOwn(log, 'isRekorV1') && log.isRekorV1 === true;
}

function matchesOrigin(log: TrustedLog, line: string): boolean {
  if (!isService(log)) return line === log.origin;
  const prefix = REKOR_V1_SERVICE + ' - ';
  if (log.origin !== REKOR_V1_SERVICE || !line.startsWith(prefix)) return false;
  // Trillian tree IDs are positive int64s. Never round through a JS Number.
  const id = line.slice(prefix.length);
  return /^[1-9][0-9]{0,18}$/.test(id) && (id.length < 19 || id <= '9223372036854775807');
}

function splitLines(b: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  let start = 0;
  for (let i = 0; i < b.length; i++) {
    if (b[i] === 0x0a) {
      out.push(b.subarray(start, i));
      start = i + 1;
    }
  }
  out.push(b.subarray(start));
  return out;
}

/**
 * Checks a signed checkpoint note against the trusted logs, the tree size and root hash of
 * the inclusion proof. Returns true if valid.
 */
export function verifyCheckpoint(
  note: Uint8Array,
  logs: readonly TrustedLog[],
  treeSize: number,
  rootHash: Uint8Array,
): boolean {
  let split = -1;
  for (let i = 0; i + 1 < note.length; i++) {
    if (note[i] === 0x0a && note[i + 1] === 0x0a) {
      split = i;
      break;
    }
  }
  if (split < 0) return false;
  const text = note.subarray(0, split + 1);
  const lines = splitLines(note.subarray(0, split));
  if (lines.length < 3) return false;
  const origin = bytesToBinary(lines[0]!);
  const candidates = logs.filter((l) => matchesOrigin(l, origin));
  if (candidates.length === 0) return false;
  if (bytesToBinary(lines[1]!) !== String(treeSize)) return false;
  const root = b64DecodeOrNull(bytesToBinary(lines[2]!));
  if (root === null || !bytesEqual(root, rootHash)) return false;

  const digest = sha256(text);
  const hints = candidates.map((l) => logKeyHint(l.public));
  for (const line of splitLines(note.subarray(split + 2))) {
    if (line.length < 4 || line[0] !== 0xe2 || line[1] !== 0x80 || line[2] !== 0x94 || line[3] !== 0x20) continue;
    // Appendix B.9: "— <name> <base64>", name non-empty without spaces, exactly one space
    // before the base64. Anything else (including "— <base64>") is ignored.
    const rest = line.subarray(4);
    const space = rest.indexOf(0x20);
    if (space <= 0 || rest.indexOf(0x20, space + 1) !== -1) continue;
    const name = bytesToBinary(rest.subarray(0, space));
    const sig = b64DecodeOrNull(bytesToBinary(rest.subarray(space + 1)));
    if (sig === null || sig.length < 5) continue;
    const compact = parseDerSignature(sig.subarray(4));
    if (compact === null) continue;
    for (let i = 0; i < candidates.length; i++) {
      if (isService(candidates[i]!) && name !== REKOR_V1_SERVICE) continue;
      if (!bytesEqual(sig.subarray(0, 4), hints[i]!)) continue;
      if (verifyDigest(compact, digest, candidates[i]!.public)) return true;
    }
  }
  return false;
}
