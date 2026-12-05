// Bundle verification (FORMAT.md §7.3) and the artifact check (§7.7).

import { fail, ShipsideError, type ErrorCode } from './errors.js';
import { b64DecodeOrNull, hexEncode } from './encoding.js';
import { parseCanonicalPayload, parseShipsideJson, type JsonObject, type JsonValue } from './json.js';
import { sha256, signingDigest } from './crypto.js';
import { countThreshold } from './threshold.js';
import { checkRekor } from './rekor.js';
import { assertHolderRules, newHolderHistory } from './holders.js';
import {
  parseBundleParts,
  parseEnvelope,
  parseRoot,
  parseStatement,
  parseTargets,
  RELEASE_PAYLOAD_TYPE,
  TUF_PAYLOAD_TYPE,
  type Envelope,
  type HolderRegistry,
  type Root,
  type Statement,
  type Targets,
} from './schema.js';

export const MAX_BUNDLE_BYTES = 8 * 1024 * 1024;
export const MAX_PAYLOAD_BYTES = 1024 * 1024;

export type State = { rootVersion: number; targetsVersion: number; floor: number };
export type Inputs = { trustedRoot: Uint8Array; state: State; now: number; product: string; channel: string };
export type Verified = {
  /** Hex signing digest of the release envelope. */
  releaseId: string;
  statement: Statement;
  statementPayload: Uint8Array;
  /** Payload bytes of the newest root: store as the next trustedRoot. */
  rootPayload: Uint8Array;
  newState: State;
};
export type VerifyResult = { ok: true; value: Verified } | { ok: false; error: ErrorCode };

export type OpenedEnvelope = {
  envelope: Envelope;
  payload: Uint8Array;
  value: JsonObject;
  digest: Uint8Array;
};

/** §7.4: opens an envelope of the expected payload type. Throws the step's error code. */
export function openEnvelope(v: JsonValue | undefined, expectedType: string): OpenedEnvelope {
  const envelope = parseEnvelope(v);
  if (envelope.payloadType !== expectedType) fail('E_PAYLOAD_TYPE');
  const payload = b64DecodeOrNull(envelope.payload);
  if (payload === null) fail('E_SCHEMA', 'payload must be base64');
  if (payload.length > MAX_PAYLOAD_BYTES) fail('E_PARSE', 'payload over 1 MiB');
  const value = parseCanonicalPayload(payload);
  return { envelope, payload, value, digest: signingDigest(envelope.payloadType, payload) };
}

/** Parses a trusted root payload (§7.3 step 1): E_PARSE, E_NONCANONICAL, E_SCHEMA, E_KEYID. */
export function parseTrustedRoot(bytes: Uint8Array): Root {
  if (!(bytes instanceof Uint8Array)) fail('E_PARSE', 'trustedRoot must be bytes');
  if (bytes.length > MAX_PAYLOAD_BYTES) fail('E_PARSE', 'trusted root over 1 MiB');
  return parseRoot(parseCanonicalPayload(bytes));
}

/**
 * §7.3 step 3: with a registry in the governing root, every key of every delegated role must be
 * (by point) under a holder of that root that is not rootOnly (E_SCHEMA).
 */
export function checkDelegatedHolders(T: Targets, holders: HolderRegistry): void {
  for (const role of T.delegations.roles) {
    for (const kid of role.keyids) {
      const hid = holders.byPoint.get(hexEncode(T.delegations.keys.get(kid)!.public));
      if (hid === undefined) fail('E_SCHEMA', 'delegated key under no holder of the root');
      if (holders.holders.get(hid)!.rootOnly) fail('E_SCHEMA', 'delegated key under a rootOnly holder');
    }
  }
}

function run(bundle: Uint8Array, inputs: Inputs): Verified {
  // 1. Parse.
  if (!(bundle instanceof Uint8Array)) fail('E_PARSE', 'bundle must be bytes');
  if (bundle.length > MAX_BUNDLE_BYTES) fail('E_PARSE', 'bundle over 8 MiB');
  const parts = parseBundleParts(parseShipsideJson(bundle));
  const { state, now, product, channel } = inputs;
  let R = parseTrustedRoot(inputs.trustedRoot);
  let rootPayload: Uint8Array = inputs.trustedRoot.slice();
  const history = newHolderHistory(R);

  // 2. Root chain.
  for (const e of parts.root) {
    const opened = openEnvelope(e, TUF_PAYLOAD_TYPE);
    const P = parseRoot(opened.value);
    if (P.version <= R.version) continue;
    if (P.version !== R.version + 1) fail('E_ROOT_VERSION');
    const sigs = opened.envelope.signatures;
    const old = countThreshold(sigs, R.roles.root.keyids, R.keys, opened.digest, R.holders);
    const own = countThreshold(sigs, P.roles.root.keyids, P.keys, opened.digest, P.holders);
    if (old.count < R.roles.root.threshold || own.count < P.roles.root.threshold) fail('E_ROOT_SIGNATURES');
    // Step 2.5: holder rules (proof of possession, no moves, consent or recovery).
    assertHolderRules(R, P, sigs, opened.digest, history);
    // Step 2.6: the entry must be under a key counted against the OLD root, so a monitor
    // watching the old keys sees the rotation.
    checkRekor(opened.envelope.rekor, opened.digest, old.points, R.logs);
    R = P;
    rootPayload = opened.payload;
  }
  if (!(now < R.expires)) fail('E_ROOT_EXPIRED');
  if (!(R.version >= state.rootVersion)) fail('E_ROOT_ROLLBACK');

  // 3. Targets.
  const t = openEnvelope(parts.targets, TUF_PAYLOAD_TYPE);
  const T: Targets = parseTargets(t.value);
  if (R.holders !== null) checkDelegatedHolders(T, R.holders);
  const tc = countThreshold(t.envelope.signatures, R.roles.targets.keyids, R.keys, t.digest, R.holders);
  if (tc.count < R.roles.targets.threshold) fail('E_TARGETS_SIGNATURES');
  checkRekor(t.envelope.rekor, t.digest, tc.points, R.logs);
  if (!(now < T.expires)) fail('E_TARGETS_EXPIRED');
  if (!(T.version >= state.targetsVersion)) fail('E_TARGETS_ROLLBACK');

  // 4. Release.
  const r = openEnvelope(parts.release, RELEASE_PAYLOAD_TYPE);
  const S = parseStatement(r.value);
  if (S.product !== product) fail('E_PRODUCT');
  if (S.channel !== channel) fail('E_CHANNEL');
  // Paths are unique across roles (§5.2), so at most one role matches.
  const role = T.delegations.roles.find((d) => d.paths.includes(S.product));
  if (role === undefined) fail('E_NO_DELEGATION');
  const rc = countThreshold(r.envelope.signatures, role.keyids, T.delegations.keys, r.digest, R.holders);
  if (rc.count < role.threshold) fail('E_RELEASE_SIGNATURES');
  if (role.fullReviewChannels.includes(S.channel) && !rc.signedKeyids.some((k) => T.delegations.keys.get(k)!.fullReview)) {
    fail('E_RELEASE_SIGNATURES', 'no signed key with full review');
  }
  checkRekor(r.envelope.rekor, r.digest, rc.points, R.logs);
  if (!T.builders.some((b) => b.id === S.builder.id && b.products.includes(S.product))) fail('E_BUILDER');
  if (!(S.sequence >= state.floor)) fail('E_FLOOR');

  // 5. Success.
  return {
    releaseId: hexEncode(r.digest),
    statement: S,
    statementPayload: r.payload,
    rootPayload,
    newState: { rootVersion: R.version, targetsVersion: T.version, floor: Math.max(state.floor, S.floor) },
  };
}

/**
 * Verifies a bundle (FORMAT §7.3). Never throws: every failure is returned as an error code.
 */
export function verifyBundle(bundle: Uint8Array, inputs: Inputs): VerifyResult {
  try {
    return { ok: true, value: run(bundle, inputs) };
  } catch (e) {
    if (e instanceof ShipsideError) return { ok: false, error: e.code };
    // Unreachable by design; fail closed with the most generic code.
    return { ok: false, error: 'E_PARSE' };
  }
}

/** §7.7: checks an artifact's length and SHA-256 against the statement entry of that name. */
export function verifyArtifact(
  statement: Statement,
  name: string,
  bytes: Uint8Array,
): { ok: true } | { ok: false; error: 'E_ARTIFACT' } {
  try {
    const a = statement.artifacts.find((x) => x.name === name);
    if (a === undefined || !(bytes instanceof Uint8Array) || bytes.length !== a.size) {
      return { ok: false, error: 'E_ARTIFACT' };
    }
    if (hexEncode(sha256(bytes)) !== a.sha256) return { ok: false, error: 'E_ARTIFACT' };
    return { ok: true };
  } catch {
    return { ok: false, error: 'E_ARTIFACT' };
  }
}
