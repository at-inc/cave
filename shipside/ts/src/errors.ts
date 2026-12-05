/** Error codes of FORMAT.md §7.6. */
export type ErrorCode =
  | 'E_PARSE'
  | 'E_NONCANONICAL'
  | 'E_SCHEMA'
  | 'E_KEYID'
  | 'E_PAYLOAD_TYPE'
  | 'E_ROOT_VERSION'
  | 'E_ROOT_SIGNATURES'
  | 'E_HOLDERS'
  | 'E_ROOT_EXPIRED'
  | 'E_ROOT_ROLLBACK'
  | 'E_TARGETS_SIGNATURES'
  | 'E_TARGETS_EXPIRED'
  | 'E_TARGETS_ROLLBACK'
  | 'E_PRODUCT'
  | 'E_CHANNEL'
  | 'E_NO_DELEGATION'
  | 'E_RELEASE_SIGNATURES'
  | 'E_BUILDER'
  | 'E_FLOOR'
  | 'E_REKOR_ENTRY'
  | 'E_REKOR_SIGNER'
  | 'E_REKOR_INCLUSION'
  | 'E_REKOR_CHECKPOINT'
  | 'E_ARTIFACT';

export const ERROR_CODES: readonly ErrorCode[] = [
  'E_PARSE',
  'E_NONCANONICAL',
  'E_SCHEMA',
  'E_KEYID',
  'E_PAYLOAD_TYPE',
  'E_ROOT_VERSION',
  'E_ROOT_SIGNATURES',
  'E_HOLDERS',
  'E_ROOT_EXPIRED',
  'E_ROOT_ROLLBACK',
  'E_TARGETS_SIGNATURES',
  'E_TARGETS_EXPIRED',
  'E_TARGETS_ROLLBACK',
  'E_PRODUCT',
  'E_CHANNEL',
  'E_NO_DELEGATION',
  'E_RELEASE_SIGNATURES',
  'E_BUILDER',
  'E_FLOOR',
  'E_REKOR_ENTRY',
  'E_REKOR_SIGNER',
  'E_REKOR_INCLUSION',
  'E_REKOR_CHECKPOINT',
  'E_ARTIFACT',
];

/** Thrown by the building blocks; verifyBundle catches it and returns its code. */
export class ShipsideError extends Error {
  readonly code: ErrorCode;
  constructor(code: ErrorCode, detail?: string) {
    super(detail === undefined ? code : `${code}: ${detail}`);
    this.name = 'ShipsideError';
    this.code = code;
  }
}

export function fail(code: ErrorCode, detail?: string): never {
  throw new ShipsideError(code, detail);
}
