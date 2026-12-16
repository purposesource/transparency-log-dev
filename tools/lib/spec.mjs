// The public contract this mirror checks against, written down as tables.
//
// Every value here is read from the PUBLIC specification repository
// (github.com/purposesource/spec): schemas/ct-segment.v1.json, schemas/ct-checkpoint.v1.json
// and openapi/edge-public.v1.yaml (components Jwks and CtCheckpointArtifact). Nothing is
// copied from a private repository. When the specification changes, this file changes in the
// same step; each table names the version it follows.

/** The specification versions these tables follow. */
export const SPEC_VERSIONS = Object.freeze({
  ctSegment: '1.4.0',
  ctCheckpoint: '1.1.0',
  jwks: '1.3.0',
});

/** FS08-111 as ct-segment.v1 states it: a closed segment holds exactly this many entries. */
export const ENTRIES_PER_SEGMENT = 10000;

/**
 * The entry kinds, and what each one's `ref` and `h` must be.
 *
 * ct-segment.v1 1.3.0 closes `kind` to issue, revoke and status, and 1.4.0 adds `record` (a
 * waiver's recording instant, `ref` = the waiver certificate's issue entry, `h` over the
 * entry's own members like a revocation). The mirror accepted `record` before the
 * specification had it, so that the first `record` entry could not raise a false incident
 * (plan correction 4).
 *
 * - `refersTo: null`      the entry references nothing: `ref` must be null.
 * - `refersTo: 'earlier'` `ref` must be the `h` of an EARLIER entry in this log.
 * - `ownHash: true`       `h` is the SHA-256 of the RFC 8785 text of the entry's own members
 *                         other than `seq` and `h` ({kind, ref, ts, typ}), as ct-segment.v1
 *                         defines it for revoke and status.
 */
export const ENTRY_KINDS = Object.freeze({
  issue: Object.freeze({ refersTo: null, ownHash: false, since: '1.0.0' }),
  revoke: Object.freeze({ refersTo: 'earlier', ownHash: true, since: '1.0.0' }),
  status: Object.freeze({ refersTo: 'earlier', ownHash: true, since: '1.0.0' }),
  record: Object.freeze({ refersTo: 'earlier', ownHash: true, since: '1.4.0' }),
});

/** ct-segment.v1 1.3.0 `$defs.entry.typ`. */
export const ENTRY_TYPS = Object.freeze([
  'contributor',
  'steward',
  'supporter',
  'license-status',
  'topup',
  'entitlement-record',
  'ct-checkpoint',
]);

/** The six members of an entry, in the order the platform publishes them. */
export const ENTRY_MEMBERS = Object.freeze(['seq', 'h', 'typ', 'kind', 'ref', 'ts']);

/** The members of a numbered segment, in the order the platform publishes them. */
export const SEGMENT_MEMBERS = Object.freeze(['schemaVersion', 'segment', 'startSeq', 'prevSegmentSha256', 'entries']);

/** Every member ct-segment.v1 allows at the top level (additionalProperties: false). */
export const SEGMENT_ALLOWED = Object.freeze([...SEGMENT_MEMBERS, 'generatedAt', 'source', 'closed']);

/** ct-segment.v1 `source`, and the same enum on the key set. */
export const SOURCES = Object.freeze(['registry-v0', 'sample', 'fixture', 'platform']);

/**
 * ct-checkpoint.v1 (1.1.0): the payload's members, in the contract's order. The first four are
 * required. `treeSize` and `rootHash` (the RFC 6962 Merkle tree over the log's entries, 1.1.0)
 * come together or not at all: a checkpoint signed before 1.1.0 carries neither and stays valid.
 */
export const CHECKPOINT_MEMBERS = Object.freeze(['asOf', 'headSeq', 'headSegment', 'headSegmentSha256', 'treeSize', 'rootHash', 'kid', 'iss']);
export const CHECKPOINT_REQUIRED = Object.freeze(['asOf', 'headSeq', 'headSegment', 'headSegmentSha256']);

/** ct-checkpoint.v1 x-psn.signature. */
export const CHECKPOINT_ALG = 'ES256';
export const CHECKPOINT_TYP = 'application/psn-ct-checkpoint+jws';

/** The protected-header members a checkpoint token carries ({alg, kid, typ}). */
export const CHECKPOINT_HEADER_MEMBERS = Object.freeze(['alg', 'kid', 'typ']);

/** edge-public.v1 CtCheckpointArtifact, in the published order. */
export const CHECKPOINT_ARTIFACT_MEMBERS = Object.freeze(['schemaVersion', 'generatedAt', 'jws', 'payload']);

/** ct-checkpoint.v1 `$defs.kid` and the Jwks key item's `kid`. */
export const KID_PATTERN = /^psn-(dev|prod|sandbox)-[0-9]{4}-[0-9]+$/;

/** edge-public.v1 Jwks. */
export const JWKS_ALLOWED = Object.freeze(['schemaVersion', 'generatedAt', 'source', 'sandbox', 'keys']);
export const KEY_MATERIAL = Object.freeze(['kty', 'crv', 'x', 'y', 'kid', 'use', 'alg']);
export const KEY_STANDING = Object.freeze(['psn:status', 'psn:validityWindow']);
/**
 * jwks.v1 `psn:status`, in the schema's order. `pending` (1.2.0) is a key published ahead of its
 * cut-over and entitled to sign at no instant.
 */
export const KEY_STATUSES = Object.freeze(['active', 'retired', 'compromised', 'pending']);
/** The way a key's standing moves, and never back: pending, then active, then retired or compromised. */
export const KEY_STANDING_ORDER = Object.freeze(['pending', 'active', 'retired', 'compromised']);
/** jwks.v1 1.3.0: on a compromised key only, the paths of the incident lists that name it (key-incidents.v1). */
export const KEY_INCIDENTS = 'psn:incidents';
export const KEY_INCIDENT_PATH = /^\/ct\/incident-[0-9]{4}-[0-9]{2}-[0-9]{2}\.json$/;

/**
 * The environment fence (the signer's S5 rule): a prod log is signed only under psn-prod-
 * keys and a dev log only under psn-dev- keys, and neither key set carries the other's keys
 * (FS08-103: the planes never borrow each other's keys).
 */
export const ENVIRONMENTS = Object.freeze({
  prod: Object.freeze({ kidPrefix: 'psn-prod-' }),
  dev: Object.freeze({ kidPrefix: 'psn-dev-' }),
});

/** The four files the mirror reads, as the edge serves them. */
export const SERVED_PATHS = Object.freeze({
  latest: 'ct/latest.json',
  checkpointLatest: 'ct/checkpoint-latest.json',
  jwks: 'jwks.json',
  segment: (n) => `ct/${n}.json`,
});

/** The edge routes numbered segments as /ct/(\d{1,6}).json. */
export const MAX_SEGMENT = 999999;

const HOUR_MS = 60 * 60 * 1000;

/**
 * How long a served copy SHORTER than the mirrored one may still be a cached older copy,
 * counted from the moment the mirror committed the longer copy (plan correction 3). After
 * that, no cache can still hold the older copy, so a shorter copy means the log shrank.
 *   latest    /ct/latest.json is cached for 300 seconds; two hours leaves room for a late run.
 *   segment   /ct/{n}.json is cached for a day (s-maxage=86400); 26 hours is the platform's own
 *             allowance (CtConsistency RolloverAllowance), also used for a segment that
 *             closed (or went missing) while a later one is already served.
 *   jwks      /jwks.json is cached for an hour, and for up to a day more while the origin errs
 *             (stale-if-error=86400).
 */
export const CACHE_WINDOW_MS = Object.freeze({
  latest: 2 * HOUR_MS,
  segment: 26 * HOUR_MS,
  rollover: 26 * HOUR_MS,
  jwks: 25 * HOUR_MS,
});

/**
 * How long a mirrored checkpoint may wait for what it commits to before the wait is an incident
 * (lib/evaluate.mjs), counted from the mirror's own commit of the checkpoint file.
 *
 * - `reach`: the served log does not hold the entries the checkpoint commits to. The platform
 *   publishes the segments before the checkpoint, from one reading of its database, so only a
 *   cache can put the checkpoint ahead of the log: a numbered segment's window.
 * - `pendingKey`: the key set calls the checkpoint's key pending. The platform signs only under
 *   its active key, so the honest cause is a key set from before the cut-over: a cached copy
 *   (the key set's window), and a day more for the release that publishes the set saying
 *   active, which on production is made by hand at the cut-over.
 */
export const WAIT_WINDOW_MS = Object.freeze({
  reach: 26 * HOUR_MS,
  pendingKey: 49 * HOUR_MS,
});

export const SHA256_HEX = /^[0-9a-f]{64}$/;
