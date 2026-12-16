// The Merkle tree a checkpoint commits to since ct-checkpoint.v1 1.1.0 (`treeSize`, `rootHash`):
// RFC 6962 section 2.1 over the log's entries, each leaf the JCS form of its entry (ct-proof.v1).
// A checkpoint that carries the tree is held to it, a checkpoint signed before 1.1.0 is left
// as it was, and a tree the mirror cannot recompute yet waits, as the head hash does.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import { leafInput, merkleRoots, renderSegment } from '../tools/lib/canonical.mjs';
import { evaluate } from '../tools/lib/evaluate.mjs';
import { checkpointPayloadProblems } from '../tools/lib/schema.mjs';
import { CHECKPOINT_MEMBERS, ENTRIES_PER_SEGMENT } from '../tools/lib/spec.mjs';
import { stateFromFiles } from '../tools/lib/state.mjs';
import { checkpointName, readFile, verifyState } from '../tools/lib/verify-state.mjs';
import {
  HERE,
  checkpointArtifact,
  devTreeFixtures,
  issueEntries,
  jwksFile,
  leafOf,
  makeKey,
  ownHashEntry,
  renderLog,
  servedFrom,
  signToken,
  treeHash,
  treePayload,
  tsAt,
  world,
} from './helpers.mjs';

const vectors = JSON.parse(readFileSync(join(HERE, 'fixtures', 'merkle-vectors.json'), 'utf8'));
const run = (mirrored, served, fetchedAt) => evaluate(stateFromFiles(mirrored), servedFrom(served, fetchedAt), { env: 'dev' });
const has = (list, fragment) => assert.ok(list.some((p) => p.includes(fragment)), `expected "${fragment}" in ${JSON.stringify(list)}`);
const lacks = (list, fragment) => assert.ok(!list.some((p) => p.includes(fragment)), `expected no "${fragment}" in ${JSON.stringify(list)}`);

/** The mirror's files after it adopted `served` (what a first run writes). */
function adopted(served) {
  const r = run({}, served);
  assert.deepEqual(r.incidents, []);
  return Object.fromEntries(r.writes);
}

/** A served set for `entries` with a checkpoint for `payload` under `key`. */
function servedWith(entries, key, payload) {
  return { ...renderLog(entries), 'ct/checkpoint-latest.json': checkpointArtifact(signToken(key, payload), payload), 'jwks.json': jwksFile([key.entry]) };
}

/* ------------------------------------------------------------------- the tree hash */

test('the tree hash: the Certificate Transparency reference tree, every size from 0 to 8', () => {
  const inputs = vectors.reference.leafInputs.map((hex) => Buffer.from(hex, 'hex'));
  const roots = merkleRoots(inputs, [0, 1, 2, 3, 4, 5, 6, 7, 8]);
  assert.equal(roots.get(0), vectors.reference.emptyTreeHash);
  assert.equal(vectors.reference.roots.length, 8);
  for (const { treeSize, rootHash } of vectors.reference.roots) assert.equal(roots.get(treeSize), rootHash, `size ${treeSize}`);
});

test('the tree hash: one pass gives what RFC 6962 section 2.1 defines, at every size to 130', () => {
  const inputs = Array.from({ length: 130 }, (_, i) => Buffer.from(`leaf ${i}`, 'utf8'));
  const sizes = Array.from({ length: 130 }, (_, i) => 130 - i); // asked for out of order
  const roots = merkleRoots(inputs, sizes);
  assert.equal(roots.size, 130);
  for (let n = 1; n <= 130; n++) assert.equal(roots.get(n), treeHash(inputs.slice(0, n)).toString('hex'), `size ${n}`);
});

test('the tree hash: only the sizes asked for, and a size the leaves do not reach is left out', () => {
  const inputs = Array.from({ length: 5 }, (_, i) => Buffer.from([i]));
  const roots = merkleRoots(inputs, [3, 5, 6, 9]);
  assert.deepEqual([...roots.keys()], [3, 5]);
  assert.deepEqual([...merkleRoots([], [1]).keys()], []);
});

test("a leaf is the JCS form of the entry as its segment publishes it: the specification's four entries and their tree hashes", () => {
  const entries = vectors.logEntries.leaves.map((leaf) => JSON.parse(leaf.leafInput));
  assert.equal(entries.length, 4);
  entries.forEach((entry, i) => {
    assert.equal(entry.seq, vectors.logEntries.leaves[i].seq);
    // In the platform's member order, as a segment carries it, the leaf is still the JCS text.
    const asPublished = { seq: entry.seq, h: entry.h, typ: entry.typ, kind: entry.kind, ref: entry.ref, ts: entry.ts };
    assert.equal(leafInput(asPublished).toString('utf8'), vectors.logEntries.leaves[i].leafInput);
    assert.equal(leafOf(asPublished).toString('utf8'), vectors.logEntries.leaves[i].leafInput);
    assert.equal(merkleRoots([leafInput(asPublished)], [1]).get(1), vectors.logEntries.leaves[i].leafHash);
  });
  const roots = merkleRoots(entries.map(leafInput), [1, 2, 3, 4]);
  for (const { treeSize, rootHash } of vectors.logEntries.roots) assert.equal(roots.get(treeSize), rootHash, `size ${treeSize}`);
});

/* ------------------------------------------------------------------- the contract */

test('checkpoint payload 1.1.0: treeSize and rootHash come together, treeSize is headSeq + 1, and a payload without them still passes', () => {
  const old = { asOf: '2026-10-01T00:20:21Z', headSeq: 4, headSegment: 0, headSegmentSha256: 'a'.repeat(64), kid: 'psn-dev-2026-2', iss: 'https://dev-api.purposesource.org' };
  const p = { ...old, treeSize: 5, rootHash: 'b'.repeat(64) };
  assert.deepEqual(checkpointPayloadProblems(old, 'p'), []);
  assert.deepEqual(checkpointPayloadProblems(p, 'p'), []);
  const { rootHash, ...noRoot } = p;
  has(checkpointPayloadProblems(noRoot, 'p'), 'carries `treeSize` without `rootHash`');
  const { treeSize, ...noSize } = p;
  has(checkpointPayloadProblems(noSize, 'p'), 'carries `rootHash` without `treeSize`');
  has(checkpointPayloadProblems({ ...p, treeSize: 4 }, 'p'), '`treeSize` is not `headSeq` + 1');
  has(checkpointPayloadProblems({ ...p, treeSize: 6 }, 'p'), '`treeSize` is not `headSeq` + 1');
  has(checkpointPayloadProblems({ ...p, treeSize: 0 }, 'p'), '`treeSize` is not an integer from 1');
  has(checkpointPayloadProblems({ ...p, treeSize: '5' }, 'p'), '`treeSize` is not an integer from 1');
  has(checkpointPayloadProblems({ ...p, treeSize: 5.5 }, 'p'), '`treeSize` is not an integer from 1');
  has(checkpointPayloadProblems({ ...p, rootHash: 'B'.repeat(64) }, 'p'), '`rootHash` is not 64 lowercase hex characters');
  has(checkpointPayloadProblems({ ...p, rootHash: 'b'.repeat(63) }, 'p'), '`rootHash` is not 64 lowercase hex characters');
  // A member the contract does not define is still refused, and still not quoted.
  const unknown = checkpointPayloadProblems({ ...p, treeHead: 'x' }, 'p');
  has(unknown, 'carries a member, which ct-checkpoint.v1 does not define');
  lacks(unknown, 'treeHead');
  assert.deepEqual(CHECKPOINT_MEMBERS, ['asOf', 'headSeq', 'headSegment', 'headSegmentSha256', 'treeSize', 'rootHash', 'kid', 'iss']);
});

test('the served file carries the payload in the contract order, the tree before kid and iss: any other order is not the published form', () => {
  const w = world({ count: 3, tree: true });
  const good = readFile(w.files['ct/checkpoint-latest.json'], 'ct/checkpoint-latest.json', 'checkpoint-artifact');
  assert.deepEqual([...good.schema, ...good.pii, ...good.form], []);
  const doc = JSON.parse(w.files['ct/checkpoint-latest.json'].toString('utf8'));
  assert.deepEqual(Object.keys(doc.payload), ['asOf', 'headSeq', 'headSegment', 'headSegmentSha256', 'treeSize', 'rootHash', 'kid', 'iss']);
  const { treeSize, rootHash, ...rest } = doc.payload;
  const moved = Buffer.from(`${JSON.stringify({ ...doc, payload: { ...rest, treeSize, rootHash } }, null, 2)}\n`, 'utf8');
  has(readFile(moved, 'ct/checkpoint-latest.json', 'checkpoint-artifact').form, 'not in the published byte form');
  // And the convenience payload may not drop what the token signed.
  const dropped = Buffer.from(`${JSON.stringify({ ...doc, payload: rest }, null, 2)}\n`, 'utf8');
  has(readFile(dropped, 'ct/checkpoint-latest.json', 'checkpoint-artifact').schema, 'says something the signed payload does not');
});

/* ------------------------------------------------------------- the live dev bytes */

test('the live dev log of 2026-12-16: the checkpoint of 2026-12-05 commits to the tree over its 45 entries, and is mirrored', () => {
  const files = devTreeFixtures();
  for (const [path, kind] of [['ct/0.json', 'numbered'], ['ct/latest.json', 'latest'], ['ct/checkpoint-latest.json', 'checkpoint-artifact'], ['jwks.json', 'jwks']]) {
    const r = readFile(files[path], path, kind, { env: 'dev' });
    assert.deepEqual([...r.schema, ...r.pii, ...r.form], [], path);
  }
  const payload = JSON.parse(files['ct/checkpoint-latest.json'].toString('utf8')).payload;
  assert.equal(payload.treeSize, 45);
  const entries = JSON.parse(files['ct/latest.json'].toString('utf8')).entries;
  assert.equal(merkleRoots(entries.map(leafInput), [45]).get(45), payload.rootHash);
  assert.equal(treeHash(entries.map(leafOf)).toString('hex'), payload.rootHash);

  const r = run({}, files, '2026-12-16T05:00:00Z');
  assert.deepEqual(r.incidents, []);
  assert.equal(r.outcome, 'changed');
  assert.ok(r.writes.has('checkpoints/20261205T132020Z_44.jws'));
  const state = verifyState(stateFromFiles(Object.fromEntries(r.writes)), { env: 'dev' });
  assert.deepEqual(state.problems, []);
  lacks(state.pending, 'rootHash');
  const again = run(Object.fromEntries(r.writes), files, '2026-12-16T06:00:00Z');
  assert.equal(again.outcome, 'unchanged');
});

test('the live dev log with one entry fewer than the checkpoint covers: rootHash waits, nothing is an incident', () => {
  const files = devTreeFixtures();
  const latest = JSON.parse(files['ct/latest.json'].toString('utf8'));
  const cut = { ...latest, entries: latest.entries.slice(0, 44) };
  const short = Buffer.from(`${JSON.stringify(cut, null, 2)}\n`, 'utf8');
  const r = run({}, { 'ct/latest.json': short, 'ct/checkpoint-latest.json': files['ct/checkpoint-latest.json'], 'jwks.json': files['jwks.json'] }, '2026-12-16T05:00:00Z');
  assert.deepEqual(r.incidents, []);
  has(r.warnings, 'does not reach seq 44 from seq 0 yet, so rootHash waits');
});

/* --------------------------------------------------- a checkpoint held to its tree */

test('good path: a checkpoint that commits to the tree is mirrored, and the tree is checked again as the log grows', () => {
  const w = world({ count: 7, tree: true });
  const mirrored = adopted(w.files);
  assert.ok(Object.hasOwn(mirrored, `checkpoints/${checkpointName(w.payload.asOf, 6)}.jws`));
  const grown = renderLog(issueEntries(23));
  const r = run(mirrored, { ...grown, 'ct/checkpoint-latest.json': w.files['ct/checkpoint-latest.json'], 'jwks.json': w.files['jwks.json'] });
  assert.equal(r.outcome, 'changed');
  assert.deepEqual(r.incidents, []);
});

test('a validly signed checkpoint whose rootHash is the tree of another log is an incident, though its head hash is right', () => {
  const key = makeKey();
  const entries = issueEntries(6);
  const other = issueEntries(6).map((e) => (e.seq === 2 ? { ...e, h: 'c'.repeat(64) } : e));
  const payload = { ...treePayload(key, entries, 5, tsAt(20)), rootHash: treePayload(key, other, 5, tsAt(20)).rootHash };
  const r = run({}, servedWith(entries, key, payload));
  assert.equal(r.outcome, 'incident');
  has(r.incidents, 'is not the RFC 6962 tree hash of the log\'s first 6 entries');
  has(r.incidents, 'commits to a different log');
  lacks(r.incidents, 'headSegmentSha256');
});

test('a checkpoint whose rootHash is the tree in another order, or the tree of fewer entries, is an incident', () => {
  const key = makeKey();
  const entries = issueEntries(5);
  const good = treePayload(key, entries, 4, tsAt(20));
  const swapped = treeHash([1, 0, 2, 3, 4].map((i) => leafOf(entries[i]))).toString('hex');
  const fewer = treeHash(entries.slice(0, 4).map(leafOf)).toString('hex');
  const unprefixed = treeHash([Buffer.concat(entries.map(leafOf))]).toString('hex');
  for (const rootHash of [swapped, fewer, unprefixed]) {
    assert.notEqual(rootHash, good.rootHash);
    const r = run({}, servedWith(entries, key, { ...good, rootHash }));
    assert.equal(r.outcome, 'incident');
    has(r.incidents, 'is not the RFC 6962 tree hash');
  }
  assert.deepEqual(run({}, servedWith(entries, key, good)).incidents, []);
});

test('the leaves are the entries as published: a revocation and a status entry, with `ref` set, are part of the tree', () => {
  const key = makeKey();
  const issues = issueEntries(3);
  const entries = [...issues, ownHashEntry(3, issues[1].h, 'revoke'), ownHashEntry(4, issues[2].h, 'status')];
  const payload = treePayload(key, entries, 4, tsAt(20));
  const r = run({}, servedWith(entries, key, payload));
  assert.deepEqual(r.incidents, []);
  assert.ok(r.writes.has(`checkpoints/${checkpointName(payload.asOf, 4)}.jws`));
  // The same log with the revocation's `ref` read as null would be another tree.
  const blind = treeHash(entries.map((e) => leafOf({ ...e, ref: null }))).toString('hex');
  assert.notEqual(blind, payload.rootHash);
  const unseeing = run({}, servedWith(entries, key, { ...payload, rootHash: blind }));
  assert.equal(unseeing.outcome, 'incident');
  has(unseeing.incidents, 'is not the RFC 6962 tree hash');
});

test('when the mirrored copy does not reach headSeq yet, rootHash waits beside the head hash, and the checkpoint is still kept', () => {
  const key = makeKey();
  const entries = issueEntries(6);
  const payload = treePayload(key, entries, 5, tsAt(20));
  const stale = renderLog(issueEntries(3)); // the edge still serves a shorter log
  const r = run({}, { ...stale, 'ct/checkpoint-latest.json': checkpointArtifact(signToken(key, payload), payload), 'jwks.json': jwksFile([key.entry]) });
  assert.deepEqual(r.incidents, []);
  assert.ok(r.writes.has(`checkpoints/${checkpointName(payload.asOf, 5)}.jws`));
  has(r.warnings, 'does not reach seq 5 yet');
  has(r.warnings, 'does not reach seq 5 from seq 0 yet, so rootHash waits');
});

test('a checkpoint signed before 1.1.0 and one that carries the tree stand side by side', () => {
  const key = makeKey();
  const first = world({ count: 3, key });
  assert.ok(!Object.hasOwn(first.payload, 'treeSize'));
  const mirrored = adopted(first.files);
  const entries = issueEntries(9);
  const payload = treePayload(key, entries, 8, tsAt(40));
  const r = run(mirrored, servedWith(entries, key, payload));
  assert.deepEqual(r.incidents, []);
  assert.equal(r.outcome, 'changed');
  const after = { ...mirrored, ...Object.fromEntries(r.writes) };
  assert.ok(Object.hasOwn(after, `checkpoints/${checkpointName(first.payload.asOf, 2)}.jws`));
  assert.ok(Object.hasOwn(after, `checkpoints/${checkpointName(payload.asOf, 8)}.jws`));
  assert.deepEqual(verifyState(stateFromFiles(after), { env: 'dev' }).problems, []);
});

test('verify on a checkout: a mirrored checkpoint whose tree no longer matches the mirrored entries is a problem', () => {
  const w = world({ count: 4, tree: true });
  const mirrored = adopted(w.files);
  assert.deepEqual(verifyState(stateFromFiles(mirrored), { env: 'dev' }).problems, []);
  // The same checkpoint over a log that kept the head segment's bytes but is asked about a root it never had.
  const key = w.key;
  const wrong = { ...w.payload, rootHash: 'd'.repeat(64) };
  const jws = signToken(key, wrong);
  const tampered = { ...mirrored, [`checkpoints/${checkpointName(wrong.asOf, 3)}.jws`]: Buffer.from(jws, 'latin1'), 'ct/checkpoint-latest.json': checkpointArtifact(jws, wrong) };
  const { problems } = verifyState(stateFromFiles(tampered), { env: 'dev' });
  has(problems, 'is not the RFC 6962 tree hash of the log\'s first 4 entries');
});

/* ------------------------------------------------------- the tree across segments */

test('the tree covers every segment from seq 0: a checkpoint in segment 1 is held to all 10003 entries', () => {
  const key = makeKey();
  const entries = issueEntries(ENTRIES_PER_SEGMENT + 3);
  const head = ENTRIES_PER_SEGMENT + 2;
  const payload = treePayload(key, entries, head, tsAt(head + 10));
  assert.equal(payload.headSegment, 1);
  assert.equal(payload.treeSize, ENTRIES_PER_SEGMENT + 3);
  const served = servedWith(entries, key, payload);
  const r = run({}, served);
  assert.deepEqual(r.incidents, []);
  assert.ok(r.writes.has(`checkpoints/${checkpointName(payload.asOf, head)}.jws`));

  // The head segment alone is not enough for the tree: without segment 0 the root waits.
  const { 'ct/0.json': _segment0, ...withoutFirst } = served;
  const waiting = run({}, withoutFirst);
  assert.deepEqual(waiting.incidents, []);
  has(waiting.warnings, `does not reach seq ${head} from seq 0 yet, so rootHash waits`);

  // A stale copy of segment 0, two entries short, beside a segment 1 that has grown past the
  // head: the mirror then holds as many entries as the tree covers, but not the ones it covers.
  // The root waits for the closed segment 0; it is not taken over what happens to be there.
  const grown = renderLog(issueEntries(ENTRIES_PER_SEGMENT + 7));
  const first = JSON.parse(grown['ct/0.json'].toString('utf8'));
  const staleFirst = renderSegment({ ...first, entries: first.entries.slice(0, ENTRIES_PER_SEGMENT - 2) });
  const stale = run({}, { ...grown, 'ct/0.json': staleFirst, 'ct/checkpoint-latest.json': served['ct/checkpoint-latest.json'], 'jwks.json': served['jwks.json'] });
  assert.deepEqual(stale.incidents, []);
  has(stale.warnings, `does not reach seq ${head} from seq 0 yet, so rootHash waits`);

  // A root taken over segment 1's entries only is not the log's tree.
  const partial = { ...payload, rootHash: treeHash(entries.slice(ENTRIES_PER_SEGMENT).map(leafOf)).toString('hex') };
  const bad = run({}, servedWith(entries, key, partial));
  assert.equal(bad.outcome, 'incident');
  has(bad.incidents, `is not the RFC 6962 tree hash of the log's first ${ENTRIES_PER_SEGMENT + 3} entries`);
});

test('a missing first segment breaks the run of leaves: the entries of later segments are not taken for the first ones', () => {
  // Segment 0 is not served, segment 1 is full and segment 2 is open; the checkpoint's head is
  // early in segment 1. The mirror then holds more entries than the tree covers, none of them
  // the tree's first ten thousand. The root waits; it is not computed over what is there.
  const key = makeKey();
  const entries = issueEntries(2 * ENTRIES_PER_SEGMENT + 3);
  const head = ENTRIES_PER_SEGMENT + 1;
  const payload = treePayload(key, entries, head, tsAt(2 * ENTRIES_PER_SEGMENT + 10));
  const { 'ct/0.json': _segment0, ...served } = servedWith(entries, key, payload);
  const r = run({}, served);
  assert.deepEqual(r.incidents, []);
  has(r.warnings, `does not reach seq ${head} from seq 0 yet, so rootHash waits`);
});
