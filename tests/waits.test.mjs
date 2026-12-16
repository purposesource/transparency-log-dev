// A checkpoint may be ahead of what the mirror can check it against: the served log does not
// reach its head or its tree yet, or the key set still calls its key pending. Each wait has an
// honest cause that ends by itself, a cached older copy, so the checkpoint is mirrored and the
// wait is named on every run. A wait that outlasts its cause is an incident: 26 hours after the
// mirror committed the checkpoint (49 hours for a pending key), what a signed checkpoint commits
// to is still not served. Also here: a numbered segment served with another segment's document,
// and a checkpoint that drops the tree.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { evaluate } from '../tools/lib/evaluate.mjs';
import { ENTRIES_PER_SEGMENT, WAIT_WINDOW_MS } from '../tools/lib/spec.mjs';
import { stateFromFiles } from '../tools/lib/state.mjs';
import { checkpointName, verifyState } from '../tools/lib/verify-state.mjs';
import { checkpointArtifact, checkpointPayload, fakeClock, hoursBefore, issueEntries, jwksFile, makeKey, renderLog, servedFrom, signToken, treePayload, tsAt, world } from './helpers.mjs';

const NOW = '2026-10-06T12:00:00Z';
const run = (mirrored, served, clock) => evaluate(stateFromFiles(mirrored), servedFrom(served, NOW), { env: 'dev', clock });
const has = (list, fragment) => assert.ok(list.some((p) => p.includes(fragment)), `expected "${fragment}" in ${JSON.stringify(list)}`);
const lacks = (list, fragment) => assert.ok(!list.some((p) => p.includes(fragment)), `expected no "${fragment}" in ${JSON.stringify(list)}`);
const ago = (h) => hoursBefore(NOW, h);
const heldFor = (file, h) => fakeClock({ now: NOW, committed: { [file]: ago(h) } });
const standing = (k, status, notBefore, notAfter = null) => ({ ...k, 'psn:status': status, 'psn:validityWindow': { notBefore, notAfter } });

test('the windows: 26 hours for entries, 49 hours for a pending key', () => {
  assert.equal(WAIT_WINDOW_MS.reach, 26 * 3_600_000);
  assert.equal(WAIT_WINDOW_MS.pendingKey, 49 * 3_600_000);
});

/* --------------------------------------------- the head: entries the log does not serve */

/** A checkpoint for seq 5, served over a log that ends at seq 2. */
function aheadOfTheLog({ tree = false } = {}) {
  const key = makeKey();
  const entries = issueEntries(6);
  const payload = (tree ? treePayload : checkpointPayload)(key, entries, 5, tsAt(40));
  const file = `checkpoints/${checkpointName(payload.asOf, 5)}.jws`;
  const rest = { 'ct/checkpoint-latest.json': checkpointArtifact(signToken(key, payload), payload), 'jwks.json': jwksFile([key.entry]) };
  return { file, short: { ...renderLog(issueEntries(3)), ...rest }, whole: { ...renderLog(entries), ...rest } };
}

test('a checkpoint ahead of the served log is mirrored, and its wait is named on every run while a cache can explain it', () => {
  const { file, short } = aheadOfTheLog();
  const first = run({}, short, fakeClock({ now: NOW }));
  assert.deepEqual(first.incidents, []);
  assert.ok(first.writes.has(file));
  has(first.warnings, 'does not reach seq 5 yet, so headSegmentSha256 waits');
  const mirrored = Object.fromEntries(first.writes);
  const { view } = verifyState(stateFromFiles(mirrored), { env: 'dev' });
  assert.deepEqual(view.checkpoints.map((c) => c.waiting), [['head']]);

  for (const h of [1, 25, 26]) {
    const r = run(mirrored, short, heldFor(file, h));
    assert.deepEqual(r.incidents, [], `${h} hours`);
    assert.equal(r.outcome, 'unchanged');
    has(r.warnings, 'does not reach seq 5 yet, so headSegmentSha256 waits');
  }
});

test('26 hours after the mirror committed it, a checkpoint the served log still does not reach is an incident', () => {
  const { file, short } = aheadOfTheLog();
  const mirrored = Object.fromEntries(run({}, short, fakeClock({ now: NOW })).writes);
  const r = run(mirrored, short, heldFor(file, 27));
  assert.equal(r.outcome, 'incident');
  assert.equal(r.incidents.length, 1);
  has(r.incidents, `${file} commits to head seq 5, which the served log still does not reach`);
  has(r.incidents, `the mirror has held the checkpoint since ${ago(27)}, longer than the edge caches a segment (26 hours)`);
  has(r.incidents, 'entries a signed checkpoint commits to are not served');
  assert.equal(r.writes.size, 0);
});

test('the wait ends when the entries are served, however late: no incident, and the log is adopted', () => {
  const { file, short, whole } = aheadOfTheLog();
  const mirrored = Object.fromEntries(run({}, short, fakeClock({ now: NOW })).writes);
  const r = run(mirrored, whole, heldFor(file, 240));
  assert.deepEqual(r.incidents, []);
  assert.equal(r.outcome, 'changed');
  lacks(r.warnings, 'waits');
  const held = { ...mirrored, ...Object.fromEntries(r.writes) };
  assert.deepEqual(verifyState(stateFromFiles(held), { env: 'dev' }).view.checkpoints.map((c) => c.waiting), [[]]);
});

test('the wait is counted from the mirror\'s own commit: without a clock, or for a checkpoint not committed yet, nothing is overdue', () => {
  const { file, short } = aheadOfTheLog();
  const mirrored = Object.fromEntries(run({}, short, fakeClock({ now: NOW })).writes);
  // The history walk has no clock.
  assert.deepEqual(run(mirrored, short).incidents, []);
  // A checkpoint whose file has no commit yet counts as held since now.
  assert.deepEqual(run(mirrored, short, fakeClock({ now: NOW })).incidents, []);
  // The token's own asOf is far in the past here (the fixtures' October dates against a clock a
  // year on), and it does not count: only the commit does.
  const farOn = fakeClock({ now: '2027-10-06T12:00:00Z', committed: { [file]: '2027-10-06T11:00:00Z' } });
  assert.deepEqual(evaluate(stateFromFiles(mirrored), servedFrom(short, '2027-10-06T12:00:00Z'), { env: 'dev', clock: farOn }).incidents, []);
  // An older commit of another file is not this checkpoint's.
  assert.deepEqual(run(mirrored, short, fakeClock({ now: NOW, committed: { 'ct/latest.json': ago(100), 'ct/checkpoint-latest.json': ago(100) } })).incidents, []);
});

test('a checkpoint with the tree, ahead of the served log: one incident line, for the head', () => {
  const { file, short } = aheadOfTheLog({ tree: true });
  const first = run({}, short, fakeClock({ now: NOW }));
  assert.deepEqual(first.incidents, []);
  const mirrored = Object.fromEntries(first.writes);
  assert.deepEqual(verifyState(stateFromFiles(mirrored), { env: 'dev' }).view.checkpoints.map((c) => c.waiting), [['head', 'root']]);
  assert.deepEqual(run(mirrored, short, heldFor(file, 25)).incidents, []);
  const r = run(mirrored, short, heldFor(file, 27));
  assert.equal(r.incidents.length, 1);
  has(r.incidents, 'commits to head seq 5, which the served log still does not reach');
});

/* ------------------------------------------------ the tree: a segment before the head */

test('a tree whose first segment is never served: the head is reached, the root waits, and after 26 hours that is an incident', () => {
  const key = makeKey();
  const entries = issueEntries(ENTRIES_PER_SEGMENT + 3);
  const head = ENTRIES_PER_SEGMENT + 2;
  const payload = treePayload(key, entries, head, tsAt(head + 10));
  const file = `checkpoints/${checkpointName(payload.asOf, head)}.jws`;
  const { 'ct/0.json': _segment0, ...served } = { ...renderLog(entries), 'ct/checkpoint-latest.json': checkpointArtifact(signToken(key, payload), payload), 'jwks.json': jwksFile([key.entry]) };
  const first = run({}, served, fakeClock({ now: NOW }));
  assert.deepEqual(first.incidents, []);
  const mirrored = Object.fromEntries(first.writes);
  assert.deepEqual(verifyState(stateFromFiles(mirrored), { env: 'dev' }).view.checkpoints.map((c) => c.waiting), [['root']]);

  const inside = run(mirrored, served, heldFor(file, 25));
  assert.deepEqual(inside.incidents, []);
  has(inside.warnings, `does not reach seq ${head} from seq 0 yet, so rootHash waits`);

  const after = run(mirrored, served, heldFor(file, 27));
  assert.equal(after.outcome, 'incident');
  assert.equal(after.incidents.length, 1);
  has(after.incidents, `${file} commits to the log's first ${head + 1} entries, which the served log still does not hold from seq 0`);
  has(after.incidents, 'longer than the edge caches a segment (26 hours)');

  // Served at last, however late: the root is recomputed and holds.
  const whole = { ...served, 'ct/0.json': renderLog(entries)['ct/0.json'] };
  const healed = run(mirrored, whole, heldFor(file, 240));
  assert.deepEqual(healed.incidents, []);
  lacks(healed.warnings, 'rootHash waits');
});

/* ------------------------------------------------------------------ a pending key */

/** The mirror holds a checkpoint signed under a key its key set calls pending. */
function underAPendingKey() {
  const w = world();
  const next = makeKey('psn-dev-2026-10', '2026-10-01T00:00:00Z');
  const waiting = standing(next.entry, 'pending', '2026-10-01T00:00:00Z');
  const before = jwksFile([w.key.entry, waiting]);
  const mirrored = Object.fromEntries(run({}, { ...w.files, 'jwks.json': before }, fakeClock({ now: NOW })).writes);
  const entries = issueEntries(6);
  const payload = checkpointPayload(next, entries, 5, tsAt(40));
  const file = `checkpoints/${checkpointName(payload.asOf, 5)}.jws`;
  const files = { ...renderLog(entries), 'ct/checkpoint-latest.json': checkpointArtifact(signToken(next, payload), payload) };
  const early = run(mirrored, { ...files, 'jwks.json': before }, fakeClock({ now: NOW }));
  assert.deepEqual(early.incidents, []);
  assert.ok(early.writes.has(file));
  const active = jwksFile([w.key.entry, standing(next.entry, 'active', '2026-10-01T00:00:00Z')], '2026-10-06T02:00:00Z');
  return { file, held: { ...mirrored, ...Object.fromEntries(early.writes) }, stillPending: { ...files, 'jwks.json': before }, saysActive: { ...files, 'jwks.json': active } };
}

test('a checkpoint under a key the set still calls pending: named for 49 hours, then an incident', () => {
  const { file, held, stillPending } = underAPendingKey();
  assert.deepEqual(verifyState(stateFromFiles(held), { env: 'dev' }).view.checkpoints.map((c) => c.waiting).filter((w) => w.length), [['key']]);
  // Past the entries' window and inside the key's own: the key wait has its own window.
  for (const h of [1, 27, 48, 49]) {
    const r = run(held, stillPending, heldFor(file, h));
    assert.deepEqual(r.incidents, [], `${h} hours`);
    has(r.warnings, 'which the mirrored key set calls pending');
  }
  const r = run(held, stillPending, heldFor(file, 50));
  assert.equal(r.outcome, 'incident');
  assert.equal(r.incidents.length, 1);
  has(r.incidents, `${file} is signed under psn-dev-2026-10, which the key set still calls pending`);
  has(r.incidents, `the mirror has held the checkpoint since ${ago(50)}, longer than a key set from before a cut-over can stay served (49 hours)`);
  has(r.incidents, 'a checkpoint is signed under a key that is not in use');
});

test('the key wait ends when the set says active, however late', () => {
  const { file, held, saysActive } = underAPendingKey();
  const r = run(held, saysActive, heldFor(file, 240));
  assert.deepEqual(r.incidents, []);
  assert.ok(r.writes.has('jwks.json'));
  lacks(r.warnings, 'pending');
});

/* ------------------------------------- another segment's document at a segment's number */

test('a numbered segment served with another segment\'s document is an incident, also when the mirror already holds that segment', () => {
  const key = makeKey();
  const entries = issueEntries(2 * ENTRIES_PER_SEGMENT + 3);
  const files = { ...renderLog(entries), 'jwks.json': jwksFile([key.entry]) };
  const first = run({}, files, fakeClock({ now: NOW }));
  assert.deepEqual(first.incidents, []);
  const mirrored = Object.fromEntries(first.writes);
  assert.deepEqual(run(mirrored, files, fakeClock({ now: NOW })).incidents, []);

  const swapped = { ...files, 'ct/1.json': files['ct/0.json'] };
  const r = run(mirrored, swapped, fakeClock({ now: NOW }));
  assert.equal(r.outcome, 'incident');
  has(r.incidents, 'ct/1.json as served declares segment 0: it is not the segment its path names');
  // And on an empty mirror, as before.
  const fresh = run({}, swapped, fakeClock({ now: NOW }));
  assert.equal(fresh.outcome, 'incident');
  has(fresh.incidents, 'ct/1.json as served declares segment 0');
});

/* ------------------------------------------------------ a checkpoint that drops the tree */

test('a checkpoint without the tree after one that carried it is adopted with a note, never an incident', () => {
  const key = makeKey();
  const entries = issueEntries(6);
  const withTree = treePayload(key, entries, 3, tsAt(20));
  const base = { ...renderLog(entries), 'jwks.json': jwksFile([key.entry]) };
  const mirrored = Object.fromEntries(run({}, { ...base, 'ct/checkpoint-latest.json': checkpointArtifact(signToken(key, withTree), withTree) }, fakeClock({ now: NOW })).writes);
  const without = checkpointPayload(key, entries, 5, tsAt(40));
  const r = run(mirrored, { ...base, 'ct/checkpoint-latest.json': checkpointArtifact(signToken(key, without), without) }, fakeClock({ now: NOW }));
  assert.deepEqual(r.incidents, []);
  assert.equal(r.outcome, 'changed');
  has(r.warnings, 'carries no treeSize and rootHash, and the checkpoint before it');
  has(r.warnings, 'the tree is not committed to from this checkpoint on');

  // The other way round, a tree after none, is the specification's own history: no note.
  const older = checkpointPayload(key, entries, 3, tsAt(20));
  const from = Object.fromEntries(run({}, { ...base, 'ct/checkpoint-latest.json': checkpointArtifact(signToken(key, older), older) }, fakeClock({ now: NOW })).writes);
  const newer = treePayload(key, entries, 5, tsAt(40));
  const up = run(from, { ...base, 'ct/checkpoint-latest.json': checkpointArtifact(signToken(key, newer), newer) }, fakeClock({ now: NOW }));
  assert.deepEqual(up.incidents, []);
  lacks(up.warnings, 'carries no treeSize');
});
