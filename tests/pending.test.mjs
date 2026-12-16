// The key set since jwks.v1 1.2.0 and 1.3.0: a `pending` key, published ahead of its cut-over and
// entitled to sign at no instant, and a compromised key that names its incident lists
// (`psn:incidents`). Neither is an incident; what no honest history makes still is.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import { evaluate } from '../tools/lib/evaluate.mjs';
import { compareKeySets } from '../tools/lib/keys.mjs';
import { jwksProblems, piiProblems } from '../tools/lib/schema.mjs';
import { KEY_STATUSES } from '../tools/lib/spec.mjs';
import { stateFromFiles } from '../tools/lib/state.mjs';
import { checkpointName } from '../tools/lib/verify-state.mjs';
import { HERE, checkpointArtifact, checkpointPayload, issueEntries, jwksFile, makeKey, renderLog, servedFrom, signToken, tsAt, world } from './helpers.mjs';

const a = makeKey('psn-dev-2026-1');
const b = makeKey('psn-dev-2026-2');
const set = (...keys) => ({ schemaVersion: 1, keys: keys.map((k) => structuredClone(k)) });
const standing = (k, status, notBefore, notAfter = null) => ({ ...k, 'psn:status': status, 'psn:validityWindow': { notBefore, notAfter } });
const START = '2026-11-01T00:00:00Z'; // the start b is published with while it is pending
const A_START = a.entry['psn:validityWindow'].notBefore;
const pendingB = standing(b.entry, 'pending', START);
const retiredA = standing(a.entry, 'retired', A_START, '2026-11-01T09:13:00Z');
const compromisedA = (...lists) => ({ ...standing(a.entry, 'compromised', A_START, '2026-10-05T00:00:00Z'), ...(lists.length ? { 'psn:incidents': lists } : {}) });

const has = (list, fragment) => assert.ok(list.some((p) => p.includes(fragment)), `expected "${fragment}" in ${JSON.stringify(list)}`);
const lacks = (list, fragment) => assert.ok(!list.some((p) => p.includes(fragment)), `expected no "${fragment}" in ${JSON.stringify(list)}`);
const run = (mirrored, served) => evaluate(stateFromFiles(mirrored), servedFrom(served), { env: 'dev' });

/* ------------------------------------------------------------------- the contract */

test("the specification's own key sets pass: a pending key a week before its cut-over, and a compromised key that names its incident list", () => {
  for (const name of ['jwks.v1.pending.example.json', 'jwks.v1.compromised.example.json']) {
    const doc = JSON.parse(readFileSync(join(HERE, 'fixtures', 'spec-jwks', name), 'utf8'));
    assert.deepEqual(jwksProblems(doc, 'jwks.json', 'prod'), [], name);
    assert.deepEqual(piiProblems(doc, 'jwks.json'), [], name);
  }
});

test('key status: pending is a status, and any other spelling of it is not', () => {
  assert.deepEqual(KEY_STATUSES, ['active', 'retired', 'compromised', 'pending']);
  assert.deepEqual(jwksProblems(set(a.entry, pendingB), 'jwks.json', 'dev'), []);
  for (const status of ['Pending', 'PENDING', 'scheduled', 'next', '']) {
    has(jwksProblems(set(standing(b.entry, status, START)), 'jwks.json', 'dev'), '`psn:status` is not active, retired, compromised or pending');
  }
});

test('psn:incidents: on a compromised key only, at least one /ct/incident-{date}.json path, each once, and never quoted', () => {
  const list = '/ct/incident-2026-10-06.json';
  assert.deepEqual(jwksProblems(set(compromisedA(list)), 'jwks.json', 'dev'), []);
  assert.deepEqual(jwksProblems(set(compromisedA(list, '/ct/incident-2026-10-09.json')), 'jwks.json', 'dev'), []);
  assert.deepEqual(jwksProblems(set(compromisedA()), 'jwks.json', 'dev'), []); // absent until its first list is published
  assert.deepEqual(piiProblems(set(compromisedA(list)), 'jwks.json'), []);
  for (const key of [{ ...a.entry, 'psn:incidents': [list] }, { ...pendingB, 'psn:incidents': [list] }, { ...retiredA, 'psn:incidents': [list] }]) {
    has(jwksProblems(set(key), 'jwks.json', 'dev'), 'carries `psn:incidents`, which only a compromised key carries');
  }
  const withLists = (value) => jwksProblems(set({ ...compromisedA(), 'psn:incidents': value }), 'jwks.json', 'dev');
  has(withLists([]), '`psn:incidents` is not a list of at least one path');
  has(withLists(list), '`psn:incidents` is not a list of at least one path');
  has(withLists([list, list]), '`psn:incidents` names a list twice');
  for (const bad of ['/ct/incident-2026-10-6.json', '/ct/../incident-2026-10-06.json', 'https://example.org/ct/incident-2026-10-06.json', '/ct/incident-2026-10-06.json?x=jane', 5, null]) {
    const problems = withLists([list, bad]);
    has(problems, '`psn:incidents` holds something that is not a /ct/incident-{date}.json path');
    lacks(problems, 'example.org');
    lacks(problems, 'jane');
  }
  // Any other member a key might carry is still refused, and still not quoted.
  const other = jwksProblems(set({ ...a.entry, 'psn:note': 'x' }), 'jwks.json', 'dev');
  has(other, 'carries a member, which a published key does not carry');
});

/* ------------------------------------------------------- how a key set may change */

test('a pending key appears beside the active one: an advance, flagged as a new key', () => {
  const r = compareKeySets(set(a.entry), set(a.entry, pendingB));
  assert.equal(r.verdict, 'advance');
  has(r.notices, 'a new key appears, psn-dev-2026-2');
  assert.equal(compareKeySets(set(a.entry, pendingB), set(a.entry, pendingB)).verdict, 'same');
});

test('the cut-over: pending becomes active with its start the same or later, never earlier', () => {
  const before = set(a.entry, pendingB);
  const onTime = compareKeySets(before, set(retiredA, standing(b.entry, 'active', START)));
  assert.equal(onTime.verdict, 'advance');
  has(onTime.notices, 'the standing of psn-dev-2026-2 moved forward (now active)');
  assert.equal(compareKeySets(before, set(retiredA, standing(b.entry, 'active', '2026-11-01T09:13:00Z'))).verdict, 'advance');
  const early = compareKeySets(before, set(retiredA, standing(b.entry, 'active', '2026-10-31T23:59:59Z')));
  assert.equal(early.verdict, 'incident');
  has(early.problems, 'the validity window of psn-dev-2026-2 now opens at a different time');
  has(early.problems, "a pending key's moves only later");
});

test("a postponed cut-over: a pending key's start moves later while it waits; the earlier start is an older copy of the set", () => {
  const postponed = set(a.entry, standing(b.entry, 'pending', '2026-11-08T00:00:00Z'));
  assert.equal(compareKeySets(set(a.entry, pendingB), postponed).verdict, 'advance');
  const back = compareKeySets(postponed, set(a.entry, pendingB));
  assert.equal(back.verdict, 'stale');
  assert.deepEqual(back.backwards, ['psn-dev-2026-2']);
});

test('a copy of the set from before the cut-over, served late, is a stale read and not an incident', () => {
  const after = set(retiredA, standing(b.entry, 'active', '2026-11-01T09:13:00Z'));
  const stale = compareKeySets(after, set(a.entry, pendingB));
  assert.equal(stale.verdict, 'stale');
  assert.deepEqual(stale.backwards, ['psn-dev-2026-1', 'psn-dev-2026-2']);
  assert.equal(compareKeySets(set(standing(b.entry, 'active', START)), set(pendingB)).verdict, 'stale');
});

test('a key in use never becomes pending again: with a later start it is an incident', () => {
  const r = compareKeySets(set(a.entry), set(standing(a.entry, 'pending', '2026-12-01T00:00:00Z')));
  assert.equal(r.verdict, 'incident');
  has(r.problems, 'the validity window of psn-dev-2026-1 now opens at a different time');
  // With the same start it reads as an older copy, which lib/evaluate.mjs lets pass only while a cache can explain it.
  assert.equal(compareKeySets(set(a.entry), set(standing(a.entry, 'pending', A_START))).verdict, 'stale');
});

test('the start of a key in use is fixed as before: later or earlier, it is an incident', () => {
  for (const start of ['2020-01-01T00:00:00Z', '2026-09-15T00:00:00Z']) {
    assert.equal(compareKeySets(set(a.entry), set(standing(a.entry, 'active', start))).verdict, 'incident', start);
    assert.equal(compareKeySets(set(retiredA), set(standing(a.entry, 'retired', start, '2026-11-01T09:13:00Z'))).verdict, 'incident', start);
  }
});

test('a mirror that missed the cut-over: a pending key found retired, its start later, is still an advance', () => {
  const r = compareKeySets(set(pendingB), set(standing(b.entry, 'retired', '2026-11-01T09:13:00Z', '2026-12-01T00:00:00Z')));
  assert.equal(r.verdict, 'advance');
  assert.equal(compareKeySets(set(pendingB), set(standing(b.entry, 'retired', '2026-10-01T00:00:00Z', '2026-12-01T00:00:00Z'))).verdict, 'incident');
});

test("a compromised key's incident lists only grow: one more is an advance, one fewer is an older copy", () => {
  const first = '/ct/incident-2026-10-06.json';
  const second = '/ct/incident-2026-10-09.json';
  assert.equal(compareKeySets(set(compromisedA()), set(compromisedA(first))).verdict, 'advance');
  assert.equal(compareKeySets(set(compromisedA(first)), set(compromisedA(first, second))).verdict, 'advance');
  assert.equal(compareKeySets(set(compromisedA(first)), set(compromisedA(first))).verdict, 'same');
  const fewer = compareKeySets(set(compromisedA(first, second)), set(compromisedA(first)));
  assert.equal(fewer.verdict, 'stale');
  assert.deepEqual(fewer.backwards, ['psn-dev-2026-1']);
  const swapped = compareKeySets(set(compromisedA(first)), set(compromisedA(second)));
  assert.equal(swapped.verdict, 'advance');
  has(swapped.notices, 'changed in a way that is neither forward nor back');
  // A key found compromised with its first list, straight from active.
  assert.equal(compareKeySets(set(a.entry), set(compromisedA(first))).verdict, 'advance');
});

/* ------------------------------------------------------------------ the whole run */

test('end to end: a pending key in the served set is mirrored and is no incident (the dev incidents of 2026-11-04 and 2026-12-04)', () => {
  const w = world();
  const first = run({}, w.files);
  assert.deepEqual(first.incidents, []);
  const mirrored = Object.fromEntries(first.writes);
  const next = makeKey('psn-dev-2026-10', '2026-10-08T00:00:00Z');
  const waiting = standing(next.entry, 'pending', '2026-10-08T00:00:00Z');
  const r = run(mirrored, { ...w.files, 'jwks.json': jwksFile([w.key.entry, waiting], '2026-10-06T01:00:00Z') });
  assert.deepEqual(r.incidents, []);
  assert.equal(r.outcome, 'changed');
  assert.ok(r.writes.has('jwks.json'));
  has(r.notices, 'a new key appears, psn-dev-2026-10');

  // The cut-over, a few hours late: the old key retired, the new one active from that instant,
  // and the first checkpoint signed under it.
  const held = { ...mirrored, ...Object.fromEntries(r.writes) };
  const cut = '2026-10-08T09:13:00Z';
  const keys = [standing(w.key.entry, 'retired', w.key.entry['psn:validityWindow'].notBefore, cut), standing(next.entry, 'active', cut)];
  const entries = issueEntries(6);
  const payload = checkpointPayload(next, entries, 5, '2026-10-08T10:00:00Z');
  const served = { ...renderLog(entries), 'ct/checkpoint-latest.json': checkpointArtifact(signToken(next, payload), payload), 'jwks.json': jwksFile(keys, '2026-10-08T09:14:00Z') };
  const after = run(held, served);
  assert.deepEqual(after.incidents, []);
  assert.ok(after.writes.has(`checkpoints/${checkpointName(payload.asOf, 5)}.jws`));
  lacks(after.warnings, 'pending');
});

test('end to end: a checkpoint signed under a key the set still calls pending is kept, and named until the set says active', () => {
  const w = world();
  const next = makeKey('psn-dev-2026-10', '2026-10-01T00:00:00Z');
  const waiting = standing(next.entry, 'pending', '2026-10-01T00:00:00Z');
  const mirrored = Object.fromEntries(run({}, { ...w.files, 'jwks.json': jwksFile([w.key.entry, waiting]) }).writes);
  const entries = issueEntries(6);
  const payload = checkpointPayload(next, entries, 5, tsAt(40));
  const files = { ...renderLog(entries), 'ct/checkpoint-latest.json': checkpointArtifact(signToken(next, payload), payload) };
  const early = run(mirrored, { ...files, 'jwks.json': jwksFile([w.key.entry, waiting]) });
  assert.deepEqual(early.incidents, []);
  assert.ok(early.writes.has(`checkpoints/${checkpointName(payload.asOf, 5)}.jws`));
  has(early.warnings, 'signed under psn-dev-2026-10, which the mirrored key set calls pending');

  const held = { ...mirrored, ...Object.fromEntries(early.writes) };
  const active = standing(next.entry, 'active', '2026-10-01T00:00:00Z');
  const later = run(held, { ...files, 'jwks.json': jwksFile([w.key.entry, active], '2026-10-06T02:00:00Z') });
  assert.deepEqual(later.incidents, []);
  lacks(later.warnings, 'pending');

  // A signature that does not verify under the pending key is an incident as under any key.
  const forged = signToken(makeKey('psn-dev-2026-10'), payload);
  const bad = run(mirrored, { ...files, 'ct/checkpoint-latest.json': checkpointArtifact(forged, payload), 'jwks.json': jwksFile([w.key.entry, waiting]) });
  assert.equal(bad.outcome, 'incident');
  has(bad.incidents, 'the signature does not verify under psn-dev-2026-10');
});

/* ------------------------------------------------- the review of 2026-12-16 */

test('an end that moves: earlier is a step forward, later is an older copy of the set, never an advance', () => {
  const exposed = { ...standing(a.entry, 'compromised', A_START, '2026-10-20T00:00:00Z'), 'psn:incidents': ['/ct/incident-2026-11-05.json'] };
  // A retired key found compromised, its window closed where the exposure began.
  assert.equal(compareKeySets(set(retiredA), set(exposed)).verdict, 'advance');
  const back = compareKeySets(set(exposed), set(retiredA));
  assert.equal(back.verdict, 'stale');
  assert.deepEqual(back.backwards, ['psn-dev-2026-1']);
  // The same older copy when the newer set also holds a new key: still a stale read, not an incident.
  const withNext = compareKeySets(set(exposed, pendingB), set(retiredA));
  assert.equal(withNext.verdict, 'stale');
  assert.deepEqual(withNext.gone, ['psn-dev-2026-2']);
  // The end alone: earlier is forward, later is back.
  assert.equal(compareKeySets(set(retiredA), set(standing(a.entry, 'retired', A_START, '2026-10-25T00:00:00Z'))).verdict, 'advance');
  assert.equal(compareKeySets(set(retiredA), set(standing(a.entry, 'retired', A_START, '2026-12-01T00:00:00Z'))).verdict, 'stale');
  // A compromise that would also move the end later is neither: a notice, as before.
  const odd = compareKeySets(set(retiredA), set(standing(a.entry, 'compromised', A_START, '2026-12-01T00:00:00Z')));
  has(odd.notices, 'changed in a way that is neither forward nor back');
  // And a compromised key read as retired again with an earlier end: back in standing, forward in its end.
  const undone = compareKeySets(set(exposed), set(standing(a.entry, 'retired', A_START, '2026-10-01T00:00:00Z')));
  has(undone.notices, 'changed in a way that is neither forward nor back');
});

test('a key published withdrawn, its window closing as it opens, may have its end corrected later: a notice, not a step back', () => {
  const withdrawn = standing(a.entry, 'retired', A_START, A_START);
  const fixed = compareKeySets(set(withdrawn), set(retiredA));
  assert.equal(fixed.verdict, 'advance');
  has(fixed.notices, 'changed in a way that is neither forward nor back');
});

test('the standing members come together, a production key states both, and a retired or compromised key states its end', () => {
  const { 'psn:validityWindow': _w, ...statusOnly } = a.entry;
  has(jwksProblems(set(statusOnly), 'jwks.json', 'dev'), 'carries `psn:status` without `psn:validityWindow`');
  const { 'psn:status': _s, ...windowOnly } = a.entry;
  has(jwksProblems(set(windowOnly), 'jwks.json', 'dev'), 'carries `psn:validityWindow` without `psn:status`');
  const { 'psn:status': _s2, 'psn:validityWindow': _w2, ...bare } = a.entry;
  assert.deepEqual(jwksProblems(set(bare), 'jwks.json', 'dev'), []); // a sample plane's key states neither
  has(jwksProblems(set({ ...bare, kid: 'psn-prod-2026-1' }), 'jwks.json', 'prod'), 'a production key states its `psn:status` and its `psn:validityWindow`');
  assert.deepEqual(jwksProblems(set({ ...a.entry, kid: 'psn-prod-2026-1' }), 'jwks.json', 'prod'), []);
  has(jwksProblems(set(standing(a.entry, 'retired', A_START, null)), 'jwks.json', 'dev'), 'a retired key states where its window ends');
  has(jwksProblems(set({ ...a.entry, 'psn:status': 'compromised', 'psn:validityWindow': { notBefore: A_START } }), 'jwks.json', 'dev'), 'a compromised key states where its window ends');
  assert.deepEqual(jwksProblems(set(retiredA, pendingB), 'jwks.json', 'dev'), []);
});
