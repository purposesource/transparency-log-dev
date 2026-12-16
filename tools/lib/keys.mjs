// The key set only grows (plan correction 5; FS08-102 and CERT-022: historical keys stay for
// ever). A kid never disappears, a kid's key material never changes, a key's window never
// opens at a different time (a changed notBefore would backdate the key), and a new kid is
// flagged. A key's STANDING (psn:status, psn:validityWindow.notAfter) may move forward (pending
// to active to retired to compromised, a window that closes or ends earlier, a compromised key
// that names one more incident list); that is a key-set change and is committed. The same
// moves read backwards (an end that reopens or moves later, a list that is gone) are an older
// copy of the set.
//
// A PENDING KEY (jwks.v1 1.2.0) is published ahead of its cut-over and signs at no instant. Its
// notBefore is the earliest instant it may come into use, so while the key is pending that
// instant may move LATER: a postponed cut-over, and the cut-over itself, where notBefore becomes
// the instant the key came into use. It never moves earlier, an active key never becomes
// pending again, and once a key is in use its notBefore is fixed as before.
//
// A served key set that is an OLDER version of the mirrored one (a kid missing, or a
// standing that moved backwards, and nothing newer) may be a stale cache read: /jwks.json is
// cached for an hour and, while the origin errs, for up to a day (stale-if-error=86400). The
// verdict here is 'stale'; lib/evaluate.mjs decides whether a cache can still explain it (it
// cannot when the served set was generated later than the mirrored one, or when the mirror
// committed the newer set longer ago than any cache keeps a copy). A set that is neither
// older nor newer, or that changes key material or a notBefore, is an incident.
//
// THIS IS NOT THE OUT-OF-BAND KEY CHANNEL. This repository copies the key set the edge
// serves; anyone who could substitute both the edge's checkpoint and its key set would pass
// the signature check here. The out-of-band copy is the key set committed with signed
// commits to the public specification repository (CERT-021, FS08-102).

import { KEY_INCIDENTS, KEY_MATERIAL, KEY_STANDING_ORDER } from './spec.mjs';
import { instantMs } from './schema.mjs';

const byKid = (doc) => new Map((doc?.keys ?? []).map((k) => [k.kid, k]));

function standingOf(key) {
  const w = key['psn:validityWindow'] ?? null;
  return {
    status: Object.hasOwn(key, 'psn:status') ? key['psn:status'] : null,
    notBefore: w?.notBefore ?? null,
    notAfter: w && Object.hasOwn(w, 'notAfter') ? w.notAfter : null,
    incidents: Array.isArray(key[KEY_INCIDENTS]) ? key[KEY_INCIDENTS] : [],
  };
}

/** 'same', 'later', 'earlier', 'backdated' (notBefore changed) or 'changed' (moved in a way that is neither forward nor back). */
function compareStanding(a, b) {
  const sa = standingOf(a);
  const sb = standingOf(b);
  const same = (x, y) => x === y || (x !== null && y !== null && instantMs(x) === instantMs(y));
  // A compromised key's incident lists: a list is final once published, so the paths only grow.
  const within = (x, y) => x.every((p) => y.includes(p));
  const sameLists = sa.incidents.length === sb.incidents.length && within(sa.incidents, sb.incidents);
  const named = sb.incidents.length > sa.incidents.length && within(sa.incidents, sb.incidents);
  const unnamed = sa.incidents.length > sb.incidents.length && within(sb.incidents, sa.incidents);
  if (sa.status === sb.status && same(sa.notBefore, sb.notBefore) && same(sa.notAfter, sb.notAfter) && sameLists) return 'same';
  const ra = KEY_STANDING_ORDER.indexOf(sa.status);
  const rb = KEY_STANDING_ORDER.indexOf(sb.status);
  // The window's start: fixed once a key is in use. Where either copy calls the key pending it
  // may differ, and then it must have moved the way the standing did: later with a step
  // forward (or while the key waits), earlier only in an older copy of the set.
  let start = 0;
  if (!same(sa.notBefore, sb.notBefore)) {
    const waiting = sa.status === 'pending' || sb.status === 'pending';
    if (!waiting || sa.notBefore === null || sb.notBefore === null) return 'backdated';
    start = instantMs(sb.notBefore) > instantMs(sa.notBefore) ? 1 : -1;
    if ((start < 0 && rb > ra) || (start > 0 && rb < ra)) return 'backdated';
  }
  const closes = sa.notAfter === null && sb.notAfter !== null;
  const opens = sa.notAfter !== null && sb.notAfter === null;
  const moved = sa.notAfter !== null && sb.notAfter !== null && !same(sa.notAfter, sb.notAfter);
  // An end that moves. Earlier is a step forward: a compromise closes the window where the
  // exposure began, which may be before the key was retired. Later is only ever an older copy
  // of the set, with one exception: a key published WITHDRAWN (its window closing no later than
  // it opens, the platform's form for a stored end it cannot publish) has its end corrected
  // later honestly, and that stays a notice.
  const withdrawn = sa.notAfter !== null && sa.notBefore !== null && instantMs(sa.notAfter) <= instantMs(sa.notBefore);
  const sooner = moved && instantMs(sb.notAfter) < instantMs(sa.notAfter);
  const longer = moved && !sooner && !withdrawn;
  const corrected = moved && !sooner && withdrawn;
  const relisted = !sameLists && !named && !unnamed;
  if (rb >= ra && !opens && !longer && !corrected && !unnamed && !relisted && start >= 0 && (rb > ra || closes || sooner || named || start > 0)) return 'later';
  if (rb <= ra && !closes && !sooner && !corrected && !named && !relisted && start <= 0 && (rb < ra || opens || longer || unnamed || start < 0)) return 'earlier';
  return 'changed';
}

/**
 * How the served key set relates to the mirrored one:
 *   { verdict: 'new' | 'same' | 'advance' | 'stale' | 'incident', problems, notices, gone, backwards }
 * `gone` and `backwards` name the kids that make a 'stale' set older (missing, or standing moved back).
 */
export function compareKeySets(mirroredDoc, servedDoc) {
  if (!mirroredDoc) {
    return { verdict: 'new', problems: [], notices: [...byKid(servedDoc).keys()].map((kid) => `the key set carries ${kid} (first copy)`) };
  }
  const before = byKid(mirroredDoc);
  const after = byKid(servedDoc);
  const problems = [];
  const notices = [];
  const gone = [];
  const backwards = [];
  let older = 0;
  let newer = 0;
  for (const [kid, key] of before) {
    const now = after.get(kid);
    if (!now) {
      older++;
      gone.push(kid);
      continue;
    }
    const changed = KEY_MATERIAL.filter((m) => key[m] !== now[m]);
    if (changed.length) {
      problems.push(`jwks.json: the key material of ${kid} changed (${changed.join(', ')}); a key's material never changes`);
      continue;
    }
    const standing = compareStanding(key, now);
    if (standing === 'backdated') {
      problems.push(`jwks.json: the validity window of ${kid} now opens at a different time (psn:validityWindow.notBefore changed); a key's notBefore never changes once the key is in use, a pending key's moves only later, and an earlier one would backdate the key`);
    } else if (standing === 'later') {
      newer++;
      notices.push(`jwks.json: the standing of ${kid} moved forward (now ${now['psn:status'] ?? 'no status'})`);
    } else if (standing === 'earlier') {
      older++;
      backwards.push(kid);
    } else if (standing === 'changed') {
      newer++;
      notices.push(`jwks.json: the standing of ${kid} changed in a way that is neither forward nor back (check its window)`);
    }
  }
  for (const kid of after.keys()) {
    if (!before.has(kid)) {
      newer++;
      notices.push(`jwks.json: a new key appears, ${kid}`);
    }
  }
  if (problems.length) return { verdict: 'incident', problems, notices, gone, backwards };
  if (older && newer) {
    return {
      verdict: 'incident',
      problems: [
        gone.length
          ? `jwks.json: ${gone.join(', ')} disappeared from a key set that also changed otherwise; a kid never leaves the key set`
          : 'jwks.json: a key standing moved backwards in a key set that also changed otherwise',
      ],
      notices,
      gone,
      backwards,
    };
  }
  if (older) return { verdict: 'stale', problems: [], notices: [], gone, backwards };
  if (newer) return { verdict: 'advance', problems: [], notices, gone, backwards };
  return { verdict: 'same', problems: [], notices: [], gone, backwards };
}
