import {createHash} from 'node:crypto';

const fields = ['v', 'source', 'report', 'seq', 'project', 'checks', 'skipped', 'skipped_unknown', 'saved_ms', 'overhead_ms', 'largest_saved_ms', 'longest_unchanged_s', 'inputs_checked'];
const timedFields = [...fields, 'baseline_ms'];
const workFields = [...timedFields, 'work_ms'];

export function projectFor(repository) {
  return createHash('sha256').update(`stoop metrics project v1\ngithub.com/${repository.toLowerCase()}`).digest('hex');
}

export function validateBody(body, repository) {
  if (Buffer.byteLength(body) > 1024) return false;
  let r;
  try { r = JSON.parse(body); } catch { return false; }
  if (!r || typeof r !== 'object' || Array.isArray(r)) return false;
  const timed = Object.hasOwn(r, 'baseline_ms');
  const work = Object.hasOwn(r, 'work_ms');
  const expected = work ? workFields : timed ? timedFields : fields;
  const keys = Object.keys(r);
  if (keys.length !== expected.length || keys.some((key, i) => key !== expected[i]) || JSON.stringify(r) !== body) return false;
  const bounded = (key, min, max) => Number.isSafeInteger(r[key]) && r[key] >= min && r[key] <= max;
  return r.v === 1 && ['github-actions', 'developer'].includes(r.source) && /^[0-9a-f]{32}$/.test(r.report) &&
    /^[0-9a-f]{64}$/.test(r.project) && (!repository || r.project === projectFor(repository)) &&
    bounded('seq', 1, 1000000) && (r.source !== 'developer' || r.seq === 1) &&
    bounded('checks', 1, 1000000) && bounded('skipped', 0, r.checks) &&
    bounded('skipped_unknown', 0, r.skipped) && bounded('saved_ms', 0, 604800000) &&
    bounded('overhead_ms', 0, 604800000) && bounded('largest_saved_ms', 0, Math.min(432000000, r.saved_ms)) &&
    bounded('longest_unchanged_s', 0, 31536000) && bounded('inputs_checked', 0, 10000000000) &&
    (r.saved_ms === 0 || r.skipped > r.skipped_unknown) &&
    (!timed || (r.source === 'github-actions' && r.skipped_unknown === 0 && bounded('baseline_ms', r.saved_ms, 1209600000))) &&
    (!work || (timed && bounded('work_ms', 0, r.baseline_ms) &&
      r.baseline_ms - r.work_ms >= r.saved_ms && (r.skipped !== 0 || r.work_ms === r.baseline_ms)));
}

// Scan each job once. A bad companion loses timing, never the original counters.
export function extractMetrics(log, repository) {
  let base, companion;
  for (const match of log.matchAll(/(?:^|\n)(?:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z[ \t]*)?stoop: metrics-v1( |-timed)([^\n]*)/g)) {
    const text = match[2].replace(/\r$/, '');
    if (match[1] === ' ') {
      if (base !== undefined) return null;
      base = text;
    } else {
      companion = companion === undefined && text.startsWith(' ') ? text.slice(1) : null;
    }
  }
  if (!base || !validateBody(base, repository)) return null;
  if (companion && validateBody(companion, repository)) {
    const {baseline_ms, work_ms, ...original} = JSON.parse(companion);
    if (baseline_ms !== undefined && work_ms !== undefined && JSON.stringify(original) === base) {
      return {base, timed: companion};
    }
  }
  return {base, timed: null};
}
