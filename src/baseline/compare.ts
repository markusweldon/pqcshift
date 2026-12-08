/**
 * Baselines, diffs and migration verification. All deterministic: a migration counts as verified
 * only when a fresh scan shows the old usage gone or replaced by something appropriate for the
 * same purpose, and no new weak or quantum-vulnerable usage appeared. No model's opinion is
 * evidence here.
 */
import { readFileSync } from 'node:fs';
import { SCAN_FORMAT, type Finding, type ScanResult } from '../core/model';
import { lookup } from '../registry/algorithms';
import { paramsLabel, purposeLabel } from '../migration/advise';

export class BaselineError extends Error {}

export function loadScan(path: string): ScanResult {
  let data: unknown;
  try {
    data = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new BaselineError(`${path}: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (!data || typeof data !== 'object' || (data as ScanResult).format !== SCAN_FORMAT || !Array.isArray((data as ScanResult).findings)) {
    throw new BaselineError(`${path}: not a PQCShift scan (expected "format": "${SCAN_FORMAT}"). Create one with \`pqcshift scan --format json\` or \`pqcshift baseline create\`.`);
  }
  return data as ScanResult;
}

export interface Pair {
  before: Finding;
  after: Finding;
}

export interface Diff {
  unchanged: Pair[];
  changed: Pair[];
  resolved: Finding[];
  introduced: Finding[];
}

const live = (fs: Finding[]) => fs.filter((f) => !f.suppressed);

/** Exact fingerprint matches first; then same file, same API, within a few lines = changed in place. */
export function diff(before: ScanResult, after: ScanResult): Diff {
  const b = live(before.findings);
  const a = live(after.findings);
  const afterByFp = new Map(a.map((f) => [f.fingerprint, f]));
  const unchanged: Pair[] = [];
  const restBefore: Finding[] = [];
  const usedAfter = new Set<string>();
  for (const f of b) {
    const m = afterByFp.get(f.fingerprint);
    if (m && !usedAfter.has(m.fingerprint)) {
      unchanged.push({ before: f, after: m });
      usedAfter.add(m.fingerprint);
    } else restBefore.push(f);
  }
  const restAfter = a.filter((f) => !usedAfter.has(f.fingerprint));
  const changed: Pair[] = [];
  const resolved: Finding[] = [];
  for (const f of restBefore) {
    const candidates = restAfter
      .filter((x) => !usedAfter.has(x.fingerprint) && x.location.path === f.location.path && sameSite(f, x))
      .sort((x, y) => Math.abs(x.location.line - f.location.line) - Math.abs(y.location.line - f.location.line));
    const m = candidates[0];
    if (m && Math.abs(m.location.line - f.location.line) <= 5) {
      changed.push({ before: f, after: m });
      usedAfter.add(m.fingerprint);
    } else resolved.push(f);
  }
  // Second pass: a replacement through another library (createSign -> ml_dsa65.sign) in the same place,
  // doing the same operation or serving the same known purpose.
  const stillResolved: Finding[] = [];
  for (const f of resolved) {
    const m = restAfter
      .filter((x) => !usedAfter.has(x.fingerprint) && x.location.path === f.location.path && Math.abs(x.location.line - f.location.line) <= 5 && replaces(f, x))
      .sort((x, y) => Math.abs(x.location.line - f.location.line) - Math.abs(y.location.line - f.location.line))[0];
    if (m) {
      changed.push({ before: f, after: m });
      usedAfter.add(m.fingerprint);
    } else stillResolved.push(f);
  }
  const introduced = restAfter.filter((x) => !usedAfter.has(x.fingerprint));
  return { unchanged, changed, resolved: stillResolved, introduced };
}

/** A different API in the same place counts as a replacement when it does the same job. */
function replaces(x: Finding, y: Finding): boolean {
  // Key generation and import say little about the job, so they do not pair across libraries on their own.
  const vague = new Set(['keygen', 'key-import', 'configure', 'other']);
  if (x.operation === y.operation && !vague.has(x.operation)) return true;
  return x.purpose === y.purpose && x.purpose !== 'unknown';
}

/** Same call site if the API family matches, or both are the same kind of operation on the same purpose. */
function sameSite(x: Finding, y: Finding): boolean {
  if (x.api === y.api) return true;
  const family = (api: string) => api.split('.').slice(0, 1).join('.');
  return family(x.api) === family(y.api) && x.operation === y.operation && x.purpose === y.purpose;
}

export type Verdict = 'verified' | 'resolved' | 'open' | 'inappropriate' | 'still-vulnerable' | 'weakened';

export interface FindingVerification {
  id: string;
  fingerprint: string;
  location: string;
  before: string;
  after?: string;
  verdict: Verdict;
  reason: string;
}

export interface Verification {
  pass: boolean;
  targeted: FindingVerification[];
  regressions: { id: string; location: string; algorithm: string; reason: string }[];
  counts: { before: Record<string, number>; after: Record<string, number> };
  summary: string;
}

const NEEDS_ACTION = new Set(['replace-now', 'migrate-pqc', 'enable-hybrid', 'strengthen', 'investigate']);

function label(f: Finding): string {
  const p = paramsLabel(f.params, f.algorithm);
  return `${f.algorithm ?? f.algorithmRaw ?? 'unresolved'}${p ? ` (${p})` : ''} for ${purposeLabel(f.purpose)}`;
}

/** Is `after` an appropriate replacement for `before`, given before's purpose? */
export function judge(before: Finding, after: Finding): { verdict: Verdict; reason: string } {
  const entry = lookup(after.algorithm);
  if (after.classical === 'broken' || (after.classical === 'weak' && before.classical !== 'weak')) return { verdict: 'weakened', reason: `The replacement is classically ${after.classical}: ${after.classicalReason}` };
  if (before.purpose === 'authentication' || before.primitive === 'signature') {
    if (entry?.primitive === 'kem') return { verdict: 'inappropriate', reason: `${after.algorithm} is a key-encapsulation mechanism and cannot replace a signature. Use ML-DSA or SLH-DSA.` };
  }
  if (before.purpose === 'key-establishment') {
    if (entry?.primitive === 'signature') return { verdict: 'inappropriate', reason: `${after.algorithm} is a signature scheme and cannot replace key establishment. Use ML-KEM.` };
  }
  if (before.quantum === 'vulnerable' && after.quantum === 'vulnerable') return { verdict: 'still-vulnerable', reason: `${label(after)} is still quantum-vulnerable.` };
  if (before.quantum === 'vulnerable' && (after.quantum === 'resistant' || after.quantum === 'hybrid')) return { verdict: 'verified', reason: `Replaced by ${label(after)} (${after.quantum}).` };
  if ((before.classical === 'broken' || before.classical === 'weak') && after.classical === 'acceptable') return { verdict: 'verified', reason: `Replaced by ${label(after)}, classically acceptable.` };
  if (after.migration.action === 'retain' || after.migration.action === 'none') return { verdict: 'verified', reason: `Replaced by ${label(after)}; no further action needed.` };
  return { verdict: 'open', reason: `Changed to ${label(after)}, which still needs: ${after.migration.summary}` };
}

function countByQuantum(fs: Finding[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const f of live(fs)) out[f.quantum] = (out[f.quantum] ?? 0) + 1;
  return out;
}

/**
 * Verify a migration. `targets`: finding ids or fingerprint prefixes that were meant to be fixed;
 * when empty, every finding in the baseline that needed action is a target.
 */
export function verify(before: ScanResult, after: ScanResult, targets: string[] = []): Verification {
  const d = diff(before, after);
  const isTarget = (f: Finding) => (targets.length ? targets.some((t) => f.id === t || f.fingerprint.startsWith(t)) : NEEDS_ACTION.has(f.migration.action));
  const targeted: FindingVerification[] = [];
  const loc = (f: Finding) => `${f.location.path}:${f.location.line}`;
  for (const f of d.resolved.filter(isTarget)) targeted.push({ id: f.id, fingerprint: f.fingerprint, location: loc(f), before: label(f), verdict: 'resolved', reason: 'The usage no longer appears in the scan.' });
  for (const { before: b, after: a } of d.changed.filter((p) => isTarget(p.before))) {
    const j = judge(b, a);
    targeted.push({ id: b.id, fingerprint: b.fingerprint, location: loc(a), before: label(b), after: label(a), ...j });
  }
  for (const { before: b } of d.unchanged.filter((p) => isTarget(p.before))) targeted.push({ id: b.id, fingerprint: b.fingerprint, location: loc(b), before: label(b), verdict: 'open', reason: 'Unchanged.' });
  if (targets.length) {
    const known = new Set(targeted.map((t) => t.id));
    for (const t of targets) if (![...known].some((k) => k === t) && !targeted.some((x) => x.fingerprint.startsWith(t))) targeted.push({ id: t, fingerprint: '', location: '-', before: '-', verdict: 'open', reason: 'Not found in the baseline.' });
  }
  const regressions = d.introduced
    .filter((f) => f.scope === 'production' && (f.classical === 'broken' || f.classical === 'weak' || f.quantum === 'vulnerable'))
    .map((f) => ({ id: f.id, location: loc(f), algorithm: label(f), reason: f.classical === 'broken' || f.classical === 'weak' ? `New classically ${f.classical} usage: ${f.classicalReason}` : 'New quantum-vulnerable usage.' }));
  for (const p of d.changed) {
    if (isTarget(p.before)) continue;
    const j = judge(p.before, p.after);
    if (j.verdict === 'weakened' || j.verdict === 'inappropriate') regressions.push({ id: p.after.id, location: loc(p.after), algorithm: label(p.after), reason: j.reason });
  }
  const bad = targeted.filter((t) => t.verdict !== 'verified' && t.verdict !== 'resolved');
  const pass = bad.length === 0 && regressions.length === 0;
  const ok = targeted.length - bad.length;
  const summary = pass
    ? `${ok} of ${targeted.length} targeted finding${targeted.length === 1 ? '' : 's'} resolved or appropriately replaced; no regressions.`
    : `${ok} of ${targeted.length} targeted finding${targeted.length === 1 ? '' : 's'} resolved or appropriately replaced; ${bad.length} open or rejected; ${regressions.length} regression${regressions.length === 1 ? '' : 's'}.`;
  return { pass, targeted, regressions, counts: { before: countByQuantum(before.findings), after: countByQuantum(after.findings) }, summary };
}
