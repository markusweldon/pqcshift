/**
 * Scans a directory: walk, detect, classify, evaluate policies, summarize. Reads files only; never
 * executes, imports or installs anything from the target, and makes no network requests.
 */
import { readFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { SCAN_FORMAT, type LibraryAsset, type Observation, type ScanContext, type ScanResult } from './model';
import { buildFindings, LIMITATIONS, summarize, type SuppressionRule } from './findings';
import { VERSION } from './version';
import { DETECTORS, detect } from '../detectors/index';
import { detectManifest } from '../detectors/manifest/manifest';
import { DEFAULT_WALK, scopeOf, walk, type WalkOptions } from '../discovery/walk';
import type { TestCodePolicy } from '../policy/engine';
import type { PolicyPack } from '../policy/types';

export interface ScanOptions {
  packs: PolicyPack[];
  asOf?: string;
  testCode?: TestCodePolicy;
  suppressions?: SuppressionRule[];
  context?: ScanContext;
  walk?: Partial<WalkOptions>;
  /** Clock for tests. */
  now?: () => Date;
}

export interface ScanOutcome {
  result: ScanResult;
  expiredSuppressions: SuppressionRule[];
}

export function today(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10);
}

export function scan(target: string, opts: ScanOptions): ScanOutcome {
  const now = opts.now ?? (() => new Date());
  const started = now();
  const t0 = performance.now();
  const root = resolve(target);
  const w = walk(root, { ...DEFAULT_WALK, ...opts.walk });
  const observations: Observation[] = [];
  const libraries: LibraryAsset[] = [];
  const parseErrors: { path: string; message: string }[] = [];
  const filesByLanguage: Record<string, number> = {};
  for (const f of w.files) {
    let source: string;
    try {
      source = readFileSync(f.absPath, 'utf8');
    } catch (e) {
      w.skipped.push({ path: f.path, reason: `unreadable (${(e as NodeJS.ErrnoException).code ?? 'error'})` });
      continue;
    }
    filesByLanguage[f.language] = (filesByLanguage[f.language] ?? 0) + 1;
    if (f.language === 'manifest') {
      libraries.push(...detectManifest(f.path, source));
      continue;
    }
    const out = detect({ path: f.path, source }, f.language);
    if (out.parseError) parseErrors.push({ path: f.path, message: out.parseError });
    observations.push(...out.observations);
  }
  const asOf = opts.asOf ?? today(started);
  const built = buildFindings(observations, { packs: opts.packs, asOf, testCode: opts.testCode ?? 'note', suppressions: opts.suppressions ?? [], scopeOf });
  const result: ScanResult = {
    format: SCAN_FORMAT,
    tool: { name: 'pqcshift', version: VERSION },
    target: basename(root),
    startedAt: started.toISOString(),
    durationMs: Math.round(performance.now() - t0),
    asOf,
    policies: opts.packs.map((p) => ({ id: p.id, version: p.version })),
    context: opts.context ?? {},
    findings: built.findings,
    libraries,
    coverage: {
      filesScanned: w.files.length,
      filesByLanguage,
      unsupported: w.unsupported,
      skipped: w.skipped,
      parseErrors,
      detectors: DETECTORS,
      limitations: LIMITATIONS,
    },
    summary: summarize(built.findings),
  };
  return { result, expiredSuppressions: built.expiredSuppressions };
}
