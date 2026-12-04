/**
 * Scan source text held in memory: the same detectors, classifier, migration advice and policies as a
 * directory scan, without the file system. Browser-safe; the website's live demo uses it.
 */
import type { Finding, Language, Summary } from './model';
import { buildFindings, summarize } from './findings';
import { detect, languageOf } from '../detectors/code';
import { scopeOf } from '../discovery/scope';
import { BUILTIN_PACKS, DEFAULT_PACKS } from '../policy/packs';

export interface SnippetFile {
  path: string;
  source: string;
}

export interface SnippetResult {
  findings: Finding[];
  summary: Summary;
  parseErrors: string[];
  unsupported: string[];
}

export function scanSnippets(files: SnippetFile[], opts: { asOf: string; policies?: string[] }): SnippetResult {
  const packs = (opts.policies ?? DEFAULT_PACKS).map((id) => {
    const p = BUILTIN_PACKS[id];
    if (!p) throw new Error(`Unknown policy pack "${id}".`);
    return p;
  });
  const observations = [];
  const parseErrors: string[] = [];
  const unsupported: string[] = [];
  for (const f of files) {
    const language: Language | undefined = languageOf(f.path);
    if (!language) {
      unsupported.push(f.path);
      continue;
    }
    const out = detect({ path: f.path, source: f.source }, language);
    observations.push(...out.observations);
    if (out.parseError) parseErrors.push(`${f.path}: ${out.parseError}`);
  }
  const { findings } = buildFindings(observations, { packs, asOf: opts.asOf, testCode: 'note', suppressions: [], scopeOf });
  return { findings, summary: summarize(findings), parseErrors, unsupported };
}
