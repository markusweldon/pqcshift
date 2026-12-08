/**
 * Terminal output. Colour follows the brand: red for broken or quantum-vulnerable, amber for
 * things a person must decide, lime for post-quantum and verified, blue for facts PQCShift
 * established deterministically. Respects NO_COLOR and FORCE_COLOR; plain when piped.
 */
import type { Finding, MigrationAction, ScanResult } from '../core/model';
import type { Diff, Verification } from '../baseline/compare';
import { worst } from '../policy/engine';
import { paramsLabel, purposeLabel } from '../migration/advise';

export interface Paint {
  red(s: string): string;
  amber(s: string): string;
  lime(s: string): string;
  blue(s: string): string;
  dim(s: string): string;
  bold(s: string): string;
}

const wrap = (open: string, close: string) => (s: string) => `\x1b[${open}m${s}\x1b[${close}m`;
export const COLOR: Paint = {
  red: wrap('38;2;255;123;114', '39'),
  amber: wrap('38;2;255;190;92', '39'),
  lime: wrap('38;2;198;244;50', '39'),
  blue: wrap('38;2;125;178;255', '39'),
  dim: wrap('2', '22'),
  bold: wrap('1', '22'),
};
const id = (s: string) => s;
export const PLAIN: Paint = { red: id, amber: id, lime: id, blue: id, dim: id, bold: id };

export function useColor(stream: { isTTY?: boolean }, env: NodeJS.ProcessEnv): boolean {
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== '0') return true;
  return !!stream.isTTY && env.TERM !== 'dumb';
}

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

export const SECTIONS: { action: MigrationAction; title: string }[] = [
  { action: 'replace-now', title: 'Fix now: broken or weak today' },
  { action: 'migrate-pqc', title: 'Migrate to post-quantum' },
  { action: 'enable-hybrid', title: 'Enable hybrid key exchange' },
  { action: 'strengthen', title: 'Strengthen parameters' },
  { action: 'investigate', title: 'Investigate: decided at runtime or purpose unknown' },
];

export function what(f: Finding): string {
  const p = paramsLabel(f.params, f.algorithm);
  return `${f.algorithm ?? 'unresolved'}${p ? ` (${p})` : ''} · ${purposeLabel(f.purpose)}`;
}

function statusTag(f: Finding, c: Paint): string {
  if (f.classical === 'broken') return c.red('broken');
  if (f.quantum === 'vulnerable') return c.red('quantum-vulnerable');
  if (f.classical === 'weak') return c.amber('weak');
  if (f.quantum === 'resistant' || f.quantum === 'hybrid') return c.lime(f.quantum === 'hybrid' ? 'hybrid PQ' : 'post-quantum');
  if (f.quantum === 'unknown') return c.amber('unresolved');
  if (f.migration.action === 'retain' || f.migration.action === 'none') return c.lime('adequate');
  return c.blue(f.quantum);
}

function levelTag(f: Finding, c: Paint): string {
  const l = worst(f.policy);
  return l === 'error' ? c.red('error') : l === 'warning' ? c.amber('warning') : l === 'note' ? c.blue('note') : c.dim('pass');
}

export function header(r: ScanResult, c: Paint): string[] {
  const files = r.coverage.filesScanned;
  return [
    `${c.lime('◆')} ${c.bold('PQCShift')} ${c.dim(r.tool.version)}  ${r.target}  ${c.dim(`${plural(files, 'file')} · ${r.durationMs} ms · as of ${r.asOf}`)}`,
    '',
  ];
}

export function totals(r: ScanResult, c: Paint): string {
  const s = r.summary;
  return [
    c.red(`${s.byQuantum.vulnerable} quantum-vulnerable`),
    c.red(`${s.byClassical.broken} broken`) + c.dim(' / ') + c.amber(`${s.byClassical.weak} weak today`),
    c.lime(`${s.byQuantum.resistant + s.byQuantum.hybrid} post-quantum`),
    c.amber(`${s.byQuantum.unknown} unresolved`),
  ].join(c.dim('  ·  '));
}

export function scanText(r: ScanResult, c: Paint, opts: { failOn: string; verbose?: boolean }): string {
  const out = header(r, c);
  const live = r.findings.filter((f) => !f.suppressed);
  out.push(`  ${plural(live.length, 'cryptographic usage')}   ${totals(r, c)}`, '');
  for (const sec of SECTIONS) {
    const fs = live.filter((f) => f.migration.action === sec.action);
    if (!fs.length) continue;
    out.push(c.bold(`${sec.title.toUpperCase()} (${fs.length})`));
    for (const f of fs) {
      out.push(`  ${c.blue(f.id)}  ${what(f)}  ${statusTag(f, c)}  ${levelTag(f, c)}`);
      out.push(`    ${c.dim(`${f.location.path}:${f.location.line}`)}  ${f.snippet}${f.scope !== 'production' ? c.dim(`  [${f.scope}]`) : ''}`);
      if (f.migration.targets.length) out.push(`    ${c.lime('→')} ${f.migration.targets.slice(0, opts.verbose ? 10 : 2).join('; ')}`);
      else out.push(`    ${c.amber('?')} ${f.migration.summary}`);
    }
    out.push('');
  }
  const ok = live.filter((f) => f.migration.action === 'retain' || f.migration.action === 'none');
  if (ok.length) {
    const counts = new Map<string, number>();
    for (const f of ok) {
      const k = f.params.parameterSet && f.params.parameterSet !== 'classical-groups' ? f.params.parameterSet : `${f.algorithm ?? '?'}${f.params.keySize && f.algorithm !== 'RSA' ? `-${f.params.keySize}` : ''}${f.params.mode ? `-${f.params.mode.toUpperCase()}` : ''}`;
      counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    out.push(`${c.lime('✓')} ${plural(ok.length, 'usage')} appropriate today: ${[...counts].map(([k, n]) => `${k}${n > 1 ? ` ×${n}` : ''}`).join(', ')}`, '');
  }
  if (r.summary.suppressed) out.push(c.dim(`${plural(r.summary.suppressed, 'finding')} suppressed in pqcshift.yaml.`), '');
  out.push(...coverageLines(r, c), '');
  const s = r.summary.byPolicyLevel;
  out.push(`Policy ${r.policies.map((p) => p.id).join(', ')}: ${c.red(`${s.error} error${s.error === 1 ? '' : 's'}`)}, ${c.amber(`${s.warning} warning${s.warning === 1 ? '' : 's'}`)}, ${c.blue(`${s.note} note${s.note === 1 ? '' : 's'}`)}.`);
  const first = live.find((f) => f.migration.action !== 'retain' && f.migration.action !== 'none');
  out.push(c.dim(`Next: ${first ? `pqcshift explain ${first.id} · ` : ''}pqcshift plan -o PQC-PLAN.md · pqcshift baseline create`));
  return out.join('\n') + '\n';
}

export function coverageLines(r: ScanResult, c: Paint): string[] {
  const cov = r.coverage;
  const out = [`${c.dim('Coverage')}  ${Object.entries(cov.filesByLanguage).map(([k, v]) => `${k} ${v}`).join(', ') || 'no supported files'}`];
  const un = Object.entries(cov.unsupported);
  if (un.length) out.push(`${c.amber('Not analyzed')}  ${un.map(([k, v]) => `${k} ${v}`).join(', ')}  ${c.dim('(language not supported yet; not covered by this result)')}`);
  if (cov.parseErrors.length) out.push(`${c.amber('Parse errors')}  ${cov.parseErrors.slice(0, 5).map((e) => e.path).join(', ')}${cov.parseErrors.length > 5 ? ` and ${cov.parseErrors.length - 5} more` : ''}`);
  if (cov.skipped.length) out.push(c.dim(`Skipped ${plural(cov.skipped.length, 'file')} (size, binary, symlink or unreadable).`));
  return out;
}

export function inventoryText(r: ScanResult, c: Paint): string {
  const out = header(r, c);
  const live = r.findings.filter((f) => !f.suppressed);
  const rows = new Map<string, { f: Finding; n: number; files: Set<string> }>();
  for (const f of live) {
    const k = `${f.algorithm ?? 'unresolved'}|${paramsLabel(f.params, f.algorithm)}|${f.purpose}`;
    const row = rows.get(k) ?? { f, n: 0, files: new Set() };
    row.n++;
    row.files.add(f.location.path);
    rows.set(k, row);
  }
  const sorted = [...rows.values()].sort((a, b) => order(a.f) - order(b.f) || b.n - a.n);
  out.push(c.bold('ALGORITHMS'));
  const w = Math.min(60, Math.max(10, ...sorted.map((x) => what(x.f).length)));
  for (const { f, n, files } of sorted) out.push(`  ${what(f).padEnd(w)}  ${String(n).padStart(4)} ×  ${plural(files.size, 'file').padEnd(9)}  ${statusTag(f, c)}`);
  if (!sorted.length) out.push(c.dim('  none found'));
  out.push('');
  if (r.libraries.length) {
    out.push(c.bold('CRYPTOGRAPHIC DEPENDENCIES'));
    for (const l of r.libraries) out.push(`  ${l.library.name.padEnd(28)} ${(l.library.version ?? '').padEnd(12)} ${c.dim(l.manifest)}  ${c.dim(l.note)}`);
    out.push('');
  }
  out.push(...coverageLines(r, c));
  return out.join('\n') + '\n';
}

function order(f: Finding): number {
  return f.classical === 'broken' ? 0 : f.quantum === 'vulnerable' ? 1 : f.classical === 'weak' ? 2 : f.quantum === 'unknown' ? 3 : 4;
}

export function explainText(f: Finding, c: Paint): string {
  const a = f.migration;
  const out = [
    `${c.blue(f.id)}  ${c.bold(what(f))}`,
    `${c.dim('at')} ${f.location.path}:${f.location.line}:${f.location.column}   ${c.dim(f.scope)}`,
    `  ${f.snippet}`,
    '',
    `${c.dim('Detected by')}   ${f.ruleId}@${f.ruleVersion} (${f.evidence}, ${f.resolution}, confidence ${f.confidence})`,
    `${c.dim('API')}           ${f.api}  ${c.dim(`(${f.library.name})`)}`,
    `${c.dim('Quantum')}       ${statusTag(f, c)}  ${f.quantumReason}`,
    `${c.dim('Classical')}     ${f.classical}  ${f.classicalReason}`,
    `${c.dim('Purpose')}       ${purposeLabel(f.purpose)}`,
    '',
  ];
  if (f.notes.length) out.push(c.dim('Evidence notes'), ...f.notes.map((n) => `  · ${n}`), '');
  out.push(`${c.bold(a.action.toUpperCase())}  ${a.summary}`, '');
  const block = (title: string, items: string[], mark = '·') => {
    if (items.length) out.push(c.dim(title), ...items.map((i) => `  ${mark} ${i}`), '');
  };
  block('Targets', a.targets, c.lime('→'));
  block('Before you start', a.preconditions);
  block('Steps', a.steps);
  block('Interoperability', a.interoperability);
  block('Validation', a.validation);
  block('Rollback', a.rollback);
  block('Open questions', a.openQuestions, c.amber('?'));
  const pol = f.policy.filter((p) => p.level !== 'pass');
  if (pol.length) out.push(c.dim('Policy'), ...pol.map((p) => `  ${p.level === 'error' ? c.red(p.level) : p.level === 'warning' ? c.amber(p.level) : c.blue(p.level)}  ${p.pack} ${p.rule}: ${p.message}`), '');
  if (f.suppressed) out.push(c.dim(`Suppressed: ${f.suppressed.reason}${f.suppressed.expires ? ` (until ${f.suppressed.expires})` : ''}`), '');
  block('References', a.references.map((r) => `${r.title}${r.status === 'draft' ? ' (draft)' : ''}  ${c.dim(r.url)}`));
  out.push(c.dim(`Fingerprint ${f.fingerprint}`));
  return out.join('\n') + '\n';
}

export function diffText(d: Diff, c: Paint): string {
  const out = [`${c.bold('Diff')}  ${c.dim(`${d.unchanged.length} unchanged`)}`, ''];
  const line = (f: Finding) => `${c.blue(f.id)}  ${what(f)}  ${c.dim(`${f.location.path}:${f.location.line}`)}`;
  if (d.resolved.length) out.push(c.lime(`RESOLVED (${d.resolved.length})`), ...d.resolved.map((f) => `  - ${line(f)}`), '');
  if (d.changed.length) out.push(c.amber(`CHANGED (${d.changed.length})`), ...d.changed.map((p) => `  ~ ${line(p.before)}\n    → ${what(p.after)}`), '');
  if (d.introduced.length) out.push(c.red(`INTRODUCED (${d.introduced.length})`), ...d.introduced.map((f) => `  + ${line(f)}`), '');
  if (!d.resolved.length && !d.changed.length && !d.introduced.length) out.push('No cryptographic changes.');
  return out.join('\n') + '\n';
}

export function verifyText(v: Verification, c: Paint): string {
  const out = [v.pass ? `${c.lime('✓ VERIFIED')}  ${v.summary}` : `${c.red('✗ NOT VERIFIED')}  ${v.summary}`, ''];
  const mark = (verdict: string) =>
    verdict === 'verified' || verdict === 'resolved' ? c.lime(verdict) : verdict === 'open' ? c.amber(verdict) : c.red(verdict);
  for (const t of v.targeted) {
    out.push(`  ${mark(t.verdict.padEnd(16))} ${c.blue(t.id)}  ${t.before}${t.after ? ` → ${t.after}` : ''}  ${c.dim(t.location)}`);
    out.push(`  ${' '.repeat(16)} ${c.dim(t.reason)}`);
  }
  if (v.regressions.length) {
    out.push('', c.red(`REGRESSIONS (${v.regressions.length})`));
    for (const r of v.regressions) out.push(`  ${c.blue(r.id)}  ${r.algorithm}  ${c.dim(r.location)}`, `    ${c.dim(r.reason)}`);
  }
  out.push('', c.dim(`Quantum status before: ${fmtCounts(v.counts.before)}  after: ${fmtCounts(v.counts.after)}`));
  return out.join('\n') + '\n';
}

const fmtCounts = (m: Record<string, number>) => Object.entries(m).map(([k, n]) => `${k} ${n}`).join(', ') || 'none';
