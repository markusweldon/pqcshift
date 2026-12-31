/**
 * The migration plan as Markdown: what to fix first and why, grouped so the same advice is not
 * repeated per call site, with every location listed. Ordering is by evidence (broken today, then
 * committed keys, then harvest-now-decrypt-later exposure, then signatures), never by a score.
 */
import type { Finding, MigrationAction, ScanResult } from '../core/model';
import { worst } from '../policy/engine';
import { paramsLabel, purposeLabel } from '../migration/advise';

interface Group {
  key: string;
  title: string;
  findings: Finding[];
  rank: number;
  /** Earliest date a policy disallows it, for ordering; empty when one already does, '9' when none will. */
  due: string;
}

const ACTION_LABEL: Record<MigrationAction, string> = {
  'replace-now': 'Fix now',
  'migrate-pqc': 'Migrate to post-quantum',
  'enable-hybrid': 'Enable hybrid key exchange',
  strengthen: 'Strengthen parameters',
  retain: 'Retain',
  investigate: 'Investigate',
  none: 'No action',
};

function rankOf(f: Finding): number {
  if (f.ruleId === 'pem.private-key') return 0;
  if (f.migration.action === 'replace-now') return f.classical === 'broken' ? 1 : 2;
  if (f.migration.action === 'migrate-pqc' || f.migration.action === 'enable-hybrid') return f.purpose === 'authentication' ? 4 : 3;
  if (f.migration.action === 'strengthen') return 5;
  if (f.migration.action === 'investigate') return 6;
  return 9;
}

function dueOf(f: Finding): string {
  // Deadlines order the post-quantum work only: what is broken or weak today is already first, and test code has no deadline.
  if (rankOf(f) < 3 || f.scope !== 'production') return '9';
  return f.policy.reduce((d, p) => { const at = p.disallowedAfter ?? (p.level === 'error' ? '' : '9'); return at < d ? at : d; }, '9');
}

const RANK_HEADING: Record<number, string> = {
  0: 'Committed private keys',
  1: 'Broken today',
  2: 'Weak today',
  3: 'Key establishment and encryption (harvest now, decrypt later)',
  4: 'Signatures and authentication',
  5: 'Parameters below policy',
  6: 'Needs investigation',
  9: 'Appropriate today',
};

const esc = (s: string) => s.replace(/\|/g, '\\|').replace(/`/g, 'ˋ');
const code = (s: string) => '`' + s.replace(/`/g, 'ˋ') + '`';

function groupTitle(f: Finding): string {
  const p = paramsLabel(f.params, f.algorithm);
  return `${f.algorithm ?? `Unresolved (${f.api})`}${p ? ` (${p})` : ''} for ${purposeLabel(f.purpose)}`;
}

function groups(findings: Finding[]): Group[] {
  const m = new Map<string, Group>();
  for (const f of findings) {
    const key = [f.migration.action, f.algorithm ?? f.api, f.purpose, paramsLabel(f.params, f.algorithm), f.migration.summary].join('|');
    const g = m.get(key);
    const due = dueOf(f);
    if (g) {
      g.findings.push(f);
      if (due < g.due) g.due = due;
    } else m.set(key, { key, title: groupTitle(f), findings: [f], rank: rankOf(f), due });
  }
  return [...m.values()].sort((a, b) => a.rank - b.rank || (a.due < b.due ? -1 : a.due > b.due ? 1 : 0) || b.findings.length - a.findings.length || (a.title < b.title ? -1 : 1));
}

function list(title: string, items: string[]): string[] {
  if (!items.length) return [];
  return [`**${title}**`, '', ...items.map((i) => `- ${i}`), ''];
}

/** Mosca's inequality, only when the user supplied all three inputs. A planning scenario, not a prediction. */
function mosca(r: ScanResult): string[] {
  const c = r.context;
  if (c.confidentialityLifetimeYears === undefined || c.migrationYears === undefined || c.scenarioCrqcYear === undefined) return [];
  const year = Number(r.asOf.slice(0, 4));
  const horizon = c.scenarioCrqcYear - year;
  const need = c.confidentialityLifetimeYears + c.migrationYears;
  const exposed = need > horizon;
  return [
    '## Planning scenario',
    '',
    `You supplied: data must stay confidential for **${c.confidentialityLifetimeYears} years**, migration takes **${c.migrationYears} years**, and the scenario assumes a cryptographically relevant quantum computer in **${c.scenarioCrqcYear}** (${horizon} years from ${year}). This is your scenario, not a prediction.`,
    '',
    exposed
      ? `Under it, ${c.confidentialityLifetimeYears} + ${c.migrationYears} = ${need} > ${horizon}: data encrypted with quantum-vulnerable key establishment **today** would still need protecting after the scenario year (Mosca's inequality). Prioritize the key-establishment section.`
      : `Under it, ${c.confidentialityLifetimeYears} + ${c.migrationYears} = ${need} ≤ ${horizon}: the scenario leaves margin, but only if migration starts on schedule.`,
    '',
  ];
}

export function toMarkdown(r: ScanResult): string {
  const live = r.findings.filter((f) => !f.suppressed);
  const actionable = live.filter((f) => f.migration.action !== 'retain' && f.migration.action !== 'none');
  const retained = live.filter((f) => f.migration.action === 'retain' || f.migration.action === 'none');
  const s = r.summary;
  const out: string[] = [];
  out.push(`# Post-quantum migration plan: ${esc(r.target)}`, '');
  out.push(`Generated by PQCShift ${r.tool.version} on ${r.startedAt.slice(0, 10)}. Policies evaluated as of **${r.asOf}**: ${r.policies.map((p) => code(`${p.id}@${p.version}`)).join(', ')}.`, '');
  out.push('> Every item below cites the line of code it came from. Statuses come from a versioned registry and policy packs, not from a model. Where the source does not establish an algorithm or purpose, the plan says so instead of guessing.', '');

  out.push('## Summary', '');
  out.push('| | Count |', '|---|---:|');
  out.push(`| Cryptographic usages found | ${s.total} |`);
  out.push(`| Quantum-vulnerable | ${s.byQuantum.vulnerable} |`);
  out.push(`| Broken or weak today | ${s.byClassical.broken + s.byClassical.weak} |`);
  out.push(`| Unresolved (decided at runtime) | ${s.byQuantum.unknown} |`);
  out.push(`| Post-quantum or hybrid already | ${s.byQuantum.resistant + s.byQuantum.hybrid} |`);
  out.push(`| Policy errors / warnings / notes | ${s.byPolicyLevel.error} / ${s.byPolicyLevel.warning} / ${s.byPolicyLevel.note} |`);
  if (s.suppressed) out.push(`| Suppressed | ${s.suppressed} |`);
  out.push('');
  out.push(...mosca(r));

  if (!actionable.length) {
    out.push('## Plan', '', live.length ? 'Nothing needs action under the selected policies.' : 'No cryptographic usage was found in the supported languages. Check the coverage section before reading this as "no cryptography".', '');
  }

  let lastRank = -1;
  let n = 0;
  for (const g of groups(actionable)) {
    if (g.rank !== lastRank) {
      out.push(`## ${RANK_HEADING[g.rank]}`, '');
      lastRank = g.rank;
    }
    n++;
    const f = g.findings[0];
    const a = f.migration;
    const level = worst(g.findings.flatMap((x) => x.policy));
    out.push(`### ${n}. ${esc(g.title)}`, '');
    out.push(`**${ACTION_LABEL[a.action]}** · quantum: ${f.quantum} · classical: ${f.classical} · policy: ${level} · ${g.findings.length} location${g.findings.length === 1 ? '' : 's'}${a.expertReview ? ' · expert review needed' : ''}`, '');
    out.push(a.summary, '');
    const phased = f.policy.find((p) => p.disallowedAfter);
    if (phased) out.push(`Policy: ${phased.message}${phased.reference ? ` ([source](${phased.reference.url}))` : ''}`, '');
    out.push('| ID | Location | Code | Confidence |', '|---|---|---|---|');
    for (const x of g.findings) out.push(`| ${x.id} | ${code(`${x.location.path}:${x.location.line}`)} | ${code(x.snippet)} | ${x.confidence}${x.scope !== 'production' ? ` (${x.scope})` : ''} |`);
    out.push('');
    out.push(...list('Targets', a.targets));
    out.push(...list('Before you start', a.preconditions));
    out.push(...list('Steps', a.steps));
    out.push(...list('Interoperability', a.interoperability));
    out.push(...list('Validation', a.validation));
    out.push(...list('Rollback', a.rollback));
    out.push(...list('Open questions', a.openQuestions));
    const notes = [...new Set(g.findings.flatMap((x) => x.notes))];
    out.push(...list('Evidence notes', notes));
    if (a.references.length) out.push(...list('References', a.references.map((ref) => `[${ref.title}](${ref.url})${ref.status === 'draft' ? ' (draft)' : ''}`)));
  }

  if (retained.length) {
    out.push('## Appropriate today', '');
    out.push('| ID | Algorithm | Purpose | Location | Why |', '|---|---|---|---|---|');
    for (const f of retained) out.push(`| ${f.id} | ${esc(f.algorithm ?? '?')}${paramsLabel(f.params, f.algorithm) ? ` (${esc(paramsLabel(f.params, f.algorithm))})` : ''} | ${purposeLabel(f.purpose)} | ${code(`${f.location.path}:${f.location.line}`)} | ${esc(f.migration.summary)} |`);
    out.push('');
  }

  if (r.libraries.length) {
    out.push('## Cryptographic dependencies', '');
    out.push('| Package | Declared in | Version | Quantum | Note |', '|---|---|---|---|---|');
    for (const l of r.libraries) out.push(`| ${code(l.library.name)} (${l.library.ecosystem}) | ${code(l.manifest)} | ${esc(l.library.version ?? 'any')} | ${l.quantum} | ${esc(l.note)} |`);
    out.push('');
  }

  const c = r.coverage;
  out.push('## Coverage', '');
  out.push(`Scanned ${c.filesScanned} file${c.filesScanned === 1 ? '' : 's'}: ${Object.entries(c.filesByLanguage).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'}.`, '');
  const unsupported = Object.entries(c.unsupported);
  if (unsupported.length) out.push(`**Not analyzed** (language not supported yet): ${unsupported.map(([k, v]) => `${k} ${v}`).join(', ')}. Cryptography in these files is not in this plan.`, '');
  if (c.parseErrors.length) out.push(`**Parse errors** (${c.parseErrors.length}): ${c.parseErrors.slice(0, 10).map((e) => code(e.path)).join(', ')}${c.parseErrors.length > 10 ? ', …' : ''}.`, '');
  if (c.skipped.length) out.push(`Skipped ${c.skipped.length} file${c.skipped.length === 1 ? '' : 's'} (size, binary, symlink or unreadable).`, '');
  out.push(...list('Known limitations', c.limitations));
  out.push('---', '', `Verify the migration with ${code('pqcshift verify --baseline <this-scan.json>')} after making changes.`, '');
  return out.join('\n');
}
