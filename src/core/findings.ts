/**
 * Observations -> Findings: classification, fingerprints, policy evaluation, suppressions and the
 * summary. Browser-safe, shared by the CLI, the MCP server and the website demo.
 */
import ignore from 'ignore';
import type { ClassicalStatus, CodeScope, Finding, MigrationAction, Observation, PolicyLevel, QuantumStatus, Summary } from './model';
import { classify, fingerprint, shortId } from './classify';
import { evaluate, type TestCodePolicy } from '../policy/engine';
import type { PolicyPack } from '../policy/types';

export interface SuppressionRule {
  id?: string;
  fingerprint?: string;
  rule?: string;
  path?: string;
  algorithm?: string;
  reason: string;
  expires?: string;
}

export interface BuildOptions {
  packs: PolicyPack[];
  asOf: string;
  testCode: TestCodePolicy;
  suppressions: SuppressionRule[];
  scopeOf: (path: string) => CodeScope;
}

export interface BuildResult {
  findings: Finding[];
  expiredSuppressions: SuppressionRule[];
}

function suppressionMatcher(s: SuppressionRule): (f: Finding) => boolean {
  const pathIg = s.path ? ignore().add(s.path) : undefined;
  return (f) =>
    (!s.id || s.id === f.id) &&
    (!s.fingerprint || f.fingerprint.startsWith(s.fingerprint)) &&
    (!s.rule || s.rule === f.ruleId) &&
    (!s.algorithm || s.algorithm === f.algorithm) &&
    (!pathIg || pathIg.ignores(f.location.path));
}

export function buildFindings(observations: Observation[], opts: BuildOptions): BuildResult {
  const sorted = [...observations].sort((a, b) => (a.location.path < b.location.path ? -1 : a.location.path > b.location.path ? 1 : a.location.line - b.location.line || a.location.column - b.location.column));
  const seen = new Map<string, number>();
  const active = opts.suppressions.filter((s) => !s.expires || s.expires >= opts.asOf);
  const expiredSuppressions = opts.suppressions.filter((s) => s.expires && s.expires < opts.asOf);
  const matchers = active.map((s) => ({ s, m: suppressionMatcher(s) }));
  const findings: Finding[] = [];
  for (const o of sorted) {
    const key = [o.ruleId, o.location.path, o.algorithm ?? o.algorithmRaw ?? '?', o.operation, o.snippet.replace(/\s+/g, '')].join('\u0000');
    const occurrence = seen.get(key) ?? 0;
    seen.set(key, occurrence + 1);
    const fp = fingerprint(o, occurrence);
    const c = classify(o, opts.scopeOf(o.location.path));
    const f: Finding = { ...c, fingerprint: fp, id: shortId(fp), policy: [] };
    if (f.certificate && f.certificate.notValidAfter.slice(0, 10) < opts.asOf) f.notes = [...f.notes, `The certificate expired on ${f.certificate.notValidAfter.slice(0, 10)}.`];
    f.policy = evaluate(f, opts.packs, opts.asOf, opts.testCode);
    const hit = matchers.find(({ m }) => m(f));
    if (hit) f.suppressed = { reason: hit.s.reason, ...(hit.s.expires ? { expires: hit.s.expires } : {}) };
    findings.push(f);
  }
  return { findings, expiredSuppressions };
}

export function summarize(findings: Finding[]): Summary {
  const byQuantum: Record<QuantumStatus, number> = { vulnerable: 0, resistant: 0, reduced: 0, hybrid: 0, unknown: 0 };
  const byClassical: Record<ClassicalStatus, number> = { broken: 0, weak: 0, acceptable: 0, unknown: 0 };
  const byAction: Record<MigrationAction, number> = { 'replace-now': 0, 'migrate-pqc': 0, 'enable-hybrid': 0, strengthen: 0, retain: 0, investigate: 0, none: 0 };
  const byPolicyLevel: Record<PolicyLevel, number> = { error: 0, warning: 0, note: 0, pass: 0 };
  const byAlgorithm: Record<string, number> = {};
  let suppressed = 0;
  for (const f of findings) {
    if (f.suppressed) {
      suppressed++;
      continue;
    }
    byQuantum[f.quantum]++;
    byClassical[f.classical]++;
    byAction[f.migration.action]++;
    const worst = f.policy.reduce<PolicyLevel>((w, r) => (rank(r.level) > rank(w) ? r.level : w), 'pass');
    byPolicyLevel[worst]++;
    const a = f.algorithm ?? 'unresolved';
    byAlgorithm[a] = (byAlgorithm[a] ?? 0) + 1;
  }
  return { total: findings.length - suppressed, byQuantum, byClassical, byAction, byPolicyLevel, suppressed, byAlgorithm };
}

function rank(l: PolicyLevel): number {
  return { pass: 0, note: 1, warning: 2, error: 3 }[l];
}

export const LIMITATIONS = [
  'Static analysis only: cryptography chosen at runtime (configuration, environment variables, keys loaded from files or KMS) is reported as unresolved, not guessed.',
  'Constants are followed within a file, through a bounded number of steps; values imported from other modules are not resolved.',
  'Python: a name assigned more than once in a scope is treated as unknown; class-level names are visible to methods (a simplification).',
  'JavaScript/TypeScript: dynamic property access, `eval`, and crypto reached through untyped wrappers are not followed.',
  'Java: types are not inferred across methods, so a JCA object passed in as a parameter is matched only by distinctive method names (setNamedGroups, setEnabledProtocols); Kotlin, Scala and Groovy are not analyzed yet.',
  'Go: method calls on values whose type comes from another function are not followed; `crypto.Signer` and interface calls resolve only where the concrete constructor is in the same function.',
  'Dependencies are inventoried from manifests; code inside dependencies (node_modules, site-packages) is not scanned.',
  'TLS key exchange negotiated by the runtime cannot be determined from source; a network probe is planned.',
  'OpenSSH: only algorithms written in a configuration file are reported; defaults that apply when a directive is unset depend on the OpenSSH version and are not inferred. Values filled in by Ansible, Chef, Puppet or similar templates are reported as unresolved; their variables are not read.',
  'nginx and Apache: only TLS directives written in the file are reported; `include` is not followed, server and OpenSSL defaults are not inferred, and a cipher string is judged by the broken families it enables (RC4, DES, MD5, NULL, EXPORT), not suite by suite.',
  'Binaries, containers, cloud KMS and HSM configuration are not scanned yet.',
];
