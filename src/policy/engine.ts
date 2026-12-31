/**
 * Evaluates findings against policy packs. Phased rules pick their level from the as-of date, so
 * the same scan can be evaluated "as of 2031" to see what deprecation will mean.
 */
import type { Finding, PolicyLevel, PolicyResult } from '../core/model';
import type { Match, PolicyPack } from './types';

const TLS_RANK: Record<string, number> = { sslv2: 0, sslv3: 1, tlsv1: 2, 'tlsv1.0': 2, 'tlsv1.1': 3, 'tlsv1.2': 4, 'tlsv1.3': 5 };
const tlsRank = (v: string | undefined) => (v === undefined ? undefined : TLS_RANK[v.toLowerCase()]);

export const LEVEL_RANK: Record<PolicyLevel, number> = { pass: 0, note: 1, warning: 2, error: 3 };

export function matches(m: Match, f: Finding): boolean {
  if (m.quantum && !m.quantum.includes(f.quantum)) return false;
  if (m.classical && !m.classical.includes(f.classical)) return false;
  if (m.purpose && !m.purpose.includes(f.purpose)) return false;
  if (m.notPurpose && m.notPurpose.includes(f.purpose)) return false;
  if (m.primitive && !m.primitive.includes(f.primitive)) return false;
  if (m.notPrimitive && m.notPrimitive.includes(f.primitive)) return false;
  if (m.algorithm && (!f.algorithm || !m.algorithm.includes(f.algorithm))) return false;
  if (m.notAlgorithm && !(f.algorithm !== undefined && !m.notAlgorithm.includes(f.algorithm))) return false;
  if (m.ruleId && !m.ruleId.includes(f.ruleId)) return false;
  if (m.notRuleId && m.notRuleId.includes(f.ruleId)) return false;
  if (m.parameterSet && (!f.params.parameterSet || !m.parameterSet.includes(f.params.parameterSet))) return false;
  if (m.hash && (!f.params.hash || !m.hash.includes(f.params.hash))) return false;
  if (m.notHash && !(f.params.hash !== undefined && !m.notHash.includes(f.params.hash))) return false;
  if (m.keySizeBelow !== undefined && !(f.params.keySize !== undefined && f.params.keySize < m.keySizeBelow)) return false;
  if (m.notKeySizeBelow !== undefined && f.params.keySize !== undefined && f.params.keySize < m.notKeySizeBelow) return false;
  if (m.curve && (!f.params.curve || !m.curve.includes(f.params.curve))) return false;
  if (m.exceptCurve && f.params.curve !== undefined && m.exceptCurve.includes(f.params.curve)) return false;
  if (m.notCurve && !(f.params.curve !== undefined && !m.notCurve.includes(f.params.curve))) return false;
  if (m.tlsMinVersionBelow) {
    const have = tlsRank(f.params.tlsMinVersion);
    if (have === undefined || have >= tlsRank(m.tlsMinVersionBelow)!) return false;
  }
  if (m.unresolved !== undefined && (f.algorithm === undefined) !== m.unresolved) return false;
  if (m.scope && !m.scope.includes(f.scope)) return false;
  return true;
}

/**
 * Verifying or decrypting data that already exists. A certificate is read as `verify`, but its key goes on
 * protecting new sessions, so it does not count.
 */
const legacyUse = (f: Finding) => (f.operation === 'verify' || f.operation === 'decrypt' || f.operation === 'decapsulate') && f.ruleId !== 'pem.certificate';

export type TestCodePolicy = 'note' | 'same' | 'ignore';

export function evaluate(f: Finding, packs: PolicyPack[], asOf: string, testCode: TestCodePolicy): PolicyResult[] {
  const out: PolicyResult[] = [];
  for (const pack of packs) {
    for (const rule of pack.rules) {
      if (!matches(rule.match, f)) continue;
      let level: PolicyLevel;
      if (rule.phases) {
        const { deprecatedAfter, disallowedAfter, levels } = rule.phases;
        level = disallowedAfter && asOf > disallowedAfter ? levels.disallowed : deprecatedAfter && asOf > deprecatedAfter ? levels.deprecated : levels.before;
      } else level = rule.level!;
      if (rule.legacyLevel && LEVEL_RANK[level] > LEVEL_RANK[rule.legacyLevel] && legacyUse(f)) level = rule.legacyLevel;
      if (f.scope !== 'production' && testCode !== 'same') {
        if (testCode === 'ignore') continue;
        if (LEVEL_RANK[level] > LEVEL_RANK.note) level = 'note';
      }
      out.push({
        pack: pack.id,
        packVersion: pack.version,
        rule: rule.id,
        level,
        message: rule.message,
        ...(rule.phases?.deprecatedAfter ? { deprecatedAfter: rule.phases.deprecatedAfter } : {}),
        ...(rule.phases?.disallowedAfter ? { disallowedAfter: rule.phases.disallowedAfter } : {}),
        ...(rule.reference ? { reference: rule.reference } : {}),
      });
    }
  }
  return out;
}

export function worst(results: PolicyResult[]): PolicyLevel {
  return results.reduce<PolicyLevel>((w, r) => (LEVEL_RANK[r.level] > LEVEL_RANK[w] ? r.level : w), 'pass');
}
