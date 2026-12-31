/**
 * SARIF 2.1.0 for GitHub code scanning and any SARIF consumer (OpenFix included). One result per
 * finding whose worst policy level is not `pass`; suppressed findings carry a SARIF suppression.
 * Paths are repository-relative; partialFingerprints make results stable across line moves.
 */
import type { Finding, PolicyLevel, ScanResult } from '../core/model';
import { worst } from '../policy/engine';
import { paramsLabel, purposeLabel } from '../migration/advise';

export const SARIF_RULES: Record<string, { name: string; short: string; full: string }> = {
  'committed-private-key': { name: 'CommittedPrivateKey', short: 'Private key committed to the repository', full: 'A PEM private key is committed. Treat it as compromised: rotate it and remove it from history.' },
  'broken-crypto': { name: 'BrokenCryptography', short: 'Cryptography broken today', full: 'The algorithm or mode has practical classical attacks (for example MD5, SHA-1 collisions, DES, RC4, ECB). Fix it regardless of quantum timelines.' },
  'weak-crypto': { name: 'WeakCryptography', short: 'Cryptography below current minimums', full: 'Key size, padding, protocol version or parameters fall below current classical minimums.' },
  'quantum-vulnerable-signature': { name: 'QuantumVulnerableSignature', short: 'Quantum-vulnerable digital signature', full: 'RSA, ECDSA, EdDSA, DSA or BLS signatures are broken by Shor\'s algorithm. NIST has deprecated curves below 384 bits (P-256, Ed25519) and disallows signing with them after 2027; RSA and larger curves are deprecated after 2028, with disallowance planned after 2032. Plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).' },
  'quantum-vulnerable-key-establishment': { name: 'QuantumVulnerableKeyEstablishment', short: 'Quantum-vulnerable key establishment or encryption', full: 'RSA, DH, ECDH or X25519 key establishment is broken by Shor\'s algorithm, and recorded traffic can be decrypted later. Plan a move to ML-KEM (FIPS 203), hybrid during the transition.' },
  'quantum-vulnerable-unknown-purpose': { name: 'QuantumVulnerableKeyUnknownPurpose', short: 'Quantum-vulnerable key of unknown purpose', full: 'A quantum-vulnerable key is created or loaded but the source does not show whether it signs or establishes keys. Establish the purpose before choosing ML-DSA or ML-KEM.' },
  'unresolved-algorithm': { name: 'UnresolvedAlgorithm', short: 'Algorithm decided at runtime', full: 'The algorithm is not visible in the source (configuration, argument or key type). Inventory it before planning a migration.' },
  'tls-classical-key-exchange': { name: 'TlsClassicalKeyExchange', short: 'TLS pinned to classical key exchange', full: 'TLS key exchange groups are pinned to classical curves. Add a hybrid group such as X25519MLKEM768.' },
  'tls-runtime-key-exchange': { name: 'TlsRuntimeKeyExchange', short: 'TLS key exchange depends on the runtime', full: 'TLS uses the runtime\'s default groups. Confirm the deployed runtime offers a hybrid ML-KEM group.' },
  'policy-strength': { name: 'BelowPolicyStrength', short: 'Below the strength a policy requires', full: 'The parameters are adequate in general but below what an enabled policy pack requires (for example CNSA 2.0 requires AES-256 and ML-KEM-1024).' },
};

export function sarifRuleFor(f: Finding): string {
  if (f.ruleId === 'pem.private-key') return 'committed-private-key';
  if (f.classical === 'broken') return 'broken-crypto';
  if (f.classical === 'weak') return 'weak-crypto';
  if (f.migration.action === 'enable-hybrid') return 'tls-classical-key-exchange';
  if (f.purpose === 'transport-security' && f.migration.action === 'investigate') return 'tls-runtime-key-exchange';
  if (f.quantum === 'vulnerable') return f.purpose === 'authentication' ? 'quantum-vulnerable-signature' : f.purpose === 'unknown' ? 'quantum-vulnerable-unknown-purpose' : 'quantum-vulnerable-key-establishment';
  if (!f.algorithm) return 'unresolved-algorithm';
  return 'policy-strength';
}

const SARIF_LEVEL: Record<Exclude<PolicyLevel, 'pass'>, 'error' | 'warning' | 'note'> = { error: 'error', warning: 'warning', note: 'note' };

export function toSarif(r: ScanResult): object {
  const results: object[] = [];
  const usedRules = new Set<string>();
  for (const f of r.findings) {
    const level = worst(f.policy);
    if (level === 'pass') continue;
    const rule = sarifRuleFor(f);
    usedRules.add(rule);
    const params = paramsLabel(f.params, f.algorithm);
    const what = `${f.algorithm ?? 'Unresolved algorithm'}${params ? ` (${params})` : ''} for ${purposeLabel(f.purpose)}`;
    results.push({
      ruleId: `pqcshift/${rule}`,
      level: SARIF_LEVEL[level],
      message: { text: `${what}: ${f.migration.summary}` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: f.location.path, uriBaseId: '%SRCROOT%' },
          region: { startLine: f.location.line, startColumn: f.location.column, ...(f.location.endLine ? { endLine: f.location.endLine } : {}), ...(f.location.endColumn ? { endColumn: f.location.endColumn } : {}), snippet: { text: f.snippet } },
        },
      }],
      partialFingerprints: { 'pqcshiftFingerprint/v1': f.fingerprint },
      ...(f.suppressed ? { suppressions: [{ kind: 'external', status: 'accepted', justification: f.suppressed.reason }] } : {}),
      properties: {
        'pqcshift/id': f.id,
        'pqcshift/detection-rule': `${f.ruleId}@${f.ruleVersion}`,
        'pqcshift/algorithm': f.algorithm ?? null,
        'pqcshift/purpose': f.purpose,
        'pqcshift/quantum': f.quantum,
        'pqcshift/classical': f.classical,
        'pqcshift/action': f.migration.action,
        'pqcshift/confidence': f.confidence,
        'pqcshift/scope': f.scope,
        'pqcshift/policy': f.policy.filter((p) => p.level !== 'pass').map((p) => `${p.pack}:${p.rule}:${p.level}${p.disallowedAfter ? `:disallowed-after-${p.disallowedAfter}` : ''}`),
        ...(f.migration.targets.length ? { 'pqcshift/targets': f.migration.targets } : {}),
        tags: ['security', 'cryptography', ...(f.quantum === 'vulnerable' ? ['post-quantum'] : [])],
      },
    });
  }
  const rules = [...usedRules].sort().map((id) => ({
    id: `pqcshift/${id}`,
    name: SARIF_RULES[id].name,
    shortDescription: { text: SARIF_RULES[id].short },
    fullDescription: { text: SARIF_RULES[id].full },
    helpUri: `https://github.com/markusweldon/pqcshift/blob/main/docs/RULES.md#${id}`,
    help: { text: SARIF_RULES[id].full, markdown: `${SARIF_RULES[id].full}\n\nRun \`pqcshift explain <id>\` for the evidence and migration plan of a specific finding.` },
    properties: { tags: ['security', 'cryptography'] },
  }));
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'PQCShift', semanticVersion: r.tool.version, version: r.tool.version, informationUri: 'https://github.com/markusweldon/pqcshift', rules } },
      automationDetails: { id: `pqcshift/${r.target}/` },
      invocations: [{ executionSuccessful: true, endTimeUtc: new Date(Date.parse(r.startedAt) + r.durationMs).toISOString() }],
      results,
      properties: { 'pqcshift/as-of': r.asOf, 'pqcshift/policies': r.policies.map((p) => `${p.id}@${p.version}`) },
    }],
  };
}
