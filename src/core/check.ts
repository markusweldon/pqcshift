/**
 * Classify an algorithm name without a codebase: "RS256", "aes-128-ecb", "RSA-2048", "X25519MLKEM768".
 * For agents about to write cryptographic code and for the website. Uses the same registry,
 * normalizers, classifier and advice as a scan. Browser-safe.
 */
import type { Finding, Operation, Purpose } from './model';
import { classify } from './classify';
import { lookup, REGISTRY } from '../registry/algorithms';
import { normalize, type Namespace, type Normalized } from '../registry/normalize';

const ORDER: Namespace[] = ['jose', 'tls-group', 'cipher', 'digest', 'keytype', 'webcrypto', 'jwe-enc', 'curve'];

const OPERATION: Record<Purpose, Operation> = {
  authentication: 'sign',
  'key-establishment': 'key-agree',
  'data-encryption': 'encrypt',
  integrity: 'digest',
  'password-storage': 'keyderive',
  'key-derivation': 'keyderive',
  'transport-security': 'configure',
  'non-security': 'digest',
  unknown: 'other',
};

export interface CheckResult {
  input: string;
  recognized: boolean;
  algorithm?: string;
  finding?: Pick<Finding, 'algorithm' | 'params' | 'purpose' | 'primitive' | 'quantum' | 'classical' | 'quantumReason' | 'classicalReason' | 'nistQuantumLevel' | 'classicalSecurityBits' | 'migration'>;
  message?: string;
}

function resolveName(raw: string): Normalized | undefined {
  const s = raw.trim();
  for (const ns of ORDER) {
    const n = normalize(s, ns);
    if (n) return n;
  }
  const direct = Object.keys(REGISTRY).find((k) => k.toLowerCase() === s.toLowerCase());
  if (direct) return { algorithm: direct, params: {} };
  // "RSA-2048", "DH 3072", "AES256": a family followed by a size.
  const m = /^([A-Za-z][A-Za-z0-9]*?)[-_ ]?(\d{3,5})$/.exec(s);
  if (m) {
    const base = resolveName(m[1]);
    if (base) return { algorithm: base.algorithm, params: { ...base.params, keySize: Number(m[2]) } };
  }
  return undefined;
}

/**
 * `purpose` undefined: inferred from the name where the name settles it (RS256 signs, X25519 agrees
 * on keys). A bare RSA or EC key type does not settle it and stays unknown, so no target is guessed.
 */
export function checkAlgorithm(input: string, purpose?: Purpose, keySize?: number): CheckResult {
  const n = resolveName(input);
  if (!n || !lookup(n.algorithm)) return { input, recognized: false, message: `"${input}" is not a name PQCShift recognizes. Try a JOSE name (RS256), an OpenSSL name (aes-256-gcm), a key type (rsa, ec, ed25519, ml-dsa-65) or a TLS group (X25519MLKEM768).` };
  const params = { ...n.params, ...(keySize ? { keySize } : {}) };
  const implied: Purpose =
    purpose ?? (n.algorithm === 'TLS' ? 'transport-security' : n.algorithm === 'RSA' && !n.params.hash ? 'unknown' : (() => {
      const p = lookup(n.algorithm)!.primitive;
      return p === 'signature' ? 'authentication' : p === 'kem' || p === 'key-agree' ? 'key-establishment' : p === 'hash' || p === 'mac' || p === 'xof' ? 'integrity' : p === 'kdf' ? 'key-derivation' : p === 'ae' || p === 'block-cipher' || p === 'stream-cipher' ? 'data-encryption' : 'unknown';
    })());
  const f = classify(
    {
      ruleId: 'check', ruleVersion: 1, location: { path: '-', line: 0, column: 0 }, language: 'javascript', evidence: 'text-match', snippet: input, api: 'check',
      library: { name: 'check', ecosystem: 'builtin' }, algorithmRaw: input, algorithm: n.algorithm, params, operation: OPERATION[implied], purpose: implied,
      resolution: 'resolved', confidence: 'high', notes: [],
    },
    'production',
  );
  return {
    input,
    recognized: true,
    algorithm: n.algorithm,
    finding: {
      algorithm: f.algorithm, params: f.params, purpose: f.purpose, primitive: f.primitive, quantum: f.quantum, classical: f.classical,
      quantumReason: f.quantumReason, classicalReason: f.classicalReason, nistQuantumLevel: f.nistQuantumLevel, classicalSecurityBits: f.classicalSecurityBits, migration: f.migration,
    },
  };
}
