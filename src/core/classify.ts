/**
 * Observation -> Finding: registry lookup for quantum and classical status, a few
 * parameter-dependent adjustments, fingerprinting and migration advice. Policy results are added
 * later by the policy engine.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import type { ClassicalStatus, CodeScope, Finding, Observation, Primitive, QuantumStatus } from './model';
import { lookup } from '../registry/algorithms';
import { advise } from '../migration/advise';

function primitiveFor(o: Observation, registryPrimitive: Primitive | undefined): Primitive {
  if (o.algorithm === 'RSA') return o.purpose === 'authentication' ? 'signature' : o.purpose === 'data-encryption' || o.purpose === 'key-establishment' ? 'pke' : 'unknown';
  if (o.algorithm === 'AES' && (o.params.mode === 'gcm' || o.params.mode === 'ccm')) return 'ae';
  if (o.algorithm === 'AES' && o.params.mode === 'wrap') return 'key-wrap';
  if (!o.algorithm) {
    if (o.purpose === 'authentication') return 'signature';
    if (o.purpose === 'key-establishment') return o.operation === 'encapsulate' || o.operation === 'decapsulate' ? 'kem' : 'key-agree';
    if (o.operation === 'digest') return 'hash';
  }
  return registryPrimitive ?? 'unknown';
}

export function classify(o: Observation, scope: CodeScope): Omit<Finding, 'fingerprint' | 'id' | 'policy'> {
  const entry = lookup(o.algorithm);
  let quantum: QuantumStatus = entry?.quantum ?? 'unknown';
  let quantumReason = entry?.quantumReason ?? (o.algorithm ? `${o.algorithm} is not in the registry.` : 'Algorithm not resolved from the source.');
  const verdict = entry ? entry.classical(o.params) : { status: 'unknown' as ClassicalStatus, reason: o.algorithm ? `${o.algorithm} is not in the registry.` : 'Algorithm not resolved from the source.' };
  let classical = verdict.status;
  let classicalReason = verdict.reason;

  // Purpose-level facts the registry cannot know.
  if (!o.algorithm && (o.purpose === 'authentication' || o.purpose === 'key-establishment')) {
    quantum = 'unknown';
    quantumReason = 'The algorithm follows the key type at runtime; it is quantum-vulnerable if that key is RSA, EC, DH or EdDSA.';
  }
  if (o.algorithm === 'TLS' && o.params.parameterSet === 'classical-groups') {
    quantum = 'vulnerable';
    quantumReason = 'Key exchange is pinned to classical groups; Shor\'s algorithm breaks them.';
  }
  if (classical !== 'broken' && (o.algorithm === 'RSA' || o.algorithm === 'ECDSA' || o.algorithm === 'DSA') && o.purpose === 'authentication' && (o.params.hash === 'SHA-1' || o.params.hash === 'MD5')) {
    classical = 'weak';
    classicalReason = `Signatures over ${o.params.hash} are forgeable through hash collisions.`;
  }
  if (classical === 'acceptable' && o.algorithm === 'RSA' && o.params.padding === 'pkcs1v15' && (o.operation === 'encrypt' || o.operation === 'decrypt')) {
    classical = 'weak';
    classicalReason = 'RSA PKCS#1 v1.5 encryption is open to Bleichenbacher-style padding oracle attacks.';
  }

  const level = entry?.nistLevel?.(o.params);
  const migration = advise({ obs: o, quantum, classical, classicalReason });
  return {
    ...o,
    primitive: primitiveFor(o, entry?.primitive),
    quantum,
    classical,
    quantumReason,
    classicalReason,
    scope,
    ...(verdict.bits !== undefined ? { classicalSecurityBits: verdict.bits } : {}),
    ...(level !== undefined ? { nistQuantumLevel: level } : {}),
    migration,
  };
}

/**
 * Fingerprint: stable when lines move, changes when the code at the site changes. Built from the
 * rule, the file, the algorithm and the normalized snippet, plus an occurrence index for identical
 * snippets in one file.
 */
export function fingerprint(o: Pick<Observation, 'ruleId' | 'location' | 'algorithm' | 'algorithmRaw' | 'snippet' | 'operation'>, occurrence: number): string {
  const norm = o.snippet.replace(/\s+/g, '');
  return bytesToHex(sha256(utf8ToBytes([o.ruleId, o.location.path, o.algorithm ?? o.algorithmRaw ?? '?', o.operation, norm, String(occurrence)].join('\u0000')))).slice(0, 32);
}

export function shortId(fp: string): string {
  return `PQS-${fp.slice(0, 8)}`;
}
