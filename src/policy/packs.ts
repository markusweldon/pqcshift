/**
 * Built-in policy packs. Each pack names its authoritative source, how that source was verified,
 * and its scope. Phased rules use the source's own dates; nothing here is a universal deadline.
 */
import { REF } from '../registry/algorithms';
import type { PolicyPack } from './types';

export const BASELINE: PolicyPack = {
  id: 'pqshift-baseline',
  version: '2026.12',
  title: 'PQShift classical hygiene',
  description: 'Cryptography that is broken or weak today, independent of quantum computers, and committed private keys.',
  scope: 'All software.',
  source: { title: 'NIST SP 800-131A and IETF deprecations', url: REF.sp800131a.url, verification: 'primary', retrieved: '2026-12-03' },
  rules: [
    { id: 'BASE-BROKEN', title: 'Classically broken cryptography', match: { classical: ['broken'], notPrimitive: ['hash'] }, level: 'error', message: 'Broken today, regardless of quantum computers.' },
    { id: 'BASE-BROKEN-HASH', title: 'Collision-broken hash', match: { classical: ['broken'], primitive: ['hash'], notPurpose: ['non-security'] }, level: 'warning', message: 'Collisions are practical. If this is not a security use (checksum, cache key, ETag), suppress it with that reason; in Python, pass usedforsecurity=False.' },
    { id: 'BASE-WEAK', title: 'Classically weak cryptography', match: { classical: ['weak'] }, level: 'warning', message: 'Below current classical minimums.' },
    { id: 'BASE-PRIVATE-KEY', title: 'Private key committed to the repository', match: { ruleId: ['pem.private-key'] }, level: 'error', message: 'A private key is committed to the repository.' },
    { id: 'BASE-UNPINNED', title: 'Signature or key-exchange algorithm decided at runtime', match: { unresolved: true, purpose: ['authentication', 'key-establishment'] }, level: 'note', message: 'The algorithm is not visible in the source; inventory it from configuration or runtime.' },
  ],
};

export const NIST_IR_8547: PolicyPack = {
  id: 'nist-ir-8547',
  version: '2026-10-final',
  title: 'NIST IR 8547: Transition to Post-Quantum Cryptography Standards',
  description: 'NIST deprecates all quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035 (Tables 2 and 4). 112-bit symmetric strength and SHA-1 are disallowed in 2030 (§4.1.3, Table 8 note 4).',
  scope: 'Systems following NIST standards and guidelines, including US federal systems. Federal high value assets have earlier deadlines (see the us-omb-m-26-15 pack).',
  source: { title: 'NIST IR 8547 (final), October 2026', url: REF.ir8547.url, verification: 'primary', retrieved: '2026-12-03', notes: 'Read from the published PDF: Tables 2, 4, 6-8 and §3.2, §4.1.' },
  rules: [
    {
      id: 'IR8547-QV-SIGNATURE', title: 'Quantum-vulnerable digital signature', match: { quantum: ['vulnerable'], purpose: ['authentication'] },
      phases: { deprecatedAfter: '2030-12-31', disallowedAfter: '2035-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } },
      message: 'Quantum-vulnerable signature: deprecated after 2030, disallowed after 2035 (IR 8547 Table 2).', reference: REF.ir8547,
    },
    {
      id: 'IR8547-QV-KEY-ESTABLISHMENT', title: 'Quantum-vulnerable key establishment', match: { quantum: ['vulnerable'], purpose: ['key-establishment', 'data-encryption', 'transport-security'] },
      phases: { deprecatedAfter: '2030-12-31', disallowedAfter: '2035-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } },
      message: 'Quantum-vulnerable key establishment: deprecated after 2030, disallowed after 2035 (IR 8547 Table 4). Application guidance may require earlier migration because of harvest-now-decrypt-later risk.', reference: REF.ir8547,
    },
    {
      id: 'IR8547-QV-UNKNOWN-PURPOSE', title: 'Quantum-vulnerable key of unknown purpose', match: { quantum: ['vulnerable'], purpose: ['unknown'] },
      phases: { deprecatedAfter: '2030-12-31', disallowedAfter: '2035-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } },
      message: 'Quantum-vulnerable key: whichever way it is used, IR 8547 deprecates it after 2030 and disallows it after 2035.', reference: REF.ir8547,
    },
    {
      id: 'IR8547-SHA1', title: 'SHA-1', match: { algorithm: ['SHA-1'], notPurpose: ['non-security'] },
      phases: { disallowedAfter: '2030-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } },
      message: 'SHA-1 is deprecated for all uses and disallowed in FIPS-validated modules after 2030 (IR 8547 Table 8 note 4).', reference: REF.ir8547,
    },
    {
      id: 'IR8547-SYM-112', title: '112-bit symmetric strength', match: { algorithm: ['SHA-224', 'SHA-512/224', 'SHA3-224', '3DES'] },
      phases: { disallowedAfter: '2029-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } },
      message: 'NIST symmetric standards at the 112-bit level are disallowed in 2030 (IR 8547 §4.1.3).', reference: REF.ir8547,
    },
  ],
};

export const OMB_M_26_15: PolicyPack = {
  id: 'us-omb-m-26-15',
  version: '2026-10',
  title: 'US federal: EO 14412 and OMB M-26-15 deadlines (as cited by NIST IR 8547)',
  description: 'High value assets, high impact systems and other prioritized federal systems must move to quantum-resistant key establishment by December 31, 2030 and to quantum-resistant signatures by December 31, 2031.',
  scope: 'US federal high value assets, high impact systems and systems with highly sensitive data only. Opt in.',
  source: { title: 'NIST IR 8547 (final), Executive Summary and §4.1.2, citing EO 14412 and OMB M-26-15', url: REF.ir8547.url, verification: 'primary', retrieved: '2026-12-03', notes: 'Dates as stated in NIST IR 8547; the memorandum itself was not read.' },
  rules: [
    { id: 'M2615-KEY-ESTABLISHMENT', title: 'Key establishment deadline for prioritized federal systems', match: { quantum: ['vulnerable'], purpose: ['key-establishment', 'data-encryption', 'transport-security', 'unknown'] }, phases: { disallowedAfter: '2030-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } }, message: 'Prioritized federal systems must use quantum-resistant key establishment by December 31, 2030.' },
    { id: 'M2615-SIGNATURE', title: 'Signature deadline for prioritized federal systems', match: { quantum: ['vulnerable'], purpose: ['authentication'] }, phases: { disallowedAfter: '2031-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } }, message: 'Prioritized federal systems must use quantum-resistant signatures by December 31, 2031.' },
  ],
};

export const CNSA_2_0: PolicyPack = {
  id: 'cnsa-2.0',
  version: '2022-09-faq-2.1',
  title: 'NSA CNSA 2.0',
  description: 'ML-KEM-1024, ML-DSA-87 (or LMS/XMSS for firmware), AES-256 and SHA-384/512 only. "Exclusively use" dates: 2030 for software/firmware signing and networking equipment, 2033 for web browsers, servers and cloud services.',
  scope: 'US National Security Systems and their vendors. Opt in. Uses the 2033 date for general software; set as-of accordingly for other categories.',
  source: { title: 'NSA Commercial National Security Algorithm Suite 2.0 and FAQ', url: 'https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF', verification: 'secondary', retrieved: '2026-12-03', notes: 'The NSA site refused automated download; requirements were cross-checked against several secondary summaries. Verify against the NSA documents before relying on dates.' },
  rules: [
    { id: 'CNSA-QV', title: 'Quantum-vulnerable public-key algorithm', match: { quantum: ['vulnerable'] }, phases: { disallowedAfter: '2032-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } }, message: 'CNSA 2.0 requires ML-KEM-1024 / ML-DSA-87 exclusively by 2033 for general software and cloud services (2030 for signing and networking).' },
    { id: 'CNSA-AES', title: 'AES below 256 bits', match: { algorithm: ['AES'], keySizeBelow: 256 }, level: 'warning', message: 'CNSA 2.0 requires AES-256.' },
    { id: 'CNSA-HASH', title: 'Hash below SHA-384', match: { algorithm: ['SHA-224', 'SHA-256', 'SHA-512/224', 'SHA-512/256', 'SHA3-224', 'SHA3-256'] }, level: 'warning', message: 'CNSA 2.0 requires SHA-384 or SHA-512.' },
    { id: 'CNSA-NON-NIST-KEM', title: 'Post-quantum KEM outside CNSA 2.0', match: { algorithm: ['sntrup761x25519'] }, level: 'warning', message: 'CNSA 2.0 requires ML-KEM-1024; sntrup761 is not a NIST standard.' },
    { id: 'CNSA-PQ-PARAMS', title: 'Post-quantum parameter set below CNSA 2.0', match: { parameterSet: ['ML-KEM-512', 'ML-KEM-768', 'ML-DSA-44', 'ML-DSA-65', 'X25519MLKEM768', 'SecP256r1MLKEM768'] }, level: 'warning', message: 'CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87.' },
  ],
};

export const BUILTIN_PACKS: Record<string, PolicyPack> = Object.fromEntries([BASELINE, NIST_IR_8547, OMB_M_26_15, CNSA_2_0].map((p) => [p.id, p]));
export const DEFAULT_PACKS = ['pqshift-baseline', 'nist-ir-8547'];
