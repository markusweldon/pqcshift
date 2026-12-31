/**
 * Built-in policy packs. Each pack names its authoritative source, how that source was verified,
 * and its scope. Phased rules use the source's own dates; nothing here is a universal deadline.
 */
import { REF } from '../registry/algorithms';
import type { PolicyPack } from './types';

export const BASELINE: PolicyPack = {
  id: 'pqcshift-baseline',
  version: '2026.12',
  title: 'PQCShift classical hygiene',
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

/** Curves of 224 to 383 bits: NIST's first group. secp256k1 and brainpoolP256r1 take the status of their strength (SP 800-131A Rev. 3 via FIPS 140-3 IG C.A). */
const SMALL_CURVES = ['P-224', 'P-256', 'secp256k1', 'brainpoolP256r1'];
/** Below 112-bit strength: disallowed for years already. */
const WEAK_CURVES = ['P-192'];
const EC = ['ECDSA', 'ECDH', 'EC'];
const SMALL_EC_PHASES = { deprecatedAfter: '2026-12-29', disallowedAfter: '2027-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } } as const;
const OTHER_QV_PHASES = { deprecatedAfter: '2028-12-31', disallowedAfter: '2032-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } } as const;
const HASH_112 = ['SHA-224', 'SHA-512/224', 'SHA3-224'];
const HASH_112_PHASES = { deprecatedAfter: '2026-12-29', disallowedAfter: '2030-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } } as const;

export const NIST_TRANSITIONS: PolicyPack = {
  id: 'nist-transitions',
  version: '2026-12-30',
  title: 'NIST Cryptographic Algorithm Transitions',
  description: 'NIST\'s accelerated schedule of December 30, 2026, which supersedes the dates in SP 800-131A and IR 8547. Elliptic curves below 384 bits, including P-256 and Ed25519, are deprecated now and disallowed after 2027. RSA, Diffie-Hellman and larger curves are deprecated after 2028, with disallowance planned after 2032. SHA-1 and 112-bit hashes are disallowed after 2030.',
  scope: 'Systems following NIST standards and guidelines, including US federal systems. The December 30, 2026 joint statement by ODNI, ONCD, NSA, CISA and NIST gives the private sector the same priorities.',
  source: { title: 'NIST Cryptographic Algorithm Transition Timelines, December 30, 2026', url: REF.nistTransitions.url, verification: 'primary', retrieved: '2026-12-31', notes: 'Read from the page and its crypto-status data files. NIST calls the 2032 disallowance planned and says it will revise the page. X25519 and X448 have no entry of their own; NIST-X25519 explains how they are treated. Not checked: Diffie-Hellman with FIPS 186-type parameters, RSA key transport outside SP 800-56B and HMAC key strength. NIST-PAIRING comes from the joint statement, not from this page.' },
  rules: [
    {
      id: 'NIST-EC-BELOW-384', title: 'Elliptic curve below 384 bits', match: { algorithm: EC, curve: SMALL_CURVES }, phases: SMALL_EC_PHASES, legacyLevel: 'warning',
      message: 'Deprecated now and disallowed after 2027 for signing and new key establishment; verifying signatures and recomputing keys for existing data stays allowed as legacy use. NIST recommends migrating off these curves now.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-ED25519', title: 'Ed25519', match: { algorithm: ['Ed25519'] }, phases: SMALL_EC_PHASES, legacyLevel: 'warning',
      message: 'Ed25519 is deprecated now and disallowed for signing after 2027; verifying existing signatures stays allowed as legacy use. NIST recommends migrating off it now.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-X25519', title: 'X25519 or X448 on its own', match: { algorithm: ['X25519', 'X448'] }, phases: SMALL_EC_PHASES, legacyLevel: 'warning',
      message: 'NIST does not approve X25519 or X448 on their own, and the December 30, 2026 joint statement puts curves other than P-384 and P-521 first in line for migration. This pack applies the date for curves below 384 bits. A hybrid with ML-KEM, such as X25519MLKEM768, is not affected.', reference: REF.usgStatement,
    },
    {
      id: 'NIST-EC-384', title: 'Elliptic curve of 384 bits or more, or not visible in the source', match: { algorithm: EC, exceptCurve: [...SMALL_CURVES, ...WEAK_CURVES] }, phases: OTHER_QV_PHASES, legacyLevel: 'warning',
      message: 'P-384 and larger curves are deprecated after 2028, with disallowance planned after 2032. If the curve is below 384 bits, it is deprecated now and disallowed after 2027.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-ED448', title: 'Ed448', match: { algorithm: ['Ed448'] }, phases: OTHER_QV_PHASES, legacyLevel: 'warning',
      message: 'Ed448 is deprecated after 2028, with disallowance for signing planned after 2032.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-RSA-DH', title: 'RSA or Diffie-Hellman', match: { algorithm: ['RSA', 'DH'], notKeySizeBelow: 2048 }, phases: OTHER_QV_PHASES, legacyLevel: 'warning',
      message: 'RSA and finite-field Diffie-Hellman of 2048 bits or more are deprecated after 2028, with disallowance planned after 2032.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-TLS-GROUPS', title: 'TLS key exchange pinned to classical groups', match: { algorithm: ['TLS'], quantum: ['vulnerable'] }, phases: OTHER_QV_PHASES,
      message: 'Only classical key exchange groups are offered. P-256 is deprecated now and disallowed after 2027; P-384 and larger are deprecated after 2028, with disallowance planned after 2032. Add a hybrid ML-KEM group.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-BELOW-112', title: 'RSA or Diffie-Hellman below 2048 bits', match: { algorithm: ['RSA', 'DH'], keySizeBelow: 2048 }, level: 'error', legacyLevel: 'warning',
      message: 'Disallowed: below 112-bit security. Verifying signatures and recomputing keys for existing data is legacy use.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-EC-BELOW-112', title: 'Elliptic curve below 224 bits', match: { algorithm: EC, curve: WEAK_CURVES }, level: 'error', legacyLevel: 'warning',
      message: 'Disallowed: below 112-bit security. Verifying signatures and recomputing keys for existing data is legacy use.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-DSA', title: 'DSA', match: { algorithm: ['DSA'] }, level: 'error', legacyLevel: 'warning',
      message: 'DSA is disallowed for signing; verifying existing signatures is legacy use. The December 30, 2026 joint statement names it among the most vulnerable algorithms, to be mitigated immediately.', reference: REF.usgStatement,
    },
    {
      id: 'NIST-PAIRING', title: 'Pairing-based cryptography', match: { algorithm: ['BLS', 'Pairing'] }, level: 'error',
      message: 'The December 30, 2026 joint statement by ODNI, ONCD, NSA, CISA and NIST lists pairing-based cryptography among the most vulnerable algorithms, to be mitigated immediately. NIST\'s schedule has no entry for it, so verifying is not exempt as legacy use.', reference: REF.usgStatement,
    },
    {
      id: 'NIST-SHA1-SIGNATURE', title: 'Signature over SHA-1', match: { algorithm: ['RSA', 'ECDSA', 'DSA'], hash: ['SHA-1'], purpose: ['authentication'], notRuleId: ['pem.certificate'] }, level: 'error', legacyLevel: 'warning',
      message: 'SHA-1 is disallowed for signing; verifying existing signatures is legacy use.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-SHA1', title: 'SHA-1', match: { algorithm: ['SHA-1'], notPurpose: ['non-security'] }, phases: HASH_112_PHASES,
      message: 'SHA-1 is deprecated outside signatures, disallowed after 2030, and already disallowed for signing.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-HASH-112', title: 'Hash with 112-bit collision strength', match: { algorithm: HASH_112 }, phases: HASH_112_PHASES,
      message: 'SHA-224, SHA-512/224 and SHA3-224 are deprecated and disallowed for new protection after 2030.', reference: REF.nistTransitions,
    },
    {
      id: 'NIST-MAC-KDF-HASH', title: 'HMAC or key derivation over SHA-1 or a 112-bit hash', match: { algorithm: ['HMAC', 'HKDF', 'PBKDF2'], hash: ['SHA-1', ...HASH_112] }, phases: HASH_112_PHASES,
      message: 'HMAC, HKDF and PBKDF2 over SHA-1 or a 112-bit hash are deprecated and disallowed for new protection after 2030. Use SHA-256 or stronger.', reference: REF.nistTransitions,
    },
  ],
};

export const NIST_IR_8547: PolicyPack = {
  id: 'nist-ir-8547',
  version: '2026-10-final',
  title: 'NIST IR 8547: Transition to Post-Quantum Cryptography Standards (superseded)',
  supersededBy: 'nist-transitions',
  description: 'The October 2026 dates, superseded by NIST on December 30, 2026: use nist-transitions. Kept so that older configurations and results can be reproduced. Quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035 (Tables 2 and 4). 112-bit symmetric strength and SHA-1 are disallowed in 2030 (§4.1.3, Table 8 note 4).',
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
  version: '2026-12',
  title: 'NSA CNSA 2.0',
  description: 'ML-KEM-1024, ML-DSA-87 (or LMS/XMSS for firmware), AES-256 and SHA-384/512 only (SHA3-384/512 for internal hardware functions); any other cipher, hash, MAC or key derivation hash is flagged. "Exclusively use" dates: 2030 for software/firmware signing and networking equipment, 2033 for web browsers, servers and cloud services.',
  scope: 'US National Security Systems and their vendors. Opt in. Uses the 2033 date for general software; set as-of accordingly for other categories.',
  source: { title: 'NSA Commercial National Security Algorithm Suite 2.0 and FAQ', url: 'https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF', verification: 'secondary', retrieved: '2026-12-03', notes: 'Algorithms and parameters confirmed against the CNSA 2.0 table reproduced in NSA PP-26-4956 (December 2026), Appendix Table I. The dates come from secondary summaries of the CNSA 2.0 FAQ, which refused automated download; verify them before relying on them.' },
  rules: [
    { id: 'CNSA-QV', title: 'Quantum-vulnerable public-key algorithm', match: { quantum: ['vulnerable'] }, phases: { disallowedAfter: '2032-12-31', levels: { before: 'warning', deprecated: 'warning', disallowed: 'error' } }, message: 'CNSA 2.0 requires ML-KEM-1024 / ML-DSA-87 exclusively by 2033 for general software and cloud services (2030 for signing and networking).' },
    { id: 'CNSA-AES', title: 'AES below 256 bits', match: { algorithm: ['AES'], keySizeBelow: 256 }, level: 'warning', message: 'CNSA 2.0 requires AES-256.' },
    { id: 'CNSA-CIPHER', title: 'Symmetric cipher other than AES', match: { primitive: ['block-cipher', 'stream-cipher', 'ae'], notAlgorithm: ['AES'] }, level: 'warning', message: 'CNSA 2.0 lists AES-256 as its only symmetric cipher (CNSS Policy 15); ChaCha20, 3DES, Camellia and others are not in the suite.' },
    { id: 'CNSA-HASH', title: 'Hash other than SHA-384 or SHA-512', match: { primitive: ['hash', 'xof'], notAlgorithm: ['SHA-384', 'SHA-512', 'SHA3-384', 'SHA3-512'], notPurpose: ['non-security'] }, level: 'warning', message: 'CNSA 2.0 requires SHA-384 or SHA-512. If this is not a security use (checksum, cache key), suppress it with that reason.' },
    { id: 'CNSA-SHA3', title: 'SHA-3', match: { algorithm: ['SHA3-384', 'SHA3-512'] }, level: 'note', message: 'CNSA 2.0 allows SHA3-384 and SHA3-512 for internal hardware functionality only, such as boot-up integrity checks; use SHA-384 or SHA-512 elsewhere.' },
    { id: 'CNSA-HMAC-HASH', title: 'HMAC over a hash other than SHA-384 or SHA-512', match: { algorithm: ['HMAC'], notHash: ['SHA-384', 'SHA-512'] }, level: 'warning', message: 'CNSA 2.0 requires SHA-384 or SHA-512, including inside HMAC.' },
    { id: 'CNSA-MAC', title: 'MAC outside CNSA 2.0', match: { primitive: ['mac'], notAlgorithm: ['HMAC'] }, level: 'warning', message: 'CNSA 2.0 does not list this MAC; use HMAC with SHA-384 or SHA-512, or AES-256-GCM.' },
    { id: 'CNSA-KDF-HASH', title: 'Key derivation over a hash other than SHA-384 or SHA-512', match: { primitive: ['kdf'], notHash: ['SHA-384', 'SHA-512'] }, level: 'warning', message: 'CNSA 2.0 requires SHA-384 or SHA-512; derive keys with HKDF or PBKDF2 over one of them.' },
    { id: 'CNSA-KDF', title: 'Key derivation built on primitives outside CNSA 2.0', match: { algorithm: ['scrypt', 'bcrypt', 'Argon2'] }, level: 'note', message: 'CNSA 2.0 does not list this function or the primitives it is built on; where CNSA 2.0 applies, use HKDF or PBKDF2 with SHA-384 or SHA-512.' },
    { id: 'CNSA-SLH-DSA', title: 'SLH-DSA', match: { algorithm: ['SLH-DSA'] }, level: 'warning', message: 'CNSA 2.0 lists ML-DSA-87 for signatures, and LMS or XMSS for firmware and software signing; SLH-DSA is not in the suite.' },
    { id: 'CNSA-NON-NIST-KEM', title: 'Post-quantum KEM outside CNSA 2.0', match: { algorithm: ['sntrup761x25519'] }, level: 'warning', message: 'CNSA 2.0 requires ML-KEM-1024; sntrup761 is not a NIST standard.' },
    { id: 'CNSA-PQ-PARAMS', title: 'Post-quantum parameter set below CNSA 2.0', match: { parameterSet: ['ML-KEM-512', 'ML-KEM-768', 'ML-DSA-44', 'ML-DSA-65', 'X25519MLKEM768', 'SecP256r1MLKEM768'] }, level: 'warning', message: 'CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87.' },
  ],
};

export const NSA_IMMEDIATE: PolicyPack = {
  id: 'nsa-pp-26-4956',
  version: '2026-12-v1.0',
  title: 'NSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum',
  description: 'The checks from the advisory that can be read from code and configuration: algorithms its inventory step names as not approved in CNSA 2.0 or CNSA 1.0 (DSA, elliptic curves other than P-384 or P-521, EdDSA, deprecated Diffie-Hellman groups), TLS 1.3, RSA-3072 or P-384 roots, and RFC 10024 hybrids. The advisory sets no new dates; use with cnsa-2.0 for its algorithm table and dates.',
  scope: 'Written for US National Security Systems, the Department of War and the Defense Industrial Base; the advisory says it may be shared broadly. Opt in.',
  source: { title: 'NSA Cybersecurity Advisory PP-26-4956, December 2026, Ver 1.0', url: REF.nsaImmediate.url, verification: 'primary', retrieved: '2026-12-06', notes: 'Read from the published PDF: actions 1-6 and the Appendix (Tables I and II). Pairing-based cryptography, which action 1 also names, is not detected yet.' },
  rules: [
    { id: 'NSA-DSA', title: 'DSA', match: { algorithm: ['DSA'] }, level: 'warning', message: 'DSA is not approved in CNSA 2.0 or CNSA 1.0; inventory and replace it (PP-26-4956 action 1).', reference: REF.nsaImmediate },
    { id: 'NSA-PAIRING', title: 'Pairing-based cryptography', match: { algorithm: ['BLS', 'Pairing'] }, level: 'warning', message: 'Pairing-based cryptography is not approved in CNSA 2.0 or CNSA 1.0; inventory and replace it (PP-26-4956 action 1).', reference: REF.nsaImmediate },
    { id: 'NSA-CURVE', title: 'Elliptic curve other than P-384 or P-521', match: { algorithm: ['ECDH', 'ECDSA'], notCurve: ['P-384', 'P-521'] }, level: 'warning', message: 'Elliptic curves other than P-384 or P-521 are not approved in CNSA 2.0 or CNSA 1.0 (PP-26-4956 action 1); CNSA 1.0 uses P-384 as the interim curve.', reference: REF.nsaImmediate },
    { id: 'NSA-X25519', title: 'X25519 or X448 key exchange', match: { algorithm: ['X25519', 'X448'] }, level: 'warning', message: 'ECDH on a curve other than P-384 or P-521 is not approved in CNSA 2.0 or CNSA 1.0 (PP-26-4956 action 1). For a hybrid, RFC 10024 SecP384r1MLKEM1024 pairs P-384 with ML-KEM-1024.', reference: REF.nsaImmediate },
    { id: 'NSA-EDDSA', title: 'EdDSA', match: { algorithm: ['Ed25519', 'Ed448'] }, level: 'warning', message: 'EdDSA is not approved in CNSA 2.0 or CNSA 1.0 (PP-26-4956 action 1).', reference: REF.nsaImmediate },
    { id: 'NSA-DH-GROUP', title: 'Diffie-Hellman group below 3072 bits', match: { algorithm: ['DH'], keySizeBelow: 3072 }, level: 'warning', message: 'Deprecated Diffie-Hellman group: CNSA 1.0 requires at least a 3072-bit modulus (PP-26-4956 action 1 and Appendix Table II). Remove it from key exchange preferences (action 2).', reference: REF.nsaImmediate },
    { id: 'NSA-RSA-3072', title: 'RSA below 3072 bits', match: { algorithm: ['RSA'], keySizeBelow: 3072 }, level: 'warning', message: 'CNSA 1.0 requires at least 3072-bit RSA, and roots of trust should use RSA-3072 or P-384 as the base size; 2048-bit may be required for legacy support (PP-26-4956 action 3, Appendix Table II).', reference: REF.nsaImmediate },
    { id: 'NSA-TLS-1.3', title: 'TLS minimum version below 1.3', match: { algorithm: ['TLS'], tlsMinVersionBelow: 'TLSv1.3' }, level: 'note', message: 'Move TLS services to TLS 1.3; where that is not possible, use TLS 1.2 with CNSA 1.0 algorithms (PP-26-4956 action 2). Key establishment is configured separately in TLS 1.3.', reference: REF.nsaImmediate },
    { id: 'NSA-TLS-OLD', title: 'TLS minimum version below 1.2', match: { algorithm: ['TLS'], tlsMinVersionBelow: 'TLSv1.2' }, level: 'warning', message: 'Servers that cannot reach TLS 1.2 or 1.3 belong in the mitigation plan (PP-26-4956 actions 2 and 6).', reference: REF.nsaImmediate },
    { id: 'NSA-HYBRID-1024', title: 'Hybrid key exchange below ML-KEM-1024', match: { parameterSet: ['X25519MLKEM768', 'SecP256r1MLKEM768'] }, level: 'note', message: 'A hybrid is in place. For national security systems, CNSA 2.0 requires ML-KEM-1024 (Appendix Table I); of the RFC 10024 groups the advisory points to, SecP384r1MLKEM1024 is the one that uses it.', reference: REF.tlsHybrid },
    { id: 'NSA-QV', title: 'Quantum-vulnerable public-key algorithm', match: { quantum: ['vulnerable'] }, level: 'note', message: 'Inventory it with its owner and product (action 1); replace it with CNSA 2.0 algorithms as products allow (actions 3-5), or isolate and record it in the mitigation plan (action 6).', reference: REF.nsaImmediate },
  ],
};

export const BUILTIN_PACKS: Record<string, PolicyPack> = Object.fromEntries([BASELINE, NIST_TRANSITIONS, OMB_M_26_15, CNSA_2_0, NSA_IMMEDIATE, NIST_IR_8547].map((p) => [p.id, p]));
export const DEFAULT_PACKS = ['pqcshift-baseline', 'nist-transitions'];
