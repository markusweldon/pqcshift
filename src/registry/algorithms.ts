/**
 * The cryptographic registry: one entry per algorithm family PQCShift reasons about. Quantum and
 * classical status are separate questions and are answered separately. Classical status can depend
 * on parameters (RSA-1024 vs RSA-3072), so it is a function of the observed parameters.
 *
 * Sources (verified December 2026):
 * - NIST IR 8547 (final, October 2026): Tables 1-8, transition timelines and security categories.
 * - FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA): final, August 2024.
 * - NIST SP 800-57 Part 1 Rev. 5: classical security strength equivalences.
 * - NIST SP 800-131A: transitions for SHA-1, 3DES and 112-bit parameters.
 */
import type { ClassicalStatus, CryptoParams, Primitive, QuantumStatus, Reference } from '../core/model';

export const REGISTRY_VERSION = '2026.12.2';

export const REF = {
  nistTransitions: { title: 'NIST: Cryptographic Algorithm Transition Timelines (December 30, 2026)', url: 'https://csrc.nist.gov/projects/crypto-transitions/timelines', status: 'final' },
  usgStatement: { title: 'ODNI, ONCD, NSA, CISA and NIST: Follow-Up Joint Statement on Post Quantum Cryptography (December 30, 2026)', url: 'https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography', status: 'guidance' },
  pairingCurves: { title: 'IRTF draft-irtf-cfrg-pairing-friendly-curves: Pairing-Friendly Curves', url: 'https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/', status: 'draft' },
  ir8547: { title: 'NIST IR 8547: Transition to Post-Quantum Cryptography Standards (final, October 2026)', url: 'https://doi.org/10.6028/NIST.IR.8547', status: 'final' },
  fips203: { title: 'FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)', url: 'https://doi.org/10.6028/NIST.FIPS.203', status: 'final' },
  fips204: { title: 'FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)', url: 'https://doi.org/10.6028/NIST.FIPS.204', status: 'final' },
  fips205: { title: 'FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)', url: 'https://doi.org/10.6028/NIST.FIPS.205', status: 'final' },
  sp800227: { title: 'NIST SP 800-227: Recommendations for Key-Encapsulation Mechanisms', url: 'https://csrc.nist.gov/pubs/sp/800/227/final', status: 'final' },
  sp80057: { title: 'NIST SP 800-57 Part 1 Rev. 5: Recommendation for Key Management', url: 'https://doi.org/10.6028/NIST.SP.800-57pt1r5', status: 'final' },
  sp800131a: { title: 'NIST SP 800-131A: Transitioning the Use of Cryptographic Algorithms and Key Lengths', url: 'https://csrc.nist.gov/pubs/sp/800/131/a/r2/final', status: 'final' },
  nccoe: { title: 'NIST NCCoE: Migration to Post-Quantum Cryptography', url: 'https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc', status: 'guidance' },
  rfc8996: { title: 'RFC 8996: Deprecating TLS 1.0 and TLS 1.1', url: 'https://www.rfc-editor.org/rfc/rfc8996', status: 'final' },
  tlsHybrid: { title: 'RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3', url: 'https://www.rfc-editor.org/rfc/rfc10024', status: 'final' },
  nsaImmediate: { title: 'NSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (December 2026)', url: 'https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF', status: 'guidance' },
  joseMlDsa: { title: 'IETF draft-ietf-cose-dilithium: ML-DSA for JOSE and COSE', url: 'https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/', status: 'draft' },
  rfc6151: { title: 'RFC 6151: Updated Security Considerations for MD5', url: 'https://www.rfc-editor.org/rfc/rfc6151', status: 'final' },
  rfc7465: { title: 'RFC 7465: Prohibiting RC4 Cipher Suites', url: 'https://www.rfc-editor.org/rfc/rfc7465', status: 'final' },
  opensshPq: { title: 'OpenSSH: post-quantum cryptography', url: 'https://www.openssh.com/pq.html', status: 'guidance' },
  shattered: { title: 'SHA-1 chosen-prefix collisions (SHAttered, Shambles)', url: 'https://shattered.io/', status: 'guidance' },
} satisfies Record<string, Reference>;

export interface ClassicalVerdict {
  status: ClassicalStatus;
  reason: string;
  bits?: number;
}

export interface AlgorithmEntry {
  id: string;
  /** CycloneDX 1.7 algorithmFamily enum value, when one fits. */
  cdxFamily?: string;
  primitive: Primitive;
  quantum: QuantumStatus;
  quantumReason: string;
  classical: (p: CryptoParams) => ClassicalVerdict;
  /** NIST PQC security category (IR 8547 Table 1) as a function of parameters; 0 for Shor-vulnerable. */
  nistLevel?: (p: CryptoParams) => number | undefined;
  references: Reference[];
  oid?: string;
}

const SHOR = 'Shor\'s algorithm on a cryptographically relevant quantum computer recovers the private key (NIST IR 8547 §4.1).';
const SHOR_PAIRING = 'Pairing-based cryptography rests on discrete logarithms, which Shor\'s algorithm solves on a cryptographically relevant quantum computer.';
const acceptable = (reason: string, bits?: number): ClassicalVerdict => ({ status: 'acceptable', reason, bits });

/** SP 800-57 Table 2 equivalences for RSA and finite-field DH modulus sizes. */
/** Broken cipher families: how they appear in a cipher string, and the names that exclude all of them. */
const WEAK_SUITE_FAMILIES: [string, RegExp, string[]][] = [
  ['RC4', /RC4/i, ['RC4']], ['DES', /DES/i, ['DES', '3DES']], ['MD5', /MD5/i, ['MD5']], ['NULL', /^e?NULL|-NULL-/i, ['NULL', 'eNULL']], ['EXPORT', /^EXP|EXPORT/i, ['EXP', 'EXPORT']],
];

/**
 * Broken cipher families an OpenSSL-style cipher string enables. `!X` removes X for good, even if an
 * earlier or later entry adds it (OpenSSL semantics), so a family excluded with `!` is not reported.
 */
export function weakSuites(ciphers: string): string[] {
  const tokens = ciphers.split(/[:\s,]+/).filter(Boolean);
  const banned = new Set(tokens.filter((t) => t.startsWith('!')).map((t) => t.slice(1).toUpperCase()));
  const added = tokens.filter((t) => !/^[!-]/.test(t)).flatMap((t) => t.replace(/^\+/, '').split('+'));
  return WEAK_SUITE_FAMILIES.filter(([, re, names]) => added.some((t) => re.test(t)) && !names.some((n) => banned.has(n.toUpperCase()))).map(([name]) => name);
}

export function ifcBits(modulus?: number): number | undefined {
  if (!modulus) return undefined;
  if (modulus >= 15360) return 256;
  if (modulus >= 7680) return 192;
  if (modulus >= 3072) return 128;
  if (modulus >= 2048) return 112;
  if (modulus >= 1024) return 80;
  return undefined;
}

function ifc(name: string) {
  return (p: CryptoParams): ClassicalVerdict => {
    if (!p.keySize) return { status: 'unknown', reason: `${name} modulus size not resolved from the source.` };
    const bits = ifcBits(p.keySize);
    if (bits === undefined)
      return { status: 'broken', reason: `${name}-${p.keySize} is below 1024 bits; public academic records have reached 829-bit factoring and 795-bit discrete logarithms (2019-2020).` };
    if (bits < 112) return { status: 'weak', reason: `${name}-${p.keySize} gives about ${bits} bits of security, below the 112-bit minimum (SP 800-131A).`, bits };
    return acceptable(`${name}-${p.keySize} gives about ${bits} bits of classical security.`, bits);
  };
}

/** Curve bits (SP 800-57: n/2). Unknown curves stay unknown. */
const CURVE_BITS: Record<string, number> = {
  'P-192': 96,
  'P-224': 112,
  'P-256': 128,
  'P-384': 192,
  'P-521': 256,
  secp256k1: 128,
  'brainpoolP256r1': 128,
  'brainpoolP384r1': 192,
  'brainpoolP512r1': 256,
  Curve25519: 128,
  Curve448: 224,
};

function ecc(name: string) {
  return (p: CryptoParams): ClassicalVerdict => {
    if (!p.curve) return { status: 'unknown', reason: `${name} curve not resolved from the source.` };
    const bits = CURVE_BITS[p.curve];
    if (bits === undefined) return { status: 'unknown', reason: `${name} on ${p.curve}: curve not in the registry.` };
    if (bits < 112) return { status: 'weak', reason: `${name} on ${p.curve} gives about ${bits} bits, below the 112-bit minimum.`, bits };
    return acceptable(`${name} on ${p.curve} gives about ${bits} bits of classical security.`, bits);
  };
}

/**
 * Pairing-friendly curves of about 254 to 256 bits give at most 100 bits since the exTNFS attacks (IRTF
 * draft). Larger ones have higher published estimates, but the US government ranks all pairing-based
 * cryptography among the most vulnerable, so none counts as acceptable.
 */
function pairingClassical(p: CryptoParams): ClassicalVerdict {
  const stated = 'The US government lists pairing-based cryptography among the most vulnerable algorithms, to be mitigated immediately (joint statement, December 30, 2026).';
  if (p.curve === 'BN254' || p.curve === 'BN256') return { status: 'weak', reason: `${p.curve} gives no more than about 100 bits of security, below the 112-bit minimum. ${stated}`, bits: 100 };
  return { status: 'weak', reason: stated };
}

const ML_KEM_LEVEL: Record<string, number> = { 'ML-KEM-512': 1, 'ML-KEM-768': 3, 'ML-KEM-1024': 5 };
const ML_DSA_LEVEL: Record<string, number> = { 'ML-DSA-44': 2, 'ML-DSA-65': 3, 'ML-DSA-87': 5 };

function slhLevel(p: CryptoParams): number | undefined {
  const m = /-(128|192|256)[sf]?$/i.exec(p.parameterSet ?? '');
  return m ? ({ '128': 1, '192': 3, '256': 5 } as const)[m[1] as '128' | '192' | '256'] : undefined;
}

function aesClassical(p: CryptoParams): ClassicalVerdict {
  if (p.mode === 'ecb') return { status: 'broken', reason: 'ECB mode encrypts equal blocks to equal ciphertext and leaks data patterns.', bits: p.keySize };
  if (!p.keySize) return { status: 'unknown', reason: 'AES key size not resolved from the source.' };
  return acceptable(`AES-${p.keySize}${p.mode ? `-${p.mode.toUpperCase()}` : ''}.`, p.keySize);
}

const HASH_BITS: Record<string, number> = {
  'SHA-224': 112,
  'SHA-256': 128,
  'SHA-384': 192,
  'SHA-512': 256,
  'SHA-512/224': 112,
  'SHA-512/256': 128,
  'SHA3-224': 112,
  'SHA3-256': 128,
  'SHA3-384': 192,
  'SHA3-512': 256,
  SHAKE128: 128,
  SHAKE256: 256,
};
/** IR 8547 Table 8: collision security category. */
const HASH_LEVEL: Record<string, number> = { 'SHA-256': 2, 'SHA-512/256': 2, 'SHA-384': 4, 'SHA-512': 5, 'SHA3-256': 2, 'SHA3-384': 4, 'SHA3-512': 5, SHAKE128: 2, SHAKE256: 5 };

function hashEntry(id: string, family: string, primitive: Primitive = 'hash'): AlgorithmEntry {
  const bits = HASH_BITS[id];
  return {
    id,
    cdxFamily: family,
    primitive,
    quantum: 'reduced',
    quantumReason: 'Grover-type attacks give at most a quadratic speedup; NIST IR 8547 §4.1.3 treats approved hashes as significantly less vulnerable than public-key schemes.',
    classical: () =>
      bits !== undefined && bits <= 112
        ? { status: 'acceptable', reason: `${id} gives ${bits} bits of collision resistance; NIST has deprecated it and disallows it for new protection after 2030.`, bits }
        : acceptable(`${id} gives ${bits ?? 'at least 128'} bits of collision resistance.`, bits),
    nistLevel: () => HASH_LEVEL[id],
    references: [REF.ir8547],
  };
}

const entries: AlgorithmEntry[] = [
  // ---- Quantum-vulnerable public-key (IR 8547 Tables 2 and 4) ----
  { id: 'RSA', cdxFamily: 'RSASSA-PKCS1', primitive: 'signature', quantum: 'vulnerable', quantumReason: SHOR, classical: ifc('RSA'), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547, REF.sp80057], oid: '1.2.840.113549.1.1.1' },
  { id: 'DSA', cdxFamily: 'DSA', primitive: 'signature', quantum: 'vulnerable', quantumReason: SHOR, classical: (p) => ({ status: 'weak', reason: 'DSA is no longer approved for signature generation (FIPS 186-5); verification only.', bits: ifcBits(p.keySize) }), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547], oid: '1.2.840.10040.4.1' },
  { id: 'DH', cdxFamily: 'FFDH', primitive: 'key-agree', quantum: 'vulnerable', quantumReason: SHOR, classical: ifc('DH'), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547] },
  { id: 'ECDSA', cdxFamily: 'ECDSA', primitive: 'signature', quantum: 'vulnerable', quantumReason: SHOR, classical: ecc('ECDSA'), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547], oid: '1.2.840.10045.2.1' },
  { id: 'ECDH', cdxFamily: 'ECDH', primitive: 'key-agree', quantum: 'vulnerable', quantumReason: SHOR, classical: ecc('ECDH'), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547] },
  { id: 'EC', cdxFamily: undefined, primitive: 'unknown', quantum: 'vulnerable', quantumReason: SHOR, classical: ecc('EC'), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547], oid: '1.2.840.10045.2.1' },
  { id: 'BLS', cdxFamily: 'BLS', primitive: 'signature', quantum: 'vulnerable', quantumReason: SHOR_PAIRING, classical: pairingClassical, nistLevel: () => 0, references: [REF.usgStatement, REF.pairingCurves] },
  { id: 'Pairing', cdxFamily: undefined, primitive: 'other', quantum: 'vulnerable', quantumReason: SHOR_PAIRING, classical: pairingClassical, nistLevel: () => 0, references: [REF.usgStatement, REF.pairingCurves] },
  { id: 'Ed25519', cdxFamily: 'EdDSA', primitive: 'signature', quantum: 'vulnerable', quantumReason: SHOR, classical: () => acceptable('Ed25519 gives about 128 bits of classical security.', 128), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547], oid: '1.3.101.112' },
  { id: 'Ed448', cdxFamily: 'EdDSA', primitive: 'signature', quantum: 'vulnerable', quantumReason: SHOR, classical: () => acceptable('Ed448 gives about 224 bits of classical security.', 224), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547], oid: '1.3.101.113' },
  { id: 'X25519', cdxFamily: 'ECDH', primitive: 'key-agree', quantum: 'vulnerable', quantumReason: SHOR, classical: () => acceptable('X25519 gives about 128 bits of classical security.', 128), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547], oid: '1.3.101.110' },
  { id: 'X448', cdxFamily: 'ECDH', primitive: 'key-agree', quantum: 'vulnerable', quantumReason: SHOR, classical: () => acceptable('X448 gives about 224 bits of classical security.', 224), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547], oid: '1.3.101.111' },

  // ---- Post-quantum (FIPS 203/204/205; IR 8547 Tables 3 and 5) ----
  { id: 'ML-KEM', cdxFamily: 'ML-KEM', primitive: 'kem', quantum: 'resistant', quantumReason: 'FIPS 203 module-lattice KEM, approved post-quantum key establishment (IR 8547 Table 5).', classical: (p) => acceptable(`${p.parameterSet ?? 'ML-KEM'}; NIST recommends ML-KEM-768 as the default parameter set.`), nistLevel: (p) => ML_KEM_LEVEL[p.parameterSet ?? ''], references: [REF.fips203, REF.ir8547] },
  { id: 'ML-DSA', cdxFamily: 'ML-DSA', primitive: 'signature', quantum: 'resistant', quantumReason: 'FIPS 204 module-lattice signature, approved post-quantum signature (IR 8547 Table 3).', classical: (p) => acceptable(`${p.parameterSet ?? 'ML-DSA'}.`), nistLevel: (p) => ML_DSA_LEVEL[p.parameterSet ?? ''], references: [REF.fips204, REF.ir8547] },
  { id: 'SLH-DSA', cdxFamily: 'SLH-DSA', primitive: 'signature', quantum: 'resistant', quantumReason: 'FIPS 205 stateless hash-based signature, approved post-quantum signature (IR 8547 Table 3).', classical: (p) => acceptable(`${p.parameterSet ?? 'SLH-DSA'}.`), nistLevel: slhLevel, references: [REF.fips205, REF.ir8547] },
  { id: 'sntrup761x25519', cdxFamily: 'other', primitive: 'kem', quantum: 'hybrid', quantumReason: 'SSH hybrid key exchange: Streamlined NTRU Prime sntrup761 with X25519. Secure while either holds, but sntrup761 is not a NIST standard.', classical: () => acceptable('X25519 plus sntrup761.', 128), nistLevel: () => 0, references: [REF.opensshPq] },
  { id: 'MLDSA44-Ed25519', cdxFamily: 'ML-DSA', primitive: 'signature', quantum: 'hybrid', quantumReason: 'Hybrid signature: forging it requires breaking both ML-DSA-44 and Ed25519.', classical: () => acceptable('Ed25519 plus ML-DSA-44.', 128), nistLevel: () => 2, references: [REF.fips204, REF.opensshPq] },
  { id: 'MLDSA87-P384', cdxFamily: 'ML-DSA', primitive: 'signature', quantum: 'hybrid', quantumReason: 'Hybrid signature: forging it requires breaking both ML-DSA-87 and ECDSA P-384.', classical: () => acceptable('ECDSA P-384 plus ML-DSA-87.', 192), nistLevel: () => 5, references: [REF.fips204, REF.opensshPq] },
  { id: 'X25519MLKEM768', cdxFamily: 'ML-KEM', primitive: 'kem', quantum: 'hybrid', quantumReason: 'Hybrid ECDHE-MLKEM group: the shared secret stays secure while either X25519 or ML-KEM-768 holds (IR 8547 §3.2.1).', classical: () => acceptable('X25519 plus ML-KEM-768.', 128), nistLevel: () => 3, references: [REF.tlsHybrid, REF.ir8547] },
  { id: 'SecP256r1MLKEM768', cdxFamily: 'ML-KEM', primitive: 'kem', quantum: 'hybrid', quantumReason: 'Hybrid ECDHE-MLKEM group (P-256 plus ML-KEM-768).', classical: () => acceptable('P-256 plus ML-KEM-768.', 128), nistLevel: () => 3, references: [REF.tlsHybrid, REF.ir8547] },
  { id: 'SecP384r1MLKEM1024', cdxFamily: 'ML-KEM', primitive: 'kem', quantum: 'hybrid', quantumReason: 'Hybrid ECDHE-MLKEM group (P-384 plus ML-KEM-1024).', classical: () => acceptable('P-384 plus ML-KEM-1024.', 192), nistLevel: () => 5, references: [REF.tlsHybrid, REF.ir8547] },

  // ---- Symmetric ciphers (IR 8547 Tables 6-7) ----
  { id: 'AES', cdxFamily: 'AES', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Grover gives at most a quadratic key-search speedup; AES-128 meets PQC category 1, AES-256 category 5 (IR 8547 Table 6).', classical: aesClassical, nistLevel: (p) => (p.keySize === 128 ? 1 : p.keySize === 192 ? 3 : p.keySize === 256 ? 5 : undefined), references: [REF.ir8547] },
  { id: 'ChaCha20-Poly1305', cdxFamily: 'ChaCha20', primitive: 'ae', quantum: 'reduced', quantumReason: '256-bit key; Grover-type attacks leave a large margin.', classical: () => acceptable('ChaCha20-Poly1305 with a 256-bit key.', 256), nistLevel: () => 5, references: [REF.ir8547] },
  { id: 'XSalsa20-Poly1305', cdxFamily: 'Salsa20', primitive: 'ae', quantum: 'reduced', quantumReason: '256-bit key; Grover-type attacks leave a large margin.', classical: () => acceptable('XSalsa20-Poly1305 with a 256-bit key.', 256), nistLevel: () => 5, references: [] },
  { id: 'ChaCha20', cdxFamily: 'ChaCha20', primitive: 'stream-cipher', quantum: 'reduced', quantumReason: '256-bit key; Grover-type attacks leave a large margin.', classical: () => acceptable('ChaCha20 with a 256-bit key; pair it with a MAC.', 256), nistLevel: () => 5, references: [] },
  { id: '3DES', cdxFamily: '3DES', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Symmetric; quantum attacks are not the issue.', classical: () => ({ status: 'broken', reason: 'Triple DES has a 64-bit block (Sweet32) and is disallowed for encryption after 2023 (SP 800-131A).', bits: 112 }), references: [REF.sp800131a] },
  { id: 'DES', cdxFamily: 'DES', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Symmetric; quantum attacks are not the issue.', classical: () => ({ status: 'broken', reason: 'DES has a 56-bit key; exhaustive search is practical.', bits: 56 }), references: [REF.sp800131a] },
  { id: 'RC4', cdxFamily: 'RC4', primitive: 'stream-cipher', quantum: 'reduced', quantumReason: 'Symmetric; quantum attacks are not the issue.', classical: () => ({ status: 'broken', reason: 'RC4 keystream biases are practically exploitable (RFC 7465).' }), references: [REF.rfc7465] },
  { id: 'RC2', cdxFamily: 'RC2', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Symmetric; quantum attacks are not the issue.', classical: () => ({ status: 'broken', reason: 'RC2 is obsolete with known related-key attacks and a 64-bit block.' }), references: [] },
  { id: 'Blowfish', cdxFamily: 'Blowfish', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Symmetric; quantum attacks are not the issue.', classical: () => ({ status: 'weak', reason: 'Blowfish has a 64-bit block (Sweet32-style birthday attacks).' }), references: [] },

  { id: 'CAMELLIA', cdxFamily: 'CAMELLIA', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Symmetric; Grover-type speedups only.', classical: (p) => (p.mode === 'ecb' ? { status: 'broken', reason: 'ECB mode leaks data patterns.' } : acceptable('Camellia (not NIST-approved; fine outside FIPS scope).')), references: [] },
  { id: 'SM4', cdxFamily: 'SM4', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Symmetric; Grover-type speedups only.', classical: (p) => (p.mode === 'ecb' ? { status: 'broken', reason: 'ECB mode leaks data patterns.' } : acceptable('SM4 (not NIST-approved).')), references: [] },
  { id: 'SEED', cdxFamily: 'SEED', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Symmetric; Grover-type speedups only.', classical: () => acceptable('SEED (not NIST-approved).'), references: [] },
  { id: 'CAST5', cdxFamily: 'CAST5', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Symmetric; quantum attacks are not the issue.', classical: () => ({ status: 'weak', reason: 'CAST5 has a 64-bit block (birthday attacks after modest data volumes).' }), references: [] },
  { id: 'IDEA', cdxFamily: 'IDEA', primitive: 'block-cipher', quantum: 'reduced', quantumReason: 'Symmetric; quantum attacks are not the issue.', classical: () => ({ status: 'weak', reason: 'IDEA has a 64-bit block and weak-key classes.' }), references: [] },

  // ---- Hashes (IR 8547 Table 8) ----
  { id: 'MD5', cdxFamily: 'MD5', primitive: 'hash', quantum: 'reduced', quantumReason: 'Hash; quantum attacks are not the issue.', classical: () => ({ status: 'broken', reason: 'MD5 collisions are practical (RFC 6151); never use it for signatures, integrity against attackers or passwords.' }), references: [REF.rfc6151] },
  { id: 'MD4', cdxFamily: 'MD4', primitive: 'hash', quantum: 'reduced', quantumReason: 'Hash; quantum attacks are not the issue.', classical: () => ({ status: 'broken', reason: 'MD4 is completely broken.' }), references: [] },
  { id: 'SHA-1', cdxFamily: 'SHA-1', primitive: 'hash', quantum: 'reduced', quantumReason: 'Hash; quantum attacks are not the issue.', classical: () => ({ status: 'broken', reason: 'SHA-1 chosen-prefix collisions are practical; NIST disallows it for signing now and for every other use after 2030.', bits: 63 }), nistLevel: () => 0, references: [REF.nistTransitions, REF.ir8547, REF.shattered] },
  { id: 'RIPEMD-160', cdxFamily: 'RIPEMD', primitive: 'hash', quantum: 'reduced', quantumReason: 'Hash; quantum attacks are not the issue.', classical: () => ({ status: 'weak', reason: 'RIPEMD-160 has an 80-bit collision bound and is not NIST-approved.', bits: 80 }), references: [] },
  hashEntry('SHA-224', 'SHA-2'),
  hashEntry('SHA-256', 'SHA-2'),
  hashEntry('SHA-384', 'SHA-2'),
  hashEntry('SHA-512', 'SHA-2'),
  hashEntry('SHA-512/224', 'SHA-2'),
  hashEntry('SHA-512/256', 'SHA-2'),
  hashEntry('SHA3-224', 'SHA-3'),
  hashEntry('SHA3-256', 'SHA-3'),
  hashEntry('SHA3-384', 'SHA-3'),
  hashEntry('SHA3-512', 'SHA-3'),
  hashEntry('SHAKE128', 'SHA-3', 'xof'),
  hashEntry('SHAKE256', 'SHA-3', 'xof'),
  { id: 'BLAKE2', cdxFamily: 'BLAKE2', primitive: 'hash', quantum: 'reduced', quantumReason: 'Hash; Grover-type attacks only.', classical: () => acceptable('BLAKE2 (not NIST-approved; fine outside FIPS scope).'), references: [] },

  // ---- MAC, KDF, password hashing ----
  {
    id: 'HMAC', cdxFamily: 'HMAC', primitive: 'mac', quantum: 'reduced', quantumReason: 'MAC; security rests on the key length and hash, with Grover-type speedups only.',
    classical: (p) => (p.hash === 'MD5' || p.hash === 'SHA-1' ? acceptable(`HMAC-${p.hash} is not broken as a MAC, but ${p.hash} is deprecated; prefer HMAC-SHA-256.`) : acceptable(`HMAC${p.hash ? `-${p.hash}` : ''}.`)),
    references: [REF.ir8547],
  },
  { id: 'UMAC', cdxFamily: 'other', primitive: 'mac', quantum: 'reduced', quantumReason: 'MAC; Grover-type speedups only.', classical: (p) => (p.parameterSet === 'UMAC-64' ? { status: 'weak', reason: 'UMAC-64 has a 64-bit tag; prefer UMAC-128 or HMAC-SHA-256.' } : acceptable('UMAC-128.')), references: [] },
  { id: 'HKDF', cdxFamily: 'HKDF', primitive: 'kdf', quantum: 'reduced', quantumReason: 'KDF; Grover-type speedups only.', classical: (p) => acceptable(`HKDF${p.hash ? `-${p.hash}` : ''}.`), references: [REF.ir8547] },
  {
    id: 'PBKDF2', cdxFamily: 'PBKDF2', primitive: 'kdf', quantum: 'reduced', quantumReason: 'Password KDF; quantum attacks are not the issue.',
    classical: (p) =>
      p.iterations !== undefined && p.iterations < 100_000
        ? { status: 'weak', reason: `PBKDF2 with ${p.iterations.toLocaleString('en-US')} iterations is cheap to brute-force; OWASP recommends 600,000 for HMAC-SHA-256.` }
        : p.hash === 'MD5' || p.hash === 'SHA-1'
          ? { status: 'weak', reason: `PBKDF2-HMAC-${p.hash}: use SHA-256 or a memory-hard function.` }
          : acceptable(`PBKDF2${p.hash ? `-HMAC-${p.hash}` : ''}${p.iterations ? ` with ${p.iterations.toLocaleString('en-US')} iterations` : ''}.`),
    references: [],
  },
  { id: 'scrypt', cdxFamily: 'scrypt', primitive: 'kdf', quantum: 'reduced', quantumReason: 'Memory-hard password KDF; quantum attacks are not the issue.', classical: () => acceptable('scrypt (memory-hard).'), references: [] },
  { id: 'bcrypt', cdxFamily: 'bcrypt', primitive: 'kdf', quantum: 'reduced', quantumReason: 'Password hash; quantum attacks are not the issue.', classical: () => acceptable('bcrypt (truncates passwords at 72 bytes).'), references: [] },
  { id: 'Argon2', cdxFamily: 'Argon2', primitive: 'kdf', quantum: 'reduced', quantumReason: 'Memory-hard password hash; quantum attacks are not the issue.', classical: () => acceptable('Argon2.'), references: [] },
  { id: 'Fernet', cdxFamily: 'AES', primitive: 'ae', quantum: 'reduced', quantumReason: 'AES-128-CBC with HMAC-SHA256; AES-128 meets PQC category 1 (IR 8547 Table 6).', classical: () => acceptable('Fernet (AES-128-CBC + HMAC-SHA256).', 128), nistLevel: () => 1, references: [REF.ir8547] },

  // ---- JOSE "none" ----
  { id: 'none', primitive: 'signature', quantum: 'unknown', quantumReason: 'No cryptography is applied.', classical: () => ({ status: 'broken', reason: 'JWS "alg": "none" means the token is not signed: anyone can forge it.' }), references: [] },

  // ---- Protocols ----
  {
    id: 'TLS', primitive: 'other', quantum: 'unknown', quantumReason: 'Key exchange is negotiated at runtime; the source does not show whether a hybrid post-quantum group is offered.',
    classical: (p) => {
      const v = p.tlsMinVersion;
      if (v && /^(SSLv2|SSLv3|TLSv1(\.0)?|TLSv1\.1)$/i.test(v)) return { status: 'weak', reason: `${v} is deprecated (RFC 8996); require TLS 1.2 or later.` };
      const enabled = p.tlsCiphers ? weakSuites(p.tlsCiphers) : [];
      if (enabled.length) return { status: 'weak', reason: `The cipher list enables broken suites (${enabled.join(', ')}).` };
      if (v || p.tlsCiphers) return acceptable('TLS configuration within current minimums.');
      if (p.tlsGroups?.length) return acceptable(`Key exchange groups as configured: ${p.tlsGroups.join(', ')}.`);
      return { status: 'unknown', reason: 'TLS options use library defaults.' };
    },
    references: [REF.rfc8996, REF.tlsHybrid],
  },
];

export const REGISTRY: ReadonlyMap<string, AlgorithmEntry> = new Map(entries.map((e) => [e.id, e]));

export function lookup(id: string | undefined): AlgorithmEntry | undefined {
  return id ? REGISTRY.get(id) : undefined;
}
