/**
 * The canonical model. Every other module speaks these types: detectors produce Observations,
 * the classifier turns them into Findings, and exporters, policies and the migration engine read
 * Findings. Nothing here holds secret material: keys, passwords and tokens are never captured.
 */

/** Bumped when the shape of ScanResult changes incompatibly. */
export const SCAN_FORMAT = 'pqcshift/scan/v1' as const;

export type Language = 'javascript' | 'typescript' | 'python' | 'java' | 'go' | 'pem' | 'ssh' | 'webserver' | 'manifest';

/** CycloneDX 1.7 primitives, so the CBOM export needs no translation table. */
export type Primitive =
  | 'signature'
  | 'key-agree'
  | 'kem'
  | 'pke'
  | 'block-cipher'
  | 'stream-cipher'
  | 'ae'
  | 'hash'
  | 'xof'
  | 'mac'
  | 'kdf'
  | 'drbg'
  | 'key-wrap'
  | 'combiner'
  | 'other'
  | 'unknown';

/** What the code does with the algorithm at this call site (CycloneDX cryptoFunctions, plus a few). */
export type Operation =
  | 'keygen'
  | 'key-import'
  | 'sign'
  | 'verify'
  | 'encrypt'
  | 'decrypt'
  | 'digest'
  | 'tag'
  | 'keyderive'
  | 'key-agree'
  | 'encapsulate'
  | 'decapsulate'
  | 'configure'
  | 'other';

/**
 * Why the code uses cryptography, as far as the source proves it. `unknown` is a first-class answer:
 * a finding with unknown purpose never gets an automatic post-quantum target.
 */
export type Purpose =
  | 'authentication' // digital signatures, JWT/JWS signing and verification
  | 'key-establishment' // key agreement, key encapsulation, key transport
  | 'data-encryption' // encrypting data with a symmetric or asymmetric cipher
  | 'integrity' // hashing or MAC for integrity
  | 'password-storage'
  | 'key-derivation'
  | 'transport-security' // TLS configuration
  | 'non-security' // declared non-security use, e.g. usedforsecurity=False
  | 'unknown';

/**
 * Quantum status, kept apart from classical status.
 * - vulnerable: broken by Shor's algorithm on a cryptographically relevant quantum computer.
 * - resistant: designed or believed to resist known quantum attacks at its parameter set.
 * - reduced: Grover-type speedup only; resistant at adequate key or output sizes.
 * - hybrid: combines a vulnerable and a resistant component; secure while either holds.
 * - unknown: algorithm or parameters unresolved.
 */
export type QuantumStatus = 'vulnerable' | 'resistant' | 'reduced' | 'hybrid' | 'unknown';

/**
 * Classical (conventional) status, independent of quantum computers.
 * - broken: practical attacks exist today (MD5 collisions, DES, RC4, ECB for structured data...).
 * - weak: below current minimums (RSA-1024, TLS 1.0, SHA-1 signatures...).
 * - acceptable: meets current minimums.
 * - unknown: parameters unresolved.
 */
export type ClassicalStatus = 'broken' | 'weak' | 'acceptable' | 'unknown';

/** How the algorithm at a call site was established. */
export type Resolution =
  | 'resolved' // literal or constant-propagated value in the source
  | 'api-implied' // fixed by the API itself (hashlib.sha1, Ed25519PrivateKey.generate)
  | 'library-default' // the call omits it and the library documents a default
  | 'unresolved'; // dynamic: environment, argument, computed value

export type Confidence = 'high' | 'medium' | 'low';

/** Where the evidence came from, strongest first. */
export type EvidenceKind = 'ast-call' | 'ast-config' | 'pem-object' | 'config-file' | 'manifest' | 'text-match';

export type CodeScope = 'production' | 'test' | 'example' | 'vendored';

export interface SourceLocation {
  /** Repository-relative, forward slashes. */
  path: string;
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;
}

export interface LibraryRef {
  name: string;
  /** Package URL type: pkg:npm, pkg:pypi, pkg:maven (name is group/artifact), pkg:golang (name is the module path). */
  ecosystem: 'npm' | 'pypi' | 'maven' | 'golang' | 'builtin';
  version?: string;
}

/** Parameters, all optional. Never key material. */
export interface CryptoParams {
  keySize?: number;
  curve?: string;
  mode?: string;
  padding?: string;
  hash?: string;
  parameterSet?: string;
  /** For TLS: protocol versions, groups and cipher-suite strings as configured. */
  tlsMinVersion?: string;
  tlsMaxVersion?: string;
  tlsGroups?: string[];
  tlsCiphers?: string;
  iterations?: number;
  outputLength?: number;
}

/** A raw detection, before classification. Produced by detectors; consumed by the classifier. */
export interface Observation {
  ruleId: string;
  ruleVersion: number;
  location: SourceLocation;
  language: Language;
  evidence: EvidenceKind;
  /** The call or construct as written, e.g. `crypto.createSign("RSA-SHA256")` (trimmed, single line). */
  snippet: string;
  /** Fully resolved API, e.g. `crypto.createSign` or `cryptography.hazmat...rsa.generate_private_key`. */
  api: string;
  library: LibraryRef;
  /** Algorithm as written or implied, e.g. "RSA-SHA256", "aes-128-ecb", "RS256". */
  algorithmRaw?: string;
  /** Registry id after normalization, e.g. "RSA". Undefined when unresolved. */
  algorithm?: string;
  params: CryptoParams;
  operation: Operation;
  purpose: Purpose;
  resolution: Resolution;
  confidence: Confidence;
  notes: string[];
  /** X.509 metadata, for certificates found in PEM files. Public data only. */
  certificate?: CertificateInfo;
}

export interface CertificateInfo {
  subject: string;
  issuer: string;
  serialNumber: string;
  /** ISO-8601. */
  notValidBefore: string;
  notValidAfter: string;
  /** SHA-256 over the DER encoding, lowercase hex. */
  sha256: string;
  selfSigned: boolean;
}

export interface Finding extends Observation {
  /** Stable across line moves; changes when the rule, file, algorithm or code text changes. */
  fingerprint: string;
  /** Short display id, derived from the fingerprint. */
  id: string;
  primitive: Primitive;
  quantum: QuantumStatus;
  classical: ClassicalStatus;
  /** Why the statuses are what they are, in one line each. */
  quantumReason: string;
  classicalReason: string;
  scope: CodeScope;
  /** Bits of classical security, when known (NIST SP 800-57 equivalences). */
  classicalSecurityBits?: number;
  /** NIST PQC security category 1-5 for resistant algorithms, 0 for vulnerable ones. */
  nistQuantumLevel?: number;
  migration: MigrationAdvice;
  policy: PolicyResult[];
  /** Set when a suppression in the config matched. */
  suppressed?: { reason: string; expires?: string };
}

export type MigrationAction =
  | 'replace-now' // classically broken or weak: fix regardless of quantum timelines
  | 'migrate-pqc' // quantum-vulnerable with a known purpose: plan a PQC migration
  | 'enable-hybrid' // transport: enable a hybrid PQ key exchange
  | 'strengthen' // keep the family, raise parameters (AES-128 to AES-256 under CNSA 2.0)
  | 'retain' // appropriate today and against known quantum attacks
  | 'investigate' // purpose or algorithm unresolved: no automatic target
  | 'none';

export interface MigrationAdvice {
  action: MigrationAction;
  summary: string;
  /** Candidate targets, only when the purpose is established. */
  targets: string[];
  preconditions: string[];
  steps: string[];
  validation: string[];
  interoperability: string[];
  rollback: string[];
  references: Reference[];
  openQuestions: string[];
  /** When a safe migration cannot be established from the evidence. */
  expertReview: boolean;
}

export interface Reference {
  title: string;
  url: string;
  status?: 'final' | 'draft' | 'guidance';
}

export type PolicyLevel = 'error' | 'warning' | 'note' | 'pass';

export interface PolicyResult {
  pack: string;
  packVersion: string;
  rule: string;
  level: PolicyLevel;
  message: string;
  /** ISO dates from the pack, when the rule has phases. */
  deprecatedAfter?: string;
  disallowedAfter?: string;
  reference?: Reference;
}

export interface LibraryAsset {
  library: LibraryRef;
  manifest: string;
  /** What the package is known to provide, from the registry; never inferred from its name alone. */
  provides: string[];
  quantum: QuantumStatus;
  note: string;
}

export interface Coverage {
  filesScanned: number;
  filesByLanguage: Record<string, number>;
  /** Files of languages PQCShift does not analyze yet, by language. Reported, never silently dropped. */
  unsupported: Record<string, number>;
  skipped: { path: string; reason: string }[];
  parseErrors: { path: string; message: string }[];
  /** Detectors that ran and the libraries they model. */
  detectors: { id: string; version: number; libraries: string[] }[];
  limitations: string[];
}

export interface ScanContext {
  dataSensitivity?: 'public' | 'internal' | 'confidential' | 'restricted';
  confidentialityLifetimeYears?: number;
  exposure?: 'internet' | 'internal' | 'offline';
  migrationYears?: number;
  /** A planning scenario, never a prediction: the year a cryptographically relevant quantum computer is assumed. */
  scenarioCrqcYear?: number;
}

export interface ScanResult {
  format: typeof SCAN_FORMAT;
  tool: { name: 'pqcshift'; version: string };
  /** Directory name only; never an absolute path from the scanning machine. */
  target: string;
  startedAt: string;
  durationMs: number;
  asOf: string;
  policies: { id: string; version: string }[];
  context: ScanContext;
  findings: Finding[];
  libraries: LibraryAsset[];
  coverage: Coverage;
  summary: Summary;
}

export interface Summary {
  total: number;
  byQuantum: Record<QuantumStatus, number>;
  byClassical: Record<ClassicalStatus, number>;
  byAction: Record<MigrationAction, number>;
  byPolicyLevel: Record<PolicyLevel, number>;
  suppressed: number;
  byAlgorithm: Record<string, number>;
}
