/**
 * Java rules: the JCA/JCE provider API (KeyPairGenerator, Signature, Cipher, KeyAgreement, KEM,
 * MessageDigest, Mac, KeyGenerator, SecretKeyFactory, KeyFactory), JSSE (SSLContext, enabled
 * protocols, named groups, cipher suites, the jdk.tls system properties), the Bouncy Castle
 * lightweight API, Auth0 java-jwt and JJWT.
 *
 * JCA names the algorithm in a string ("SHA256withRSA", "AES/GCM/NoPadding"), so most of the work
 * is reading those strings. Follow-up calls on the same object (`initialize`, `init`, `initSign`,
 * `initVerify`) arrive as kwargs on the getInstance call, so a key size or cipher mode set on the
 * next line belongs to the same finding.
 */
import type { CryptoParams, Purpose } from '../core/model';
import { digestName, normalizeCurve, normalizeJose, normalizeKeyType } from '../registry/normalize';
import { apiOf, num, str, type CallSite, type Value } from '../detectors/ir';
import { defined, implied, lastSegment, lib, type Draft, type Rule } from './helpers';
import { JAVA_PAIRING } from './pairing';
import { tlsDraft, versionRange } from './tls';

const JCA = lib('JCA/JCE', 'builtin');
const JSSE = lib('JSSE', 'builtin');
const BC = lib('org.bouncycastle/bcprov-jdk18on', 'maven');
const AUTH0 = lib('com.auth0/java-jwt', 'maven');
const JJWT = lib('io.jsonwebtoken/jjwt-api', 'maven');

const SEC = 'java.security';
const JX = 'javax.crypto';

/** The arguments of a follow-up call (`.initialize`), if the code made one. */
function followUp(s: CallSite, method: string): Value[] | undefined {
  const v = s.kwargs[`.${method}`];
  return v?.kind === 'array' ? v.items : undefined;
}

/** Java digest names: "SHA-256", "SHA256", "SHA" (SHA-1), "SHA-512/256", "SHA3-256". */
function javaDigest(raw: string): string | undefined {
  const s = raw.trim();
  if (/^sha$/i.test(s)) return 'SHA-1';
  return digestName(s) ?? digestName(s.replace('/', '-'));
}

function unknownName(raw: string, what: string, base: Omit<Draft, 'resolution' | 'confidence' | 'notes'>): Draft {
  return { ...base, algorithmRaw: raw, resolution: 'resolved', confidence: 'medium', notes: [`${what} "${raw}" is not in the registry; classified as unknown.`] };
}

function unresolved(v: Value | undefined, base: Omit<Draft, 'resolution' | 'confidence' | 'notes'>): Draft {
  return { ...base, resolution: 'unresolved', confidence: 'high', notes: [`Algorithm is not a constant in the source (${v?.kind === 'unknown' ? v.text : 'not resolved'}); it is decided at runtime.`] };
}

/** A Draft for an algorithm read from a string, with params and purpose decided by the reader. */
function resolved(raw: string, algorithm: string, params: CryptoParams, operation: Draft['operation'], purpose: Purpose, notes: string[] = [], resolution: Draft['resolution'] = 'resolved', confidence: Draft['confidence'] = 'high'): Draft {
  return { algorithmRaw: raw, algorithm, params: defined(params), operation, purpose, resolution, confidence, notes };
}

// ---------------- KeyPairGenerator / KeyFactory ----------------

interface KeyType {
  algorithm: string;
  params: CryptoParams;
  purpose: Purpose;
  notes: string[];
  confidence?: Draft['confidence'];
}

function keyType(raw: string): KeyType | undefined {
  const s = raw.trim().toUpperCase();
  if (s === 'RSA') return { algorithm: 'RSA', params: {}, purpose: 'unknown', notes: ['An RSA key pair can sign or encrypt; the purpose is decided where the key is used.'] };
  if (s === 'RSASSA-PSS') return { algorithm: 'RSA', params: { padding: 'pss' }, purpose: 'authentication', notes: [] };
  if (s === 'DSA') return { algorithm: 'DSA', params: {}, purpose: 'authentication', notes: [] };
  if (s === 'EC') return { algorithm: 'EC', params: {}, purpose: 'unknown', notes: ['An EC key pair can serve ECDSA or ECDH; the purpose is decided where the key is used.'] };
  if (s === 'DH' || s === 'DIFFIEHELLMAN') return { algorithm: 'DH', params: {}, purpose: 'key-establishment', notes: [] };
  if (s === 'XDH') return { algorithm: 'X25519', params: { curve: 'Curve25519' }, purpose: 'key-establishment', notes: ['XDH makes X25519 or X448 keys depending on initialization; both are quantum-vulnerable.'], confidence: 'medium' };
  if (s === 'EDDSA') return { algorithm: 'Ed25519', params: { curve: 'Curve25519' }, purpose: 'authentication', notes: ['EdDSA makes Ed25519 or Ed448 keys depending on initialization; both are quantum-vulnerable.'], confidence: 'medium' };
  if (s === 'ML-KEM') return { algorithm: 'ML-KEM', params: {}, purpose: 'key-establishment', notes: ['Parameter set follows initialize() or the provider default.'] };
  if (s === 'ML-DSA') return { algorithm: 'ML-DSA', params: {}, purpose: 'authentication', notes: ['Parameter set follows initialize() or the provider default.'] };
  const n = normalizeKeyType(raw);
  if (!n) return undefined;
  const purpose: Purpose = n.algorithm === 'ML-KEM' || n.algorithm === 'X25519' || n.algorithm === 'X448' ? 'key-establishment' : 'authentication';
  return { algorithm: n.algorithm, params: n.params, purpose, notes: [] };
}

const EC_SIZES: Record<number, string> = { 192: 'P-192', 224: 'P-224', 256: 'P-256', 384: 'P-384', 521: 'P-521' };
const NAMED_SPECS: Record<string, Partial<KeyType>> = {
  X25519: { algorithm: 'X25519', params: { curve: 'Curve25519' } },
  X448: { algorithm: 'X448', params: { curve: 'Curve448' } },
  ED25519: { algorithm: 'Ed25519', params: { curve: 'Curve25519' } },
  ED448: { algorithm: 'Ed448', params: { curve: 'Curve448' } },
  ML_KEM_512: { params: { parameterSet: 'ML-KEM-512' } },
  ML_KEM_768: { params: { parameterSet: 'ML-KEM-768' } },
  ML_KEM_1024: { params: { parameterSet: 'ML-KEM-1024' } },
  ML_DSA_44: { params: { parameterSet: 'ML-DSA-44' } },
  ML_DSA_65: { params: { parameterSet: 'ML-DSA-65' } },
  ML_DSA_87: { params: { parameterSet: 'ML-DSA-87' } },
};

/** `initialize(2048)`, `initialize(new ECGenParameterSpec("secp256r1"))`, `initialize(NamedParameterSpec.ML_KEM_768)`. */
function refineKey(k: KeyType, init: Value[] | undefined): KeyType {
  const a = init?.[0];
  if (!a) return k;
  const n = num(a);
  if (n) return k.algorithm === 'EC' && EC_SIZES[n] ? { ...k, params: { ...k.params, curve: EC_SIZES[n] } } : { ...k, params: { ...k.params, keySize: n } };
  if (a.kind === 'call' && a.api.endsWith('ECGenParameterSpec')) {
    const c = str(a.args[0]);
    const curve = c ? normalizeCurve(c) : undefined;
    return curve ? { ...k, params: { ...k.params, curve } } : k;
  }
  if (a.kind === 'call' && a.api.endsWith('RSAKeyGenParameterSpec')) {
    const bits = num(a.args[0]);
    return bits ? { ...k, params: { ...k.params, keySize: bits } } : k;
  }
  const spec = /NamedParameterSpec\.(\w+)$/.exec(apiOf(a) ?? '')?.[1];
  const named = spec ? NAMED_SPECS[spec] : undefined;
  if (named) return { ...k, algorithm: named.algorithm ?? k.algorithm, params: { ...k.params, ...named.params }, notes: k.notes.filter((x) => !/initializ/.test(x)), confidence: 'high' };
  return k;
}

const keyPairGen: Rule = {
  id: 'java.jca.key-pair-generator', version: 1, library: JCA, apis: [`${SEC}.KeyPairGenerator.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: 'keygen', purpose: 'unknown' })];
    const k = keyType(raw);
    if (!k) return [unknownName(raw, 'KeyPairGenerator algorithm', { params: {}, operation: 'keygen', purpose: 'unknown' })];
    const r = refineKey(k, followUp(s, 'initialize'));
    return [resolved(raw, r.algorithm, r.params, 'keygen', r.purpose, r.notes, 'resolved', r.confidence)];
  },
};

const keyFactory: Rule = {
  id: 'java.jca.key-factory', version: 1, library: JCA, apis: [`${SEC}.KeyFactory.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: 'key-import', purpose: 'unknown' })];
    const k = keyType(raw);
    if (!k) return [unknownName(raw, 'KeyFactory algorithm', { params: {}, operation: 'key-import', purpose: 'unknown' })];
    return [resolved(raw, k.algorithm, k.params, 'key-import', k.purpose, k.notes, 'resolved', k.confidence)];
  },
};

// ---------------- Signature ----------------

function signature(raw: string): { algorithm: string; params: CryptoParams; notes: string[] } | undefined {
  const s = raw.trim();
  const m = /^([A-Z0-9-/]+?)with(RSA|RSAandMGF1|RSA\/PSS|ECDSA|ECDSAinP1363Format|PLAIN-ECDSA|CVC-ECDSA|DSA|DSAinP1363Format)$/i.exec(s);
  if (m) {
    const hash = /^none$/i.test(m[1]) ? undefined : javaDigest(m[1]);
    const kind = m[2].toUpperCase();
    if (kind.startsWith('RSA')) return { algorithm: 'RSA', params: defined({ hash, padding: kind === 'RSA' ? 'pkcs1v15' : 'pss' }), notes: ['Modulus size follows the key.'] };
    if (kind.includes('ECDSA')) return { algorithm: 'ECDSA', params: defined({ hash }), notes: ['Curve follows the key.'] };
    return { algorithm: 'DSA', params: defined({ hash }), notes: [] };
  }
  const u = s.toUpperCase();
  if (u === 'RSASSA-PSS') return { algorithm: 'RSA', params: { padding: 'pss' }, notes: ['Hash follows the PSSParameterSpec.'] };
  if (u === 'EDDSA') return { algorithm: 'Ed25519', params: { curve: 'Curve25519' }, notes: ['Ed25519 or Ed448 depending on the key.'] };
  if (u === 'ML-DSA') return { algorithm: 'ML-DSA', params: {}, notes: ['Parameter set follows the key.'] };
  const n = normalizeKeyType(s);
  if (n && n.algorithm !== 'RSA' && n.algorithm !== 'EC' && n.algorithm !== 'DH' && n.algorithm !== 'X25519' && n.algorithm !== 'X448') return { algorithm: n.algorithm, params: n.params, notes: [] };
  return undefined;
}

const signatureRule: Rule = {
  id: 'java.jca.signature', version: 1, library: JCA, apis: [`${SEC}.Signature.getInstance`],
  handle: (s) => {
    const op: Draft['operation'] = followUp(s, 'initVerify') && !followUp(s, 'initSign') ? 'verify' : 'sign';
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: op, purpose: 'authentication' })];
    const sig = signature(raw);
    if (!sig) return [unknownName(raw, 'Signature algorithm', { params: {}, operation: op, purpose: 'authentication' })];
    return [resolved(raw, sig.algorithm, sig.params, op, 'authentication', sig.notes)];
  },
};

// ---------------- Cipher ----------------

const BLOCK: Record<string, string> = { AES: 'AES', DES: 'DES', DESEDE: '3DES', TRIPLEDES: '3DES', BLOWFISH: 'Blowfish', RC2: 'RC2', CAMELLIA: 'CAMELLIA', SEED: 'SEED', SM4: 'SM4', CAST5: 'CAST5', IDEA: 'IDEA' };

function mode(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const m = raw.toLowerCase();
  if (m === 'kw' || m === 'kwp') return 'wrap';
  if (/^(cfb|ofb)\d*$/.test(m)) return m.replace(/\d+$/, '');
  if (['ecb', 'cbc', 'ctr', 'gcm', 'ccm', 'cts', 'pcbc', 'xts'].includes(m)) return m === 'cts' || m === 'pcbc' ? 'cbc' : m;
  if (m === 'none') return undefined;
  return 'other';
}

function pbe(raw: string): Draft | undefined {
  const m = /^PBEWith(\w+?)And(\w+)$/i.exec(raw.trim());
  if (!m) return undefined;
  const hashPart = m[1].replace(/^Hmac/i, '');
  const hash = javaDigest(hashPart);
  const c = m[2].toUpperCase();
  const size = Number(/_(\d+)$/.exec(c)?.[1]) || undefined;
  const base = c.replace(/_\d+$/, '');
  const algorithm = base === 'AES' ? 'AES' : base === 'DES' ? 'DES' : base === 'TRIPLEDES' || base === 'DESEDE' ? '3DES' : base === 'RC2' ? 'RC2' : base === 'RC4' ? 'RC4' : undefined;
  if (!algorithm) return undefined;
  return resolved(raw, algorithm, { keySize: algorithm === 'AES' ? size : undefined, hash, mode: algorithm === 'RC4' ? undefined : 'cbc' }, 'encrypt', 'data-encryption', ['Password-based encryption: the key comes from a password through the named KDF.']);
}

function cipher(raw: string, init: Value[] | undefined): Draft | undefined {
  const fromPbe = pbe(raw);
  if (fromPbe) return fromPbe;
  const [algPart, modePart, padPart] = raw.trim().split('/');
  const alg = algPart.toUpperCase();
  const opMode = lastSegment(apiOf(init?.[0]));
  const wrapping = opMode === 'WRAP_MODE' || opMode === 'UNWRAP_MODE';
  const op: Draft['operation'] = opMode === 'DECRYPT_MODE' || opMode === 'UNWRAP_MODE' ? 'decrypt' : 'encrypt';
  if (alg === 'RSA') {
    const p = (padPart ?? '').toUpperCase();
    const notes: string[] = ['Modulus size follows the key.'];
    let padding: string | undefined;
    let hash: string | undefined;
    let resolution: Draft['resolution'] = 'resolved';
    if (!padPart || p === 'PKCS1PADDING') {
      padding = 'pkcs1v15';
      if (!padPart) {
        resolution = 'library-default';
        notes.push('No padding named: the SunJCE provider uses RSA/ECB/PKCS1Padding.');
      }
      notes.push('RSA PKCS#1 v1.5 encryption is open to Bleichenbacher-style padding oracles.');
    } else if (p === 'OAEPPADDING') {
      padding = 'oaep';
      hash = 'SHA-1';
      notes.push('OAEPPadding defaults to SHA-1 and MGF1-SHA-1 unless an OAEPParameterSpec is passed.');
    } else if (/^OAEPWITH(.+)ANDMGF1PADDING$/.test(p)) {
      padding = 'oaep';
      hash = javaDigest(/^OAEPWITH(.+)ANDMGF1PADDING$/.exec(p)![1]);
    } else if (p === 'NOPADDING') {
      notes.push('Raw RSA with no padding is insecure for any message.');
    }
    const purpose: Purpose = wrapping ? 'key-establishment' : 'data-encryption';
    if (wrapping) notes.push('Used in WRAP_MODE: RSA key transport.');
    return resolved(raw, 'RSA', { padding, hash }, op, purpose, notes, resolution);
  }
  if (alg === 'AESWRAP' || alg === 'AESWRAPPAD' || /^AESWRAP_\d+$/.test(alg)) return resolved(raw, 'AES', { mode: 'wrap', keySize: Number(/_(\d+)$/.exec(alg)?.[1]) || undefined }, op, wrapping ? 'key-establishment' : 'data-encryption');
  if (alg === 'CHACHA20-POLY1305') return resolved(raw, 'ChaCha20-Poly1305', { keySize: 256 }, op, 'data-encryption');
  if (alg === 'CHACHA20') return resolved(raw, 'ChaCha20', { keySize: 256 }, op, 'data-encryption');
  if (alg === 'RC4' || alg === 'ARCFOUR') return resolved(raw, 'RC4', {}, op, 'data-encryption');
  const sized = /^AES_(128|192|256)$/.exec(alg);
  const block = sized ? 'AES' : BLOCK[alg];
  if (!block) return undefined;
  const notes: string[] = [];
  let resolution: Draft['resolution'] = 'resolved';
  let m = mode(modePart);
  if (!modePart) {
    m = 'ecb';
    resolution = 'library-default';
    notes.push(`No mode named: the SunJCE provider uses ${algPart}/ECB/PKCS5Padding.`);
  }
  if (block === 'AES' && !sized) notes.push('AES key size follows the key bytes passed in.');
  return resolved(raw, block, { keySize: sized ? Number(sized[1]) : undefined, mode: m }, op, wrapping ? 'key-establishment' : 'data-encryption', notes, resolution);
}

const cipherRule: Rule = {
  id: 'java.jca.cipher', version: 1, library: JCA, apis: [`${JX}.Cipher.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: 'encrypt', purpose: 'data-encryption' })];
    return [cipher(raw, followUp(s, 'init')) ?? unknownName(raw, 'Cipher transformation', { params: {}, operation: 'encrypt', purpose: 'data-encryption' })];
  },
};

// ---------------- KeyAgreement / KEM ----------------

const AGREE: Record<string, { algorithm: string; params: CryptoParams; note?: string }> = {
  ECDH: { algorithm: 'ECDH', params: {} },
  ECDHC: { algorithm: 'ECDH', params: {} },
  DH: { algorithm: 'DH', params: {} },
  DIFFIEHELLMAN: { algorithm: 'DH', params: {} },
  XDH: { algorithm: 'X25519', params: { curve: 'Curve25519' }, note: 'XDH is X25519 or X448 depending on the key; both are quantum-vulnerable.' },
  X25519: { algorithm: 'X25519', params: { curve: 'Curve25519' } },
  X448: { algorithm: 'X448', params: { curve: 'Curve448' } },
};

const keyAgreement: Rule = {
  id: 'java.jca.key-agreement', version: 1, library: JCA, apis: [`${JX}.KeyAgreement.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: 'key-agree', purpose: 'key-establishment' })];
    const a = AGREE[raw.trim().toUpperCase()];
    if (!a) return [unknownName(raw, 'KeyAgreement algorithm', { params: {}, operation: 'key-agree', purpose: 'key-establishment' })];
    return [resolved(raw, a.algorithm, a.params, 'key-agree', 'key-establishment', a.note ? [a.note] : [], 'resolved', a.note ? 'medium' : 'high')];
  },
};

const kem: Rule = {
  id: 'java.jca.kem', version: 1, library: JCA, apis: [`${JX}.KEM.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: 'encapsulate', purpose: 'key-establishment' })];
    if (/^DHKEM$/i.test(raw.trim())) return [resolved(raw, 'ECDH', {}, 'encapsulate', 'key-establishment', ['DHKEM (RFC 9180) runs over X25519, X448 or a NIST curve: classical key establishment.'], 'resolved', 'medium')];
    const k = keyType(raw);
    if (k?.algorithm === 'ML-KEM') return [resolved(raw, 'ML-KEM', k.params, 'encapsulate', 'key-establishment', k.notes)];
    return [unknownName(raw, 'KEM algorithm', { params: {}, operation: 'encapsulate', purpose: 'key-establishment' })];
  },
};

// ---------------- MessageDigest / Mac / KeyGenerator / SecretKeyFactory ----------------

const messageDigest: Rule = {
  id: 'java.jca.message-digest', version: 1, library: JCA, apis: [`${SEC}.MessageDigest.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: 'digest', purpose: 'integrity' })];
    const d = javaDigest(raw);
    if (!d) return [unknownName(raw, 'MessageDigest algorithm', { params: {}, operation: 'digest', purpose: 'integrity' })];
    return [resolved(raw, d, {}, 'digest', 'integrity')];
  },
};

function hmacHash(raw: string): string | undefined {
  const m = /^(?:PBEWith)?Hmac(.+)$/i.exec(raw.trim());
  return m ? javaDigest(m[1]) : undefined;
}

const mac: Rule = {
  id: 'java.jca.mac', version: 1, library: JCA, apis: [`${JX}.Mac.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: 'tag', purpose: 'integrity' })];
    const hash = hmacHash(raw);
    if (!hash) return [unknownName(raw, 'Mac algorithm', { params: {}, operation: 'tag', purpose: 'integrity' })];
    return [resolved(raw, 'HMAC', { hash }, 'tag', 'integrity')];
  },
};

const keyGenerator: Rule = {
  id: 'java.jca.key-generator', version: 1, library: JCA, apis: [`${JX}.KeyGenerator.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: 'keygen', purpose: 'unknown' })];
    const bits = num(followUp(s, 'init')?.[0]);
    const hash = hmacHash(raw);
    if (hash) return [resolved(raw, 'HMAC', { hash }, 'keygen', 'integrity')];
    const u = raw.trim().toUpperCase();
    const algorithm = u === 'CHACHA20' ? 'ChaCha20' : u === 'RC4' || u === 'ARCFOUR' ? 'RC4' : BLOCK[u];
    if (!algorithm) return [unknownName(raw, 'KeyGenerator algorithm', { params: {}, operation: 'keygen', purpose: 'unknown' })];
    const notes = algorithm === 'AES' && !bits ? ['Key size follows init() or the provider default.'] : [];
    return [resolved(raw, algorithm, { keySize: algorithm === 'ChaCha20' ? 256 : bits }, 'keygen', 'data-encryption', notes)];
  },
};

const secretKeyFactory: Rule = {
  id: 'java.jca.secret-key-factory', version: 1, library: JCA, apis: [`${JX}.SecretKeyFactory.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    if (raw === undefined) return [unresolved(s.args[0], { params: {}, operation: 'keyderive', purpose: 'key-derivation' })];
    const m = /^PBKDF2WithHmac(.+?)(?:And8BIT)?$/i.exec(raw.trim());
    if (m) return [resolved(raw, 'PBKDF2', { hash: javaDigest(m[1]) }, 'keyderive', 'key-derivation', ['Iterations follow the PBEKeySpec.'])];
    const p = pbe(raw);
    if (p) return [{ ...p, operation: 'keyderive' }];
    const algorithm = BLOCK[raw.trim().toUpperCase()];
    if (algorithm) return [resolved(raw, algorithm, {}, 'keygen', 'data-encryption')];
    return [unknownName(raw, 'SecretKeyFactory algorithm', { params: {}, operation: 'keyderive', purpose: 'key-derivation' })];
  },
};

// ---------------- JSSE ----------------

const JDK_GROUPS = 'Key exchange groups use the JDK default (jdk.tls.namedGroups); whether a hybrid ML-KEM group is offered depends on the Java version.';
const SSL_VERSIONS: Record<string, string> = { SSLV3: 'SSLv3', TLSV1: 'TLSv1', 'TLSV1.1': 'TLSv1.1', 'TLSV1.2': 'TLSv1.2', 'TLSV1.3': 'TLSv1.3', SSLV2HELLO: 'SSLv2' };
const sslVersion = (raw: string) => SSL_VERSIONS[raw.trim().toUpperCase()];

const sslContext: Rule = {
  id: 'java.jsse.ssl-context', version: 1, library: JSSE, apis: [`javax.net.ssl.SSLContext.getInstance`],
  handle: (s) => {
    const raw = str(s.args[0]);
    const v = raw ? sslVersion(raw) : undefined;
    return [tlsDraft({ min: v, max: v, runtimeNote: JDK_GROUPS, unresolved: raw === undefined })];
  },
};

const strings = (v: Value | undefined): string[] | undefined => {
  if (v?.kind === 'string') return v.value.split(',').map((x) => x.trim()).filter(Boolean);
  if (v?.kind !== 'array') return undefined;
  const out = v.items.map((i) => str(i));
  return out.every((x): x is string => x !== undefined) ? out : undefined;
};

const enabledProtocols: Rule = {
  id: 'java.jsse.protocols', version: 1, library: JSSE, apis: ['?.setEnabledProtocols', '?.setProtocols'],
  handle: (s) => {
    const list = strings(s.args[0]);
    if (!list) return [];
    const range = versionRange(list.map(sslVersion).filter(Boolean));
    if (!range.min) return [];
    return [{ ...tlsDraft({ ...range, runtimeNote: JDK_GROUPS }), confidence: 'medium' }];
  },
};

const namedGroups: Rule = {
  id: 'java.jsse.named-groups', version: 1, library: JSSE, apis: ['?.setNamedGroups'],
  handle: (s) => {
    const groups = strings(s.args[0]);
    return [{ ...tlsDraft({ groups, runtimeNote: JDK_GROUPS, unresolved: !groups }), confidence: 'medium' }];
  },
};

const cipherSuites: Rule = {
  id: 'java.jsse.cipher-suites', version: 1, library: JSSE, apis: ['?.setEnabledCipherSuites', '?.setCipherSuites'],
  handle: (s) => {
    const list = strings(s.args[0]);
    if (!list) return [];
    return [{ ...tlsDraft({ ciphers: list.join(':'), runtimeNote: JDK_GROUPS }), confidence: 'medium' }];
  },
};

/** `System.setProperty("jdk.tls.namedGroups", "...")` and the protocol properties. */
const systemProperty: Rule = {
  id: 'java.jsse.system-property', version: 1, library: JSSE, apis: ['java.lang.System.setProperty'],
  handle: (s) => {
    const k = str(s.args[0]);
    const v = str(s.args[1]);
    if (!k || !/^(jdk\.tls\.namedGroups|jdk\.tls\.client\.protocols|jdk\.tls\.server\.protocols|https\.protocols)$/.test(k)) return [];
    const list = v?.split(',').map((x) => x.trim()).filter(Boolean);
    if (k === 'jdk.tls.namedGroups') return [tlsDraft({ groups: list, runtimeNote: JDK_GROUPS, unresolved: !list })];
    const range = list ? versionRange(list.map(sslVersion).filter(Boolean)) : {};
    return [tlsDraft({ ...range, runtimeNote: JDK_GROUPS, unresolved: !list })];
  },
};

// ---------------- Bouncy Castle (lightweight API) ----------------

interface BcEntry {
  algorithm: string;
  operation: Draft['operation'];
  purpose: Purpose;
  params?: CryptoParams;
  note?: string;
}

const BCC = 'org.bouncycastle.crypto';
const BCPQ = 'org.bouncycastle.pqc.crypto';
const BC_CLASSES: Record<string, BcEntry> = {
  [`${BCC}.generators.RSAKeyPairGenerator`]: { algorithm: 'RSA', operation: 'keygen', purpose: 'unknown', note: 'An RSA key pair can sign or encrypt; the purpose is decided where the key is used.' },
  [`${BCC}.generators.ECKeyPairGenerator`]: { algorithm: 'EC', operation: 'keygen', purpose: 'unknown', note: 'Curve follows the ECKeyGenerationParameters.' },
  [`${BCC}.generators.DSAKeyPairGenerator`]: { algorithm: 'DSA', operation: 'keygen', purpose: 'authentication' },
  [`${BCC}.generators.DHKeyPairGenerator`]: { algorithm: 'DH', operation: 'keygen', purpose: 'key-establishment' },
  [`${BCC}.generators.Ed25519KeyPairGenerator`]: { algorithm: 'Ed25519', operation: 'keygen', purpose: 'authentication', params: { curve: 'Curve25519' } },
  [`${BCC}.generators.X25519KeyPairGenerator`]: { algorithm: 'X25519', operation: 'keygen', purpose: 'key-establishment', params: { curve: 'Curve25519' } },
  [`${BCC}.signers.RSADigestSigner`]: { algorithm: 'RSA', operation: 'sign', purpose: 'authentication', params: { padding: 'pkcs1v15' } },
  [`${BCC}.signers.PSSSigner`]: { algorithm: 'RSA', operation: 'sign', purpose: 'authentication', params: { padding: 'pss' } },
  [`${BCC}.signers.ECDSASigner`]: { algorithm: 'ECDSA', operation: 'sign', purpose: 'authentication' },
  [`${BCC}.signers.DSASigner`]: { algorithm: 'DSA', operation: 'sign', purpose: 'authentication' },
  [`${BCC}.signers.Ed25519Signer`]: { algorithm: 'Ed25519', operation: 'sign', purpose: 'authentication', params: { curve: 'Curve25519' } },
  [`${BCC}.engines.RSAEngine`]: { algorithm: 'RSA', operation: 'encrypt', purpose: 'data-encryption', note: 'Padding follows the wrapping encoding (OAEPEncoding, PKCS1Encoding).' },
  [`${BCC}.engines.RSABlindedEngine`]: { algorithm: 'RSA', operation: 'encrypt', purpose: 'data-encryption', note: 'Padding follows the wrapping encoding (OAEPEncoding, PKCS1Encoding).' },
  [`${BCC}.encodings.OAEPEncoding`]: { algorithm: 'RSA', operation: 'encrypt', purpose: 'data-encryption', params: { padding: 'oaep' } },
  [`${BCC}.encodings.PKCS1Encoding`]: { algorithm: 'RSA', operation: 'encrypt', purpose: 'data-encryption', params: { padding: 'pkcs1v15' }, note: 'RSA PKCS#1 v1.5 encryption is open to Bleichenbacher-style padding oracles.' },
  [`${BCC}.engines.AESEngine`]: { algorithm: 'AES', operation: 'encrypt', purpose: 'data-encryption' },
  [`${BCC}.engines.AESFastEngine`]: { algorithm: 'AES', operation: 'encrypt', purpose: 'data-encryption' },
  [`${BCC}.engines.DESEngine`]: { algorithm: 'DES', operation: 'encrypt', purpose: 'data-encryption' },
  [`${BCC}.engines.DESedeEngine`]: { algorithm: '3DES', operation: 'encrypt', purpose: 'data-encryption' },
  [`${BCC}.engines.RC4Engine`]: { algorithm: 'RC4', operation: 'encrypt', purpose: 'data-encryption' },
  [`${BCC}.engines.BlowfishEngine`]: { algorithm: 'Blowfish', operation: 'encrypt', purpose: 'data-encryption' },
  [`${BCC}.engines.ChaCha7539Engine`]: { algorithm: 'ChaCha20', operation: 'encrypt', purpose: 'data-encryption', params: { keySize: 256 } },
  [`${BCC}.digests.MD5Digest`]: { algorithm: 'MD5', operation: 'digest', purpose: 'integrity' },
  [`${BCC}.digests.MD4Digest`]: { algorithm: 'MD4', operation: 'digest', purpose: 'integrity' },
  [`${BCC}.digests.SHA1Digest`]: { algorithm: 'SHA-1', operation: 'digest', purpose: 'integrity' },
  [`${BCC}.digests.SHA256Digest`]: { algorithm: 'SHA-256', operation: 'digest', purpose: 'integrity' },
  [`${BCC}.digests.SHA384Digest`]: { algorithm: 'SHA-384', operation: 'digest', purpose: 'integrity' },
  [`${BCC}.digests.SHA512Digest`]: { algorithm: 'SHA-512', operation: 'digest', purpose: 'integrity' },
  [`${BCC}.digests.RIPEMD160Digest`]: { algorithm: 'RIPEMD-160', operation: 'digest', purpose: 'integrity' },
  [`${BCC}.agreement.ECDHBasicAgreement`]: { algorithm: 'ECDH', operation: 'key-agree', purpose: 'key-establishment' },
  [`${BCC}.agreement.ECDHCBasicAgreement`]: { algorithm: 'ECDH', operation: 'key-agree', purpose: 'key-establishment' },
  [`${BCC}.agreement.DHBasicAgreement`]: { algorithm: 'DH', operation: 'key-agree', purpose: 'key-establishment' },
  [`${BCC}.agreement.X25519Agreement`]: { algorithm: 'X25519', operation: 'key-agree', purpose: 'key-establishment', params: { curve: 'Curve25519' } },
  [`${BCPQ}.mlkem.MLKEMKeyPairGenerator`]: { algorithm: 'ML-KEM', operation: 'keygen', purpose: 'key-establishment', note: 'Parameter set follows the MLKEMKeyGenerationParameters.' },
  [`${BCPQ}.mlkem.MLKEMGenerator`]: { algorithm: 'ML-KEM', operation: 'encapsulate', purpose: 'key-establishment', note: 'Parameter set follows the key.' },
  [`${BCPQ}.mlkem.MLKEMExtractor`]: { algorithm: 'ML-KEM', operation: 'decapsulate', purpose: 'key-establishment', note: 'Parameter set follows the key.' },
  [`${BCPQ}.mldsa.MLDSAKeyPairGenerator`]: { algorithm: 'ML-DSA', operation: 'keygen', purpose: 'authentication', note: 'Parameter set follows the MLDSAKeyGenerationParameters.' },
  [`${BCPQ}.mldsa.MLDSASigner`]: { algorithm: 'ML-DSA', operation: 'sign', purpose: 'authentication', note: 'Parameter set follows the key.' },
  [`${BCPQ}.slhdsa.SLHDSASigner`]: { algorithm: 'SLH-DSA', operation: 'sign', purpose: 'authentication', note: 'Parameter set follows the key.' },
};
const BC_MODES: Record<string, string> = { GCMBlockCipher: 'gcm', CBCBlockCipher: 'cbc', CTRModeCipher: 'ctr', SICBlockCipher: 'ctr', CCMBlockCipher: 'ccm', CFBBlockCipher: 'cfb', OFBBlockCipher: 'ofb', EAXBlockCipher: 'other', OCBBlockCipher: 'other' };
const BC_MODE_APIS = Object.keys(BC_MODES).flatMap((k) => [`${BCC}.modes.${k}`, `${BCC}.modes.${k}.newInstance`]);

const bcClasses: Rule = {
  id: 'java.bouncycastle', version: 1, library: BC,
  apis: [...Object.keys(BC_CLASSES), ...Object.keys(BC_CLASSES).filter((k) => k.includes('.engines.')).map((k) => `${k}.newInstance`), ...BC_MODE_APIS, `${BCC}.macs.HMac`],
  handle: (s) => {
    const api = s.api.replace(/\.newInstance$/, '');
    const cls = lastSegment(api)!;
    if (cls === 'HMac') {
      const d = s.args[0]?.kind === 'call' ? BC_CLASSES[s.args[0].api] : undefined;
      return [implied('HMAC', { algorithmRaw: 'HMac', params: defined({ hash: d?.operation === 'digest' ? d.algorithm : undefined }), operation: 'tag', purpose: 'integrity' })];
    }
    if (BC_MODES[cls]) {
      const inner = s.args[0]?.kind === 'call' ? BC_CLASSES[s.args[0].api.replace(/\.newInstance$/, '')] : undefined;
      if (!inner) return [{ algorithmRaw: cls, params: { mode: BC_MODES[cls] }, operation: 'encrypt', purpose: 'data-encryption', resolution: 'unresolved', confidence: 'high', notes: ['Block cipher engine not resolved from the source.'] }];
      return [implied(inner.algorithm, { algorithmRaw: `${lastSegment(s.args[0].kind === 'call' ? s.args[0].api.replace(/\.newInstance$/, '') : '')}/${cls}`, params: { ...inner.params, mode: BC_MODES[cls] }, operation: 'encrypt', purpose: 'data-encryption' })];
    }
    const e = BC_CLASSES[api];
    // An encoding around an engine: one finding with the encoding's padding.
    return [implied(e.algorithm, { algorithmRaw: cls, params: e.params ?? {}, operation: e.operation, purpose: e.purpose, notes: e.note ? [e.note] : [] })];
  },
};

// ---------------- JWT ----------------

const AUTH0_ALGS: Record<string, string> = { HMAC256: 'HS256', HMAC384: 'HS384', HMAC512: 'HS512', RSA256: 'RS256', RSA384: 'RS384', RSA512: 'RS512', ECDSA256: 'ES256', ECDSA384: 'ES384', ECDSA512: 'ES512', none: 'none' };
const auth0: Rule = {
  id: 'java.auth0-jwt.algorithm', version: 1, library: AUTH0, apis: Object.keys(AUTH0_ALGS).map((k) => `com.auth0.jwt.algorithms.Algorithm.${k}`),
  handle: (s) => {
    const jose = AUTH0_ALGS[lastSegment(s.api)!];
    const n = normalizeJose(jose)!;
    return [{ algorithmRaw: jose, algorithm: n.algorithm, params: n.params, operation: 'sign', purpose: 'authentication', resolution: 'api-implied', confidence: 'high', notes: ['The same Algorithm object signs and verifies tokens.'] }];
  },
};

const jjwtSign: Rule = {
  id: 'java.jjwt.sign-with', version: 1, library: JJWT, apis: ['?.signWith'],
  handle: (s) => {
    const alg = s.args.map((a) => /(?:SignatureAlgorithm|Jwts\.SIG)\.(\w+)$/.exec(apiOf(a) ?? '')?.[1]).find(Boolean);
    if (!alg) return [];
    const n = normalizeJose(alg);
    if (!n) return [];
    return [{ algorithmRaw: alg, algorithm: n.algorithm, params: n.params, operation: 'sign', purpose: 'authentication', resolution: 'resolved', confidence: 'medium', notes: ['Receiver type not resolved; matched by the JJWT algorithm argument.'] }];
  },
};

export const JAVA_RULES: Rule[] = [
  keyPairGen, keyFactory, signatureRule, cipherRule, keyAgreement, kem, messageDigest, mac, keyGenerator, secretKeyFactory,
  sslContext, enabledProtocols, namedGroups, cipherSuites, systemProperty,
  bcClasses, auth0, jjwtSign,
  ...JAVA_PAIRING,
];

export const JAVA_WILDCARDS = new Set(['setEnabledProtocols', 'setProtocols', 'setNamedGroups', 'setEnabledCipherSuites', 'setCipherSuites', 'signWith']);
export const JAVA_FOLLOW_UPS = new Set(['initialize', 'init', 'initSign', 'initVerify']);
