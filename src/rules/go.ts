/**
 * Go rules: the standard library (crypto/rsa, ecdsa, ecdh, ed25519, dsa, elliptic, mlkem, aes,
 * cipher, des, rc4, md5, sha1, sha256, sha512, sha3, hmac, hkdf, pbkdf2, x509, tls),
 * golang.org/x/crypto (curve25519, nacl, chacha20poly1305, blowfish, md4, ripemd160, blake2b,
 * pbkdf2, scrypt, argon2, bcrypt, hkdf, sha3), golang-jwt and Cloudflare CIRCL's ML-KEM and ML-DSA.
 *
 * In Go the algorithm is usually the package, so most rules are API-implied. Hashes passed as
 * `crypto.SHA256` or as constructors (`sha256.New`) are read where a signature or MAC takes them.
 */
import type { CryptoParams, Purpose } from '../core/model';
import { normalizeJose } from '../registry/normalize';
import { apiOf, num, type CallSite, type Value } from '../detectors/ir';
import { defined, implied, lastSegment, lib, type Draft, type Rule } from './helpers';
import { GO_PAIRING } from './pairing';
import { tlsDraft } from './tls';

const std = (pkg: string) => lib(pkg, 'builtin');
const XCRYPTO = lib('golang.org/x/crypto', 'golang');
const JWT = lib('github.com/golang-jwt/jwt', 'golang');
const CIRCL = lib('github.com/cloudflare/circl', 'golang');
const X = 'golang.org/x/crypto';

// ---------------- hashes ----------------

const HASH_FUNCS: Record<string, Record<string, string>> = {
  'crypto/md5': { New: 'MD5', Sum: 'MD5' },
  'crypto/sha1': { New: 'SHA-1', Sum: 'SHA-1' },
  'crypto/sha256': { New: 'SHA-256', Sum256: 'SHA-256', New224: 'SHA-224', Sum224: 'SHA-224' },
  'crypto/sha512': { New: 'SHA-512', Sum512: 'SHA-512', New384: 'SHA-384', Sum384: 'SHA-384', New512_224: 'SHA-512/224', Sum512_224: 'SHA-512/224', New512_256: 'SHA-512/256', Sum512_256: 'SHA-512/256' },
  'crypto/sha3': { New224: 'SHA3-224', New256: 'SHA3-256', New384: 'SHA3-384', New512: 'SHA3-512', Sum224: 'SHA3-224', Sum256: 'SHA3-256', Sum384: 'SHA3-384', Sum512: 'SHA3-512', NewSHAKE128: 'SHAKE128', NewSHAKE256: 'SHAKE256', SumSHAKE128: 'SHAKE128', SumSHAKE256: 'SHAKE256' },
  [`${X}/sha3`]: { New224: 'SHA3-224', New256: 'SHA3-256', New384: 'SHA3-384', New512: 'SHA3-512', Sum224: 'SHA3-224', Sum256: 'SHA3-256', Sum384: 'SHA3-384', Sum512: 'SHA3-512', NewShake128: 'SHAKE128', NewShake256: 'SHAKE256', ShakeSum128: 'SHAKE128', ShakeSum256: 'SHAKE256' },
  [`${X}/md4`]: { New: 'MD4' },
  [`${X}/ripemd160`]: { New: 'RIPEMD-160' },
  [`${X}/blake2b`]: { New: 'BLAKE2', New256: 'BLAKE2', New384: 'BLAKE2', New512: 'BLAKE2', Sum256: 'BLAKE2', Sum384: 'BLAKE2', Sum512: 'BLAKE2' },
  [`${X}/blake2s`]: { New256: 'BLAKE2', Sum256: 'BLAKE2' },
};
const HASH_APIS = new Map<string, string>(Object.entries(HASH_FUNCS).flatMap(([pkg, fns]) => Object.entries(fns).map(([fn, alg]) => [`${pkg}.${fn}`, alg] as const)));

/** `crypto.SHA256` constants. */
const CRYPTO_HASH: Record<string, string> = { MD5: 'MD5', SHA1: 'SHA-1', SHA224: 'SHA-224', SHA256: 'SHA-256', SHA384: 'SHA-384', SHA512: 'SHA-512', SHA512_224: 'SHA-512/224', SHA512_256: 'SHA-512/256', SHA3_224: 'SHA3-224', SHA3_256: 'SHA3-256', SHA3_384: 'SHA3-384', SHA3_512: 'SHA3-512', MD4: 'MD4', RIPEMD160: 'RIPEMD-160', BLAKE2b_256: 'BLAKE2', BLAKE2b_512: 'BLAKE2' };

/** A hash given as `crypto.SHA256`, `sha256.New`, `sha256.New()` or `crypto.SHA256.New()`. */
function hashOf(v: Value | undefined): string | undefined {
  const api = apiOf(v);
  if (!api) return undefined;
  const plain = api.replace(/\(\)/g, '').replace(/\.New$/, (m) => (api.startsWith('crypto.') ? '' : m));
  if (plain.startsWith('crypto.')) return CRYPTO_HASH[plain.slice(7)];
  return HASH_APIS.get(plain);
}

const hashDraft = (s: CallSite) => [implied(HASH_APIS.get(s.api)!, { algorithmRaw: s.api.split('/').pop(), params: {}, operation: 'digest', purpose: 'integrity' })];
const hashRule: Rule = { id: 'go.hash', version: 1, library: std('crypto'), apis: [...HASH_APIS.keys()].filter((a) => a.startsWith('crypto/')), handle: hashDraft };
const xHashRule: Rule = { id: 'go.x-hash', version: 1, library: XCRYPTO, apis: [...HASH_APIS.keys()].filter((a) => a.startsWith(X)), handle: hashDraft };

const hmacRule: Rule = {
  id: 'go.hmac', version: 1, library: std('crypto/hmac'), apis: ['crypto/hmac.New'],
  handle: (s) => {
    const hash = hashOf(s.args[0]);
    return [implied('HMAC', { algorithmRaw: `HMAC${hash ? `-${hash}` : ''}`, params: defined({ hash }), operation: 'tag', purpose: 'integrity', notes: hash ? [] : ['Hash function not resolved from the source.'] })];
  },
};

// ---------------- RSA ----------------

const RSA = 'crypto/rsa';
const rsaKeygen: Rule = {
  id: 'go.rsa.keygen', version: 1, library: std(RSA), apis: [`${RSA}.GenerateKey`, `${RSA}.GenerateMultiPrimeKey`],
  handle: (s) => [implied('RSA', { params: defined({ keySize: num(s.args[s.api.endsWith('MultiPrimeKey') ? 2 : 1]) }), operation: 'keygen', purpose: 'unknown', notes: ['An RSA key pair can sign or encrypt; the purpose is decided where the key is used.'] })],
};

const RSA_USE: Record<string, { op: Draft['operation']; padding: string; hashArg: number; purpose: Purpose }> = {
  SignPKCS1v15: { op: 'sign', padding: 'pkcs1v15', hashArg: 2, purpose: 'authentication' },
  VerifyPKCS1v15: { op: 'verify', padding: 'pkcs1v15', hashArg: 1, purpose: 'authentication' },
  SignPSS: { op: 'sign', padding: 'pss', hashArg: 2, purpose: 'authentication' },
  VerifyPSS: { op: 'verify', padding: 'pss', hashArg: 1, purpose: 'authentication' },
  EncryptOAEP: { op: 'encrypt', padding: 'oaep', hashArg: 0, purpose: 'data-encryption' },
  DecryptOAEP: { op: 'decrypt', padding: 'oaep', hashArg: 0, purpose: 'data-encryption' },
  EncryptPKCS1v15: { op: 'encrypt', padding: 'pkcs1v15', hashArg: -1, purpose: 'data-encryption' },
  DecryptPKCS1v15: { op: 'decrypt', padding: 'pkcs1v15', hashArg: -1, purpose: 'data-encryption' },
  DecryptPKCS1v15SessionKey: { op: 'decrypt', padding: 'pkcs1v15', hashArg: -1, purpose: 'key-establishment' },
};
const rsaUse: Rule = {
  id: 'go.rsa.use', version: 1, library: std(RSA), apis: Object.keys(RSA_USE).map((k) => `${RSA}.${k}`),
  handle: (s) => {
    const u = RSA_USE[lastSegment(s.api)!];
    const hash = u.hashArg >= 0 ? hashOf(s.args[u.hashArg]) : undefined;
    const notes = ['Modulus size follows the key.'];
    if (u.padding === 'pkcs1v15' && u.purpose !== 'authentication') notes.push('RSA PKCS#1 v1.5 encryption is open to Bleichenbacher-style padding oracles.');
    if (lastSegment(s.api) === 'DecryptPKCS1v15SessionKey') notes.push('RSA key transport: a session key is decrypted with the private key.');
    return [implied('RSA', { algorithmRaw: lastSegment(s.api), params: defined({ padding: u.padding, hash }), operation: u.op, purpose: u.purpose, notes })];
  },
};

// ---------------- ECDSA / Ed25519 / DSA / elliptic ----------------

const CURVES: Record<string, string> = { P224: 'P-224', P256: 'P-256', P384: 'P-384', P521: 'P-521' };
const curveOf = (v: Value | undefined) => CURVES[lastSegment(apiOf(v)) ?? ''];

const ecdsaKeygen: Rule = {
  id: 'go.ecdsa.keygen', version: 1, library: std('crypto/ecdsa'), apis: ['crypto/ecdsa.GenerateKey'],
  handle: (s) => [implied('ECDSA', { params: defined({ curve: curveOf(s.args[0]) }), operation: 'keygen', purpose: 'authentication' })],
};
const ecdsaUse: Rule = {
  id: 'go.ecdsa.use', version: 1, library: std('crypto/ecdsa'), apis: ['Sign', 'SignASN1', 'Verify', 'VerifyASN1'].map((m) => `crypto/ecdsa.${m}`),
  handle: (s) => [implied('ECDSA', { params: {}, operation: s.api.includes('Verify') ? 'verify' : 'sign', purpose: 'authentication', notes: ['Curve follows the key.'] })],
};
const ed25519: Rule = {
  id: 'go.ed25519', version: 1, library: std('crypto/ed25519'),
  apis: ['crypto/ed25519', `${X}/ed25519`].flatMap((p) => ['GenerateKey', 'NewKeyFromSeed', 'Sign', 'Verify', 'VerifyWithOptions'].map((m) => `${p}.${m}`)).filter((a) => !a.endsWith(`${X}/ed25519.VerifyWithOptions`)),
  handle: (s) => {
    const m = lastSegment(s.api)!;
    const operation: Draft['operation'] = m.startsWith('Verify') ? 'verify' : m === 'Sign' ? 'sign' : m === 'NewKeyFromSeed' ? 'key-import' : 'keygen';
    return [implied('Ed25519', { params: { curve: 'Curve25519' }, operation, purpose: 'authentication' })];
  },
};
const dsa: Rule = {
  id: 'go.dsa', version: 1, library: std('crypto/dsa'), apis: ['GenerateParameters', 'GenerateKey', 'Sign', 'Verify'].map((m) => `crypto/dsa.${m}`),
  handle: (s) => {
    const m = lastSegment(s.api)!;
    return [implied('DSA', { params: {}, operation: m === 'Sign' ? 'sign' : m === 'Verify' ? 'verify' : 'keygen', purpose: 'authentication', notes: ['crypto/dsa is deprecated in Go.'] })];
  },
};
const ellipticKeygen: Rule = {
  id: 'go.elliptic.keygen', version: 1, library: std('crypto/elliptic'), apis: ['crypto/elliptic.GenerateKey'],
  handle: (s) => [implied('EC', { params: defined({ curve: curveOf(s.args[0]) }), operation: 'keygen', purpose: 'unknown', notes: ['elliptic.GenerateKey is deprecated; the key can serve ECDSA or ECDH.'] })],
};

// ---------------- ECDH / X25519 ----------------

const ECDH_CURVES: Record<string, { algorithm: string; params: CryptoParams }> = {
  P256: { algorithm: 'ECDH', params: { curve: 'P-256' } },
  P384: { algorithm: 'ECDH', params: { curve: 'P-384' } },
  P521: { algorithm: 'ECDH', params: { curve: 'P-521' } },
  X25519: { algorithm: 'X25519', params: { curve: 'Curve25519' } },
};
const ECDH_METHODS: Record<string, Draft['operation']> = { GenerateKey: 'keygen', NewPrivateKey: 'key-import', NewPublicKey: 'key-import' };
const ecdh: Rule = {
  id: 'go.ecdh', version: 1, library: std('crypto/ecdh'),
  apis: Object.keys(ECDH_CURVES).flatMap((c) => Object.keys(ECDH_METHODS).map((m) => `crypto/ecdh.${c}().${m}`)),
  handle: (s) => {
    const [, curve, method] = /\.(\w+)\(\)\.(\w+)$/.exec(s.api)!;
    const e = ECDH_CURVES[curve];
    return [implied(e.algorithm, { algorithmRaw: `ecdh.${curve}`, params: e.params, operation: ECDH_METHODS[method], purpose: 'key-establishment' })];
  },
};
const curve25519: Rule = {
  id: 'go.x-curve25519', version: 1, library: XCRYPTO, apis: ['X25519', 'ScalarMult', 'ScalarBaseMult'].map((m) => `${X}/curve25519.${m}`),
  handle: () => [implied('X25519', { params: { curve: 'Curve25519' }, operation: 'key-agree', purpose: 'key-establishment' })],
};
const naclBox: Rule = {
  id: 'go.x-nacl-box', version: 1, library: XCRYPTO, apis: ['GenerateKey', 'Seal', 'Open', 'Precompute', 'SealAnonymous', 'OpenAnonymous'].map((m) => `${X}/nacl/box.${m}`),
  handle: (s) => [implied('X25519', { algorithmRaw: 'nacl/box', params: { curve: 'Curve25519' }, operation: lastSegment(s.api) === 'GenerateKey' ? 'keygen' : 'key-agree', purpose: 'key-establishment', notes: ['NaCl box: X25519 key agreement, then XSalsa20-Poly1305.'] })],
};
const naclSecretbox: Rule = {
  id: 'go.x-nacl-secretbox', version: 1, library: XCRYPTO, apis: [`${X}/nacl/secretbox.Seal`, `${X}/nacl/secretbox.Open`],
  handle: (s) => [implied('XSalsa20-Poly1305', { params: { keySize: 256 }, operation: s.api.endsWith('Open') ? 'decrypt' : 'encrypt', purpose: 'data-encryption' })],
};

// ---------------- ML-KEM / ML-DSA ----------------

const mlkem: Rule = {
  id: 'go.mlkem', version: 1, library: std('crypto/mlkem'),
  apis: ['768', '1024'].flatMap((n) => [`GenerateKey${n}`, `NewDecapsulationKey${n}`, `NewEncapsulationKey${n}`].map((f) => `crypto/mlkem.${f}`)),
  handle: (s) => {
    const n = /(\d+)$/.exec(s.api)![1];
    return [implied('ML-KEM', { params: { parameterSet: `ML-KEM-${n}` }, operation: s.api.includes('.Generate') ? 'keygen' : 'key-import', purpose: 'key-establishment' })];
  },
};
const CIRCL_KEM = 'github.com/cloudflare/circl/kem/mlkem';
const CIRCL_SIGN = 'github.com/cloudflare/circl/sign/mldsa';
const circl: Rule = {
  id: 'go.circl', version: 1, library: CIRCL,
  apis: [
    ...['512', '768', '1024'].flatMap((n) => ['GenerateKeyPair', 'NewKeyFromSeed'].map((f) => `${CIRCL_KEM}/mlkem${n}.${f}`)),
    ...['44', '65', '87'].flatMap((n) => ['GenerateKey', 'NewKeyFromSeed', 'SignTo', 'Verify'].map((f) => `${CIRCL_SIGN}/mldsa${n}.${f}`)),
    'github.com/cloudflare/circl/kem/hybrid.X25519MLKEM768',
  ],
  handle: (s) => {
    if (s.api.endsWith('hybrid.X25519MLKEM768')) return [implied('X25519MLKEM768', { params: { parameterSet: 'X25519MLKEM768' }, operation: 'encapsulate', purpose: 'key-establishment' })];
    const kemSet = /mlkem(\d+)\.\w+$/.exec(s.api)?.[1];
    const f = lastSegment(s.api)!;
    if (kemSet) return [implied('ML-KEM', { params: { parameterSet: `ML-KEM-${kemSet}` }, operation: f === 'GenerateKeyPair' ? 'keygen' : 'key-import', purpose: 'key-establishment' })];
    const dsaSet = /mldsa(\d+)\.\w+$/.exec(s.api)![1];
    const operation: Draft['operation'] = f === 'SignTo' ? 'sign' : f === 'Verify' ? 'verify' : f === 'GenerateKey' ? 'keygen' : 'key-import';
    return [implied('ML-DSA', { params: { parameterSet: `ML-DSA-${dsaSet}` }, operation, purpose: 'authentication' })];
  },
};

// ---------------- HPKE (crypto/hpke in Go 1.26, filippo.io/hpke) ----------------

const HPKE_KEMS: Record<string, { algorithm: string; params: CryptoParams }> = {
  MLKEM768X25519: { algorithm: 'X25519MLKEM768', params: { parameterSet: 'X25519MLKEM768' } },
  MLKEM768P256: { algorithm: 'SecP256r1MLKEM768', params: { parameterSet: 'SecP256r1MLKEM768' } },
  MLKEM1024P384: { algorithm: 'SecP384r1MLKEM1024', params: { parameterSet: 'SecP384r1MLKEM1024' } },
  MLKEM768: { algorithm: 'ML-KEM', params: { parameterSet: 'ML-KEM-768' } },
  MLKEM1024: { algorithm: 'ML-KEM', params: { parameterSet: 'ML-KEM-1024' } },
};
const hpkeDraft = (s: CallSite): Draft[] => {
  const kem = lastSegment(s.api)!;
  if (kem === 'DHKEM') {
    const c = /\.(\w+)$/.exec(apiOf(s.args[0]) ?? '')?.[1];
    const e = c ? ECDH_CURVES[c] : undefined;
    return [implied(e?.algorithm ?? 'ECDH', { algorithmRaw: `DHKEM(${c ?? '?'})`, params: e?.params ?? {}, operation: 'encapsulate', purpose: 'key-establishment', notes: ['HPKE with a classical Diffie-Hellman KEM.'] })];
  }
  const e = HPKE_KEMS[kem];
  return [implied(e.algorithm, { algorithmRaw: kem, params: e.params, operation: 'encapsulate', purpose: 'key-establishment', notes: ['HPKE (RFC 9180) key encapsulation.'] })];
};
const HPKE_APIS = [...Object.keys(HPKE_KEMS), 'DHKEM'];
const hpkeStd: Rule = { id: 'go.hpke', version: 1, library: std('crypto/hpke'), apis: HPKE_APIS.map((k) => `crypto/hpke.${k}`), handle: hpkeDraft };
const hpkeFilippo: Rule = { id: 'go.filippo-hpke', version: 1, library: lib('filippo.io/hpke', 'golang'), apis: HPKE_APIS.map((k) => `filippo.io/hpke.${k}`), handle: hpkeDraft };

// ---------------- symmetric ciphers ----------------

const MODES: Record<string, string> = {
  NewGCM: 'gcm', NewGCMWithNonceSize: 'gcm', NewGCMWithTagSize: 'gcm', NewGCMWithRandomNonce: 'gcm',
  NewCBCEncrypter: 'cbc', NewCBCDecrypter: 'cbc', NewCFBEncrypter: 'cfb', NewCFBDecrypter: 'cfb', NewOFB: 'ofb', NewCTR: 'ctr',
};
/** Mode constructors folded into the block cipher they wrap (see the Go front-end). */
export const GO_ABSORB: Record<string, string> = Object.fromEntries(Object.entries(MODES).map(([k, v]) => [`crypto/cipher.${k}`, v]));

const BLOCK: Record<string, string> = { 'crypto/aes.NewCipher': 'AES', 'crypto/des.NewCipher': 'DES', 'crypto/des.NewTripleDESCipher': '3DES', [`${X}/blowfish.NewCipher`]: 'Blowfish', [`${X}/blowfish.NewSaltedCipher`]: 'Blowfish', [`${X}/cast5.NewCipher`]: 'CAST5' };
function blockDraft(s: CallSite): Draft[] {
  const algorithm = BLOCK[s.api];
  const m = s.kwargs['.mode'];
  let mode = m?.kind === 'string' ? m.value : undefined;
  const notes: string[] = [];
  if (!mode && (s.kwargs['.Encrypt'] || s.kwargs['.Decrypt'])) {
    mode = 'ecb';
    notes.push('Block.Encrypt or Decrypt is called directly on the cipher: each block is encrypted on its own (ECB).');
  }
  if (!mode) notes.push('Mode follows the crypto/cipher wrapper, which is not in this function.');
  if (algorithm === 'AES') notes.push('AES key size follows the key bytes passed in.');
  return [implied(algorithm, { algorithmRaw: `${s.api.split('/').pop()}${mode ? `-${mode.toUpperCase()}` : ''}`, params: defined({ mode }), operation: 'encrypt', purpose: 'data-encryption', notes })];
}
const blockRule: Rule = { id: 'go.block-cipher', version: 1, library: std('crypto/cipher'), apis: Object.keys(BLOCK).filter((k) => k.startsWith('crypto/')), handle: blockDraft };
const xBlockRule: Rule = { id: 'go.x-block-cipher', version: 1, library: XCRYPTO, apis: Object.keys(BLOCK).filter((k) => k.startsWith(X)), handle: blockDraft };
const modeRule: Rule = {
  id: 'go.cipher-mode', version: 1, library: std('crypto/cipher'), apis: Object.keys(GO_ABSORB),
  handle: (s) => [{ algorithmRaw: lastSegment(s.api), params: { mode: GO_ABSORB[s.api] }, operation: 'encrypt', purpose: 'data-encryption', resolution: 'unresolved', confidence: 'high', notes: ['The block cipher comes from elsewhere; its algorithm is not resolved from this function.'] }],
};
const rc4: Rule = {
  id: 'go.rc4', version: 1, library: std('crypto/rc4'), apis: ['crypto/rc4.NewCipher'],
  handle: () => [implied('RC4', { params: {}, operation: 'encrypt', purpose: 'data-encryption' })],
};
const chacha: Rule = {
  id: 'go.x-chacha20poly1305', version: 1, library: XCRYPTO, apis: [`${X}/chacha20poly1305.New`, `${X}/chacha20poly1305.NewX`],
  handle: (s) => [implied('ChaCha20-Poly1305', { algorithmRaw: s.api.endsWith('NewX') ? 'XChaCha20-Poly1305' : 'ChaCha20-Poly1305', params: { keySize: 256 }, operation: 'encrypt', purpose: 'data-encryption' })],
};

// ---------------- KDFs and passwords ----------------

function kdfDraft(s: CallSite): Draft[] {
  const pkg = s.api.split('/').pop()!.split('.')[0];
  if (pkg === 'pbkdf2') {
    const isStd = s.api.startsWith('crypto/');
    return [implied('PBKDF2', { params: defined({ hash: hashOf(s.args[isStd ? 0 : 4]), iterations: num(s.args[isStd ? 3 : 2]) }), operation: 'keyderive', purpose: 'key-derivation' })];
  }
  if (pkg === 'scrypt') return [implied('scrypt', { params: {}, operation: 'keyderive', purpose: 'key-derivation' })];
  if (pkg === 'argon2') return [implied('Argon2', { algorithmRaw: s.api.endsWith('IDKey') ? 'Argon2id' : 'Argon2i', params: {}, operation: 'keyderive', purpose: 'key-derivation' })];
  if (pkg === 'bcrypt') return [implied('bcrypt', { params: {}, operation: 'keyderive', purpose: 'password-storage' })];
  return [implied('HKDF', { params: defined({ hash: hashOf(s.args[0]) }), operation: 'keyderive', purpose: 'key-derivation' })];
}
const kdf: Rule = {
  id: 'go.x-kdf', version: 1, library: XCRYPTO,
  apis: [`${X}/pbkdf2.Key`, `${X}/scrypt.Key`, `${X}/argon2.IDKey`, `${X}/argon2.Key`, `${X}/bcrypt.GenerateFromPassword`, `${X}/hkdf.New`, `${X}/hkdf.Extract`, `${X}/hkdf.Expand`],
  handle: kdfDraft,
};
const stdKdf: Rule = { id: 'go.kdf', version: 1, library: std('crypto'), apis: ['crypto/pbkdf2.Key', 'crypto/hkdf.Key', 'crypto/hkdf.Extract', 'crypto/hkdf.Expand'], handle: kdfDraft };

// ---------------- X.509 ----------------

const x509Sign: Rule = {
  id: 'go.x509.sign', version: 1, library: std('crypto/x509'), apis: ['CreateCertificate', 'CreateCertificateRequest', 'CreateRevocationList'].map((m) => `crypto/x509.${m}`),
  handle: () => [{ params: {}, operation: 'sign', purpose: 'authentication', resolution: 'unresolved', confidence: 'high', notes: ['X.509 signing: the signature algorithm follows the issuer key (RSA, ECDSA, Ed25519...). Certificates and their chains need a PKI migration plan.'] }],
};
const x509Rsa: Rule = {
  id: 'go.x509.rsa-key', version: 1, library: std('crypto/x509'), apis: ['ParsePKCS1PrivateKey', 'ParsePKCS1PublicKey'].map((m) => `crypto/x509.${m}`),
  handle: () => [implied('RSA', { params: {}, operation: 'key-import', purpose: 'unknown', notes: ['PKCS#1 is an RSA-only key format.'] })],
};

// ---------------- TLS ----------------

const TLS_VERSIONS: Record<string, string> = { VersionSSL30: 'SSLv3', VersionTLS10: 'TLSv1', VersionTLS11: 'TLSv1.1', VersionTLS12: 'TLSv1.2', VersionTLS13: 'TLSv1.3' };
const TLS_GROUPS: Record<string, string> = { X25519MLKEM768: 'X25519MLKEM768', SecP256r1MLKEM768: 'SecP256r1MLKEM768', SecP384r1MLKEM1024: 'SecP384r1MLKEM1024', X25519: 'X25519', CurveP256: 'P-256', CurveP384: 'P-384', CurveP521: 'P-521' };
const GO_GROUPS = 'CurvePreferences is not set, so Go picks the key exchange groups: Go 1.24 and later offer X25519MLKEM768 by default (unless GODEBUG tlsmlkem=0), Go 1.23 offered the pre-standard X25519Kyber768Draft00, and earlier versions offer classical groups only. Check the Go version that builds this code.';

const tlsVersion = (v: Value | undefined) => TLS_VERSIONS[lastSegment(apiOf(v)) ?? ''];

function tlsFromFields(fields: Record<string, Value>): Draft {
  const min = tlsVersion(fields.MinVersion);
  const max = tlsVersion(fields.MaxVersion);
  const curves = fields.CurvePreferences;
  const groups = curves?.kind === 'array' ? curves.items.map((c) => TLS_GROUPS[lastSegment(apiOf(c)) ?? '']) : undefined;
  const suites = fields.CipherSuites;
  const names = suites?.kind === 'array' ? suites.items.map((c) => lastSegment(apiOf(c))) : undefined;
  const unresolved = (fields.MinVersion && !min) || (fields.MaxVersion && !max) || (curves && (!groups || groups.some((g) => !g))) || (suites && (!names || names.some((n) => !n)));
  return tlsDraft({ min, max, groups: groups?.every(Boolean) ? (groups as string[]) : undefined, ciphers: names?.every(Boolean) ? names.join(':') : undefined, runtimeNote: GO_GROUPS, unresolved: !!unresolved });
}

const tlsConfig: Rule = {
  id: 'go.tls.config', version: 1, library: std('crypto/tls'), apis: ['crypto/tls.Config'],
  handle: (s) => [tlsFromFields(s.kwargs)],
};

/** `cfg.MinVersion = tls.VersionTLS10` and the other tls.Config fields that matter. */
export function goAssignDraft(attribute: string, value: Value): Draft | undefined {
  const d = tlsFromFields({ [attribute]: value });
  if (d.resolution === 'unresolved') return undefined;
  return d;
}
export const GO_ATTRIBUTES = new Set(['MinVersion', 'MaxVersion', 'CurvePreferences', 'CipherSuites']);

// ---------------- JWT ----------------

const jwtRule: Rule = {
  id: 'go.golang-jwt', version: 1, library: JWT,
  apis: ['github.com/golang-jwt/jwt', 'github.com/dgrijalva/jwt-go'].flatMap((p) => [`${p}.New`, `${p}.NewWithClaims`]),
  handle: (s: CallSite) => {
    const a = s.args[0];
    const byName = a?.kind === 'call' && /\.GetSigningMethod$/.test(a.api) && a.args[0]?.kind === 'string' ? a.args[0].value : undefined;
    const m = byName ?? /SigningMethod(\w+)$/.exec(apiOf(a) ?? '')?.[1];
    const alg = m === 'EdDSA' ? 'EdDSA' : m === 'None' ? 'none' : m;
    const n = alg ? normalizeJose(alg) : undefined;
    if (!n) return [{ params: {}, operation: 'sign', purpose: 'authentication', resolution: 'unresolved', confidence: 'high', notes: ['Signing method not resolved from the source.'] }];
    const notes = s.api.includes('dgrijalva') ? ['github.com/dgrijalva/jwt-go is unmaintained; its successor is github.com/golang-jwt/jwt.'] : [];
    return [{ algorithmRaw: alg, algorithm: n.algorithm, params: n.params, operation: 'sign', purpose: 'authentication', resolution: 'resolved', confidence: 'high', notes }];
  },
};

export const GO_RULES: Rule[] = [
  hashRule, xHashRule, hmacRule, rsaKeygen, rsaUse, ecdsaKeygen, ecdsaUse, ed25519, dsa, ellipticKeygen, ecdh, curve25519, naclBox, naclSecretbox,
  mlkem, circl, hpkeStd, hpkeFilippo, blockRule, xBlockRule, modeRule, rc4, chacha, kdf, stdKdf, x509Sign, x509Rsa, tlsConfig, jwtRule,
  ...GO_PAIRING,
];
export const GO_FOLLOW_UPS = new Set(['Encrypt', 'Decrypt']);
