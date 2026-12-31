/**
 * Normalizes algorithm names as they appear in source code into registry ids plus parameters.
 * Each namespace has its own table, because the same string means different things in different
 * APIs ("ES256" is a JOSE signature, "aes256" an OpenSSL cipher). Unknown strings return
 * undefined: the caller records them as unresolved rather than guessing.
 */
import type { CryptoParams } from '../core/model';

export interface Normalized {
  algorithm: string;
  params: CryptoParams;
}

export type Namespace = 'digest' | 'cipher' | 'keytype' | 'curve' | 'jose' | 'jwe-enc' | 'webcrypto' | 'tls-group';

const clean = (s: string) => s.trim().toLowerCase().replace(/_/g, '-');

// ---------- Curves ----------
const CURVES: Record<string, string> = {
  'p-192': 'P-192', prime192v1: 'P-192', secp192r1: 'P-192',
  'p-224': 'P-224', secp224r1: 'P-224',
  'p-256': 'P-256', prime256v1: 'P-256', secp256r1: 'P-256', 'nistp256': 'P-256', 'es256': 'P-256',
  'p-384': 'P-384', secp384r1: 'P-384', nistp384: 'P-384',
  'p-521': 'P-521', secp521r1: 'P-521', nistp521: 'P-521',
  secp256k1: 'secp256k1', 'p-256k': 'secp256k1',
  brainpoolp256r1: 'brainpoolP256r1', brainpoolp384r1: 'brainpoolP384r1', brainpoolp512r1: 'brainpoolP512r1',
  curve25519: 'Curve25519', x25519: 'Curve25519', ed25519: 'Curve25519',
  curve448: 'Curve448', x448: 'Curve448', ed448: 'Curve448',
};

export function normalizeCurve(raw: string): string | undefined {
  return CURVES[clean(raw).replace(/^nist\//, '').replace(/^secg\//, '')];
}

// ---------- Digests (OpenSSL / Node / hashlib / Web Crypto names) ----------
const DIGESTS: Record<string, string> = {
  md5: 'MD5', md4: 'MD4',
  sha1: 'SHA-1', 'sha-1': 'SHA-1',
  sha224: 'SHA-224', 'sha-224': 'SHA-224',
  sha256: 'SHA-256', 'sha-256': 'SHA-256',
  sha384: 'SHA-384', 'sha-384': 'SHA-384',
  sha512: 'SHA-512', 'sha-512': 'SHA-512',
  'sha512-224': 'SHA-512/224', 'sha-512/224': 'SHA-512/224',
  'sha512-256': 'SHA-512/256', 'sha-512/256': 'SHA-512/256',
  'sha3-224': 'SHA3-224', 'sha3-256': 'SHA3-256', 'sha3-384': 'SHA3-384', 'sha3-512': 'SHA3-512',
  shake128: 'SHAKE128', shake256: 'SHAKE256',
  ripemd160: 'RIPEMD-160', 'ripemd-160': 'RIPEMD-160', rmd160: 'RIPEMD-160',
  blake2b512: 'BLAKE2', blake2s256: 'BLAKE2', blake2b: 'BLAKE2', blake2s: 'BLAKE2',
};

/** Digest names, including OpenSSL signature combos like "RSA-SHA256" and "ecdsa-with-SHA1". */
export function normalizeDigest(raw: string): Normalized | undefined {
  const s = clean(raw);
  const d = DIGESTS[s];
  if (d) return { algorithm: d, params: {} };
  const combo = /^(rsa|dsa|ecdsa)-(?:with-)?(.+)$/.exec(s);
  if (combo) {
    const hash = DIGESTS[combo[2]];
    if (!hash) return undefined;
    const alg = combo[1] === 'rsa' ? 'RSA' : combo[1] === 'dsa' ? 'DSA' : 'ECDSA';
    return { algorithm: alg, params: { hash } };
  }
  return undefined;
}

/** For hashes only: SHA-256 from "sha256", never a signature combo. */
export function digestName(raw: string): string | undefined {
  return DIGESTS[clean(raw)];
}

// ---------- Ciphers (OpenSSL names, as used by Node createCipheriv and node-forge) ----------
export function normalizeCipher(raw: string): Normalized | undefined {
  const s = clean(raw);
  let m = /^aes-?(128|192|256)(?:-(cbc|ecb|gcm|ccm|ctr|cfb|cfb1|cfb8|ofb|ocb|xts|wrap|siv))?$/.exec(s);
  if (m) {
    const mode = m[2]?.replace(/cfb\d*/, 'cfb');
    return { algorithm: 'AES', params: { keySize: Number(m[1]), mode: mode ?? 'cbc' } };
  }
  m = /^id-aes(128|192|256)-(gcm|wrap|ccm)$/.exec(s);
  if (m) return { algorithm: 'AES', params: { keySize: Number(m[1]), mode: m[2] } };
  if (s === 'chacha20-poly1305') return { algorithm: 'ChaCha20-Poly1305', params: { keySize: 256 } };
  if (s === 'chacha20') return { algorithm: 'ChaCha20', params: { keySize: 256 } };
  if (/^des-ede3(-cbc|-cfb|-ofb|-ecb)?$|^des3$|^3des$|^tripledes$/.test(s)) return { algorithm: '3DES', params: { mode: /-(cbc|cfb|ofb|ecb)$/.exec(s)?.[1] ?? 'cbc' } };
  if (/^des-ede(-cbc|-ecb)?$/.test(s)) return { algorithm: '3DES', params: { mode: /-(cbc|ecb)$/.exec(s)?.[1] ?? 'ecb' } };
  if (/^des(-cbc|-ecb|-cfb|-ofb)?$/.test(s)) return { algorithm: 'DES', params: { mode: /-(cbc|ecb|cfb|ofb)$/.exec(s)?.[1] ?? 'cbc' } };
  if (/^rc4(-40|-hmac-md5)?$|^arc4$|^arcfour$/.test(s)) return { algorithm: 'RC4', params: {} };
  if (/^rc2(-cbc|-ecb|-40-cbc|-64-cbc)?$/.test(s)) return { algorithm: 'RC2', params: {} };
  if (/^(bf|blowfish)(-cbc|-ecb|-cfb|-ofb)?$/.test(s)) return { algorithm: 'Blowfish', params: { mode: /-(cbc|ecb|cfb|ofb)$/.exec(s)?.[1] } };
  return undefined;
}

// ---------- Key types (Node generateKeyPair, KeyObject.asymmetricKeyType) ----------
const ML_KEM = /^ml-?kem-?(512|768|1024)$/;
const ML_DSA = /^ml-?dsa-?(44|65|87)$/;
const SLH_DSA = /^slh-?dsa-?(sha2|shake)-?(128|192|256)([sf])$/;

export function normalizeKeyType(raw: string): Normalized | undefined {
  const s = clean(raw);
  switch (s) {
    case 'rsa':
      return { algorithm: 'RSA', params: {} };
    case 'rsa-pss':
      return { algorithm: 'RSA', params: { padding: 'pss' } };
    case 'dsa':
      return { algorithm: 'DSA', params: {} };
    case 'ec':
      return { algorithm: 'EC', params: {} };
    case 'ed25519':
      return { algorithm: 'Ed25519', params: { curve: 'Curve25519' } };
    case 'ed448':
      return { algorithm: 'Ed448', params: { curve: 'Curve448' } };
    case 'x25519':
      return { algorithm: 'X25519', params: { curve: 'Curve25519' } };
    case 'x448':
      return { algorithm: 'X448', params: { curve: 'Curve448' } };
    case 'dh':
      return { algorithm: 'DH', params: {} };
    case 'bls':
    case 'bls-signature':
      return { algorithm: 'BLS', params: {} };
    case 'groth16':
    case 'pairing':
      return { algorithm: 'Pairing', params: {} };
    case 'bls12-381':
    case 'bls12381':
      return { algorithm: 'Pairing', params: { curve: 'BLS12-381' } };
    case 'bn254':
    case 'alt-bn128':
    case 'bn128':
      return { algorithm: 'Pairing', params: { curve: 'BN254' } };
  }
  return pqc(s);
}

function pqc(s: string): Normalized | undefined {
  let m = ML_KEM.exec(s);
  if (m) return { algorithm: 'ML-KEM', params: { parameterSet: `ML-KEM-${m[1]}` } };
  m = ML_DSA.exec(s);
  if (m) return { algorithm: 'ML-DSA', params: { parameterSet: `ML-DSA-${m[1]}` } };
  m = SLH_DSA.exec(s);
  if (m) return { algorithm: 'SLH-DSA', params: { parameterSet: `SLH-DSA-${m[1].toUpperCase()}-${m[2]}${m[3]}` } };
  return undefined;
}

// ---------- JOSE (JWS "alg", JWE "alg") ----------
export function normalizeJose(raw: string): Normalized | undefined {
  const s = raw.trim();
  let m = /^(RS|PS|ES|HS)(256|384|512)$/.exec(s);
  if (m) {
    const hash = `SHA-${m[2]}`;
    if (m[1] === 'HS') return { algorithm: 'HMAC', params: { hash } };
    if (m[1] === 'RS') return { algorithm: 'RSA', params: { hash, padding: 'pkcs1v15' } };
    if (m[1] === 'PS') return { algorithm: 'RSA', params: { hash, padding: 'pss' } };
    const curve = m[2] === '256' ? 'P-256' : m[2] === '384' ? 'P-384' : 'P-521';
    return { algorithm: 'ECDSA', params: { hash, curve } };
  }
  if (s === 'ES256K') return { algorithm: 'ECDSA', params: { hash: 'SHA-256', curve: 'secp256k1' } };
  if (s === 'EdDSA') return { algorithm: 'Ed25519', params: { curve: 'Curve25519' } }; // Ed25519 is the common case; Ed448 is possible
  if (s === 'Ed25519') return { algorithm: 'Ed25519', params: { curve: 'Curve25519' } };
  if (s === 'Ed448') return { algorithm: 'Ed448', params: { curve: 'Curve448' } };
  if (s === 'RSA1_5') return { algorithm: 'RSA', params: { padding: 'pkcs1v15' } };
  m = /^RSA-OAEP(?:-(256|384|512))?$/.exec(s);
  if (m) return { algorithm: 'RSA', params: { padding: 'oaep', hash: m[1] ? `SHA-${m[1]}` : 'SHA-1' } };
  if (/^ECDH-ES(\+A(128|192|256)KW)?$/.test(s)) return { algorithm: 'ECDH', params: {} };
  m = /^A(128|192|256)(KW|GCMKW)$/.exec(s);
  if (m) return { algorithm: 'AES', params: { keySize: Number(m[1]), mode: m[2] === 'KW' ? 'wrap' : 'gcm' } };
  m = /^ML-DSA-(44|65|87)$/.exec(s);
  if (m) return { algorithm: 'ML-DSA', params: { parameterSet: `ML-DSA-${m[1]}` } };
  if (s === 'none') return { algorithm: 'none', params: {} };
  return undefined;
}

export function normalizeJweEnc(raw: string): Normalized | undefined {
  const s = raw.trim();
  let m = /^A(128|192|256)GCM$/.exec(s);
  if (m) return { algorithm: 'AES', params: { keySize: Number(m[1]), mode: 'gcm' } };
  m = /^A(128|192|256)CBC-HS(256|384|512)$/.exec(s);
  if (m) return { algorithm: 'AES', params: { keySize: Number(m[1]), mode: 'cbc', hash: `SHA-${m[2]}` } };
  return undefined;
}

// ---------- Web Crypto algorithm names ----------
export function normalizeWebCrypto(raw: string): Normalized | undefined {
  const s = raw.trim().toUpperCase();
  switch (s) {
    case 'RSASSA-PKCS1-V1_5':
      return { algorithm: 'RSA', params: { padding: 'pkcs1v15' } };
    case 'RSA-PSS':
      return { algorithm: 'RSA', params: { padding: 'pss' } };
    case 'RSA-OAEP':
      return { algorithm: 'RSA', params: { padding: 'oaep' } };
    case 'ECDSA':
      return { algorithm: 'ECDSA', params: {} };
    case 'ECDH':
      return { algorithm: 'ECDH', params: {} };
    case 'ED25519':
      return { algorithm: 'Ed25519', params: { curve: 'Curve25519' } };
    case 'ED448':
      return { algorithm: 'Ed448', params: { curve: 'Curve448' } };
    case 'X25519':
      return { algorithm: 'X25519', params: { curve: 'Curve25519' } };
    case 'X448':
      return { algorithm: 'X448', params: { curve: 'Curve448' } };
    case 'AES-GCM':
    case 'AES-CBC':
    case 'AES-CTR':
    case 'AES-OCB':
      return { algorithm: 'AES', params: { mode: s.slice(4).toLowerCase() } };
    case 'AES-KW':
      return { algorithm: 'AES', params: { mode: 'wrap' } };
    case 'HMAC':
      return { algorithm: 'HMAC', params: {} };
    case 'PBKDF2':
      return { algorithm: 'PBKDF2', params: {} };
    case 'HKDF':
      return { algorithm: 'HKDF', params: {} };
    case 'CHACHA20-POLY1305':
      return { algorithm: 'ChaCha20-Poly1305', params: { keySize: 256 } };
  }
  const d = digestName(raw);
  if (d) return { algorithm: d, params: {} };
  return pqc(clean(raw));
}

// ---------- TLS named groups ----------
export function normalizeTlsGroup(raw: string): Normalized | undefined {
  const s = raw.trim();
  const lower = s.toLowerCase();
  if (lower === 'x25519mlkem768') return { algorithm: 'X25519MLKEM768', params: { parameterSet: 'X25519MLKEM768' } };
  if (lower === 'secp256r1mlkem768') return { algorithm: 'SecP256r1MLKEM768', params: { parameterSet: 'SecP256r1MLKEM768' } };
  if (lower === 'secp384r1mlkem1024') return { algorithm: 'SecP384r1MLKEM1024', params: { parameterSet: 'SecP384r1MLKEM1024' } };
  if (/^(mlkem|ml-kem)(512|768|1024)$/.test(lower)) return { algorithm: 'ML-KEM', params: { parameterSet: `ML-KEM-${lower.replace(/\D/g, '')}` } };
  if (lower === 'x25519') return { algorithm: 'X25519', params: { curve: 'Curve25519' } };
  if (lower === 'x448') return { algorithm: 'X448', params: { curve: 'Curve448' } };
  const curve = normalizeCurve(s);
  if (curve) return { algorithm: 'ECDH', params: { curve } };
  if (/^ffdhe(2048|3072|4096|6144|8192)$/.test(lower)) return { algorithm: 'DH', params: { keySize: Number(lower.slice(5)) } };
  return undefined;
}

export function normalize(raw: string, ns: Namespace): Normalized | undefined {
  switch (ns) {
    case 'digest':
      return normalizeDigest(raw);
    case 'cipher':
      return normalizeCipher(raw);
    case 'keytype':
      return normalizeKeyType(raw);
    case 'curve': {
      const c = normalizeCurve(raw);
      return c ? { algorithm: 'EC', params: { curve: c } } : undefined;
    }
    case 'jose':
      return normalizeJose(raw);
    case 'jwe-enc':
      return normalizeJweEnc(raw);
    case 'webcrypto':
      return normalizeWebCrypto(raw);
    case 'tls-group':
      return normalizeTlsGroup(raw);
  }
}
