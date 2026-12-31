/**
 * Python rules: hashlib, hmac, ssl, cryptography (hazmat and Fernet), PyCryptodome (Crypto and
 * Cryptodome namespaces), PyJWT, python-jose and liboqs-python.
 *
 * Constructors used only as arguments (hashes.SHA256(), ec.SECP256R1(), padding.PSS(), modes.ECB())
 * have no rule of their own: the rule for the call that receives them reads them, so one call
 * produces one finding.
 */
import type { CryptoParams, Purpose } from '../core/model';
import { digestName, normalizeCurve, normalizeKeyType, normalizeTlsGroup } from '../registry/normalize';
import { apiOf, num, str, type CallSite, type Value } from '../detectors/ir';
import { defined, fromValue, implied, lastSegment, lib, type Draft, type Rule } from './helpers';
import { PY_PAIRING } from './pairing';

const HASHLIB = lib('hashlib', 'builtin');
const HMAC = lib('hmac', 'builtin');
const SSL = lib('ssl', 'builtin');
const CRYPTOGRAPHY = lib('cryptography', 'pypi');
const PYCRYPTODOME = lib('pycryptodome', 'pypi');
const PYJWT = lib('PyJWT', 'pypi');
const PYJOSE = lib('python-jose', 'pypi');
const LIBOQS = lib('liboqs-python', 'pypi');

const kw = (s: CallSite, name: string, index?: number): Value | undefined => s.kwargs[name] ?? (index !== undefined ? s.args[index] : undefined);

/** Bytes passed as a key: `os.urandom(32)`, `secrets.token_bytes(16)`, `get_random_bytes(24)` give a key size. */
function keyBits(v: Value | undefined): number | undefined {
  if (v?.kind === 'call' && /(^os\.urandom|^secrets\.token_bytes|get_random_bytes)$/.test(v.api)) {
    const n = num(v.args[0]);
    return n ? n * 8 : undefined;
  }
  if (v?.kind === 'call' && /\.generate_key$/.test(v.api)) return num(v.kwargs.bit_length ?? v.args[0]);
  return undefined;
}

// ---------------- hashlib / hmac ----------------

const HASHLIB_FUNCS: Record<string, string> = {
  md5: 'MD5', sha1: 'SHA-1', sha224: 'SHA-224', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512',
  sha3_224: 'SHA3-224', sha3_256: 'SHA3-256', sha3_384: 'SHA3-384', sha3_512: 'SHA3-512', shake_128: 'SHAKE128', shake_256: 'SHAKE256',
  blake2b: 'BLAKE2', blake2s: 'BLAKE2',
};

function nonSecurity(s: CallSite, d: Draft): Draft {
  const u = s.kwargs.usedforsecurity;
  if (u?.kind === 'bool' && u.value === false) return { ...d, purpose: 'non-security', notes: [...d.notes, 'Declared usedforsecurity=False: a non-security use such as a cache key or checksum.'] };
  return d;
}

const hashlibFixed: Rule = {
  id: 'py.hashlib.hash', version: 1, library: HASHLIB, apis: Object.keys(HASHLIB_FUNCS).map((k) => `hashlib.${k}`),
  handle: (s) => [nonSecurity(s, implied(HASHLIB_FUNCS[s.api.slice(8)], { algorithmRaw: s.api.slice(8), params: {}, operation: 'digest', purpose: 'integrity' }))],
};

const hashlibNew: Rule = {
  id: 'py.hashlib.new', version: 1, library: HASHLIB, apis: ['hashlib.new'],
  handle: (s) => [nonSecurity(s, fromValue(kw(s, 'name', 0), 'digest', { params: {}, operation: 'digest', purpose: 'integrity' }))],
};

const hashlibPbkdf2: Rule = {
  id: 'py.hashlib.pbkdf2', version: 1, library: HASHLIB, apis: ['hashlib.pbkdf2_hmac'],
  handle: (s) => {
    const h = str(kw(s, 'hash_name', 0));
    return [implied('PBKDF2', { algorithmRaw: `pbkdf2_hmac-${h ?? '?'}`, params: defined({ hash: h ? digestName(h) : undefined, iterations: num(kw(s, 'iterations', 3)) }), operation: 'keyderive', purpose: 'key-derivation' })];
  },
};

const hashlibScrypt: Rule = {
  id: 'py.hashlib.scrypt', version: 1, library: HASHLIB, apis: ['hashlib.scrypt'],
  handle: () => [implied('scrypt', { params: {}, operation: 'keyderive', purpose: 'key-derivation' })],
};

/** A digest given as a hashlib constructor, a name string, or a cryptography/Crypto.Hash class. */
function digestOf(v: Value | undefined): string | undefined {
  if (v?.kind === 'string') return digestName(v.value);
  const api = apiOf(v);
  if (!api) return undefined;
  const last = lastSegment(api)!;
  if (HASHLIB_FUNCS[last]) return HASHLIB_FUNCS[last];
  return CLASS_HASHES[last];
}

const CLASS_HASHES: Record<string, string> = {
  MD5: 'MD5', SHA1: 'SHA-1', SHA224: 'SHA-224', SHA256: 'SHA-256', SHA384: 'SHA-384', SHA512: 'SHA-512', SHA512_224: 'SHA-512/224', SHA512_256: 'SHA-512/256',
  SHA3_224: 'SHA3-224', SHA3_256: 'SHA3-256', SHA3_384: 'SHA3-384', SHA3_512: 'SHA3-512', SHAKE128: 'SHAKE128', SHAKE256: 'SHAKE256', BLAKE2b: 'BLAKE2', BLAKE2s: 'BLAKE2', RIPEMD160: 'RIPEMD-160', SM3: 'SM3',
};

const hmacNew: Rule = {
  id: 'py.hmac', version: 1, library: HMAC, apis: ['hmac.new', 'hmac.HMAC', 'hmac.digest'],
  handle: (s) => {
    const dm = kw(s, s.api === 'hmac.digest' ? 'digest' : 'digestmod', 2);
    const hash = digestOf(dm);
    return [implied('HMAC', { algorithmRaw: `HMAC${hash ? `-${hash}` : ''}`, params: defined({ hash }), operation: 'tag', purpose: 'integrity', notes: hash ? [] : ['Digest not resolved from the source.'] })];
  },
};

// ---------------- cryptography ----------------

const C = 'cryptography.hazmat.primitives';
const ASYM = `${C}.asymmetric`;

const CURVE_CLASSES: Record<string, string> = { SECP192R1: 'P-192', SECP224R1: 'P-224', SECP256R1: 'P-256', SECP384R1: 'P-384', SECP521R1: 'P-521', SECP256K1: 'secp256k1', BrainpoolP256R1: 'brainpoolP256r1', BrainpoolP384R1: 'brainpoolP384r1', BrainpoolP512R1: 'brainpoolP512r1' };

function curveOf(v: Value | undefined): string | undefined {
  if (v?.kind === 'string') return normalizeCurve(v.value);
  const last = lastSegment(apiOf(v));
  return last ? CURVE_CLASSES[last] : undefined;
}

const rsaGen: Rule = {
  id: 'py.cryptography.rsa-keygen', version: 1, library: CRYPTOGRAPHY, apis: [`${ASYM}.rsa.generate_private_key`],
  handle: (s) => [implied('RSA', { params: defined({ keySize: num(kw(s, 'key_size', 1)) }), operation: 'keygen', purpose: 'unknown', notes: ['An RSA key pair can sign or encrypt; the purpose is decided where the key is used.'] })],
};
const dsaGen: Rule = {
  id: 'py.cryptography.dsa-keygen', version: 1, library: CRYPTOGRAPHY, apis: [`${ASYM}.dsa.generate_private_key`, `${ASYM}.dsa.generate_parameters`],
  handle: (s) => [implied('DSA', { params: defined({ keySize: num(kw(s, 'key_size', 0)) }), operation: 'keygen', purpose: 'authentication' })],
};
const dhGen: Rule = {
  id: 'py.cryptography.dh', version: 1, library: CRYPTOGRAPHY, apis: [`${ASYM}.dh.generate_parameters`],
  handle: (s) => [implied('DH', { params: defined({ keySize: num(kw(s, 'key_size', 1)) }), operation: 'keygen', purpose: 'key-establishment' })],
};
const ecGen: Rule = {
  id: 'py.cryptography.ec-keygen', version: 1, library: CRYPTOGRAPHY, apis: [`${ASYM}.ec.generate_private_key`, `${ASYM}.ec.derive_private_key`],
  handle: (s) => {
    const curve = curveOf(kw(s, 'curve', s.api.endsWith('derive_private_key') ? 1 : 0));
    return [implied('EC', { params: defined({ curve }), operation: 'keygen', purpose: 'unknown', notes: ['An EC key pair can serve ECDSA or ECDH; the purpose is decided where the key is used.'] })];
  },
};
const ED_X: Record<string, { alg: string; purpose: Purpose; curve: string }> = {
  'ed25519.Ed25519PrivateKey': { alg: 'Ed25519', purpose: 'authentication', curve: 'Curve25519' },
  'ed448.Ed448PrivateKey': { alg: 'Ed448', purpose: 'authentication', curve: 'Curve448' },
  'x25519.X25519PrivateKey': { alg: 'X25519', purpose: 'key-establishment', curve: 'Curve25519' },
  'x448.X448PrivateKey': { alg: 'X448', purpose: 'key-establishment', curve: 'Curve448' },
};
const edxGen: Rule = {
  id: 'py.cryptography.edx-keygen', version: 1, library: CRYPTOGRAPHY, apis: Object.keys(ED_X).map((k) => `${ASYM}.${k}.generate`),
  handle: (s) => {
    const e = ED_X[s.api.slice(ASYM.length + 1, -'.generate'.length)];
    return [implied(e.alg, { params: { curve: e.curve }, operation: 'keygen', purpose: e.purpose })];
  },
};
const edxUse: Rule = {
  id: 'py.cryptography.edx-use', version: 1, library: CRYPTOGRAPHY, apis: Object.keys(ED_X).flatMap((k) => ['sign', 'exchange'].map((m) => `${ASYM}.${k}.generate().${m}`)),
  handle: (s) => {
    const k = s.api.slice(ASYM.length + 1).replace(/\.generate\(\)\.\w+$/, '');
    const e = ED_X[k];
    return [implied(e.alg, { params: { curve: e.curve }, operation: s.api.endsWith('sign') ? 'sign' : 'key-agree', purpose: e.purpose })];
  },
};

// cryptography >= 47: ML-KEM and ML-DSA (FIPS 203, 204).
const PQ_KEYS: Record<string, { alg: 'ML-KEM' | 'ML-DSA'; set: string }> = {
  ...Object.fromEntries(['512', '768', '1024'].flatMap((n) => [`mlkem.MLKEM${n}PrivateKey`, `mlkem.MLKEM${n}PublicKey`].map((k) => [k, { alg: 'ML-KEM' as const, set: `ML-KEM-${n}` }]))),
  ...Object.fromEntries(['44', '65', '87'].flatMap((n) => [`mldsa.MLDSA${n}PrivateKey`, `mldsa.MLDSA${n}PublicKey`].map((k) => [k, { alg: 'ML-DSA' as const, set: `ML-DSA-${n}` }]))),
};
const PQ_CTORS = ['generate', 'from_seed_bytes', 'from_public_bytes'];
const PQ_USE: Record<string, Draft['operation']> = { encapsulate: 'encapsulate', decapsulate: 'decapsulate', sign: 'sign', verify: 'verify' };
const pqRule: Rule = {
  id: 'py.cryptography.pqc', version: 1, library: CRYPTOGRAPHY,
  apis: Object.keys(PQ_KEYS).flatMap((k) => PQ_CTORS.flatMap((c) => [`${ASYM}.${k}.${c}`, ...Object.keys(PQ_USE).map((m) => `${ASYM}.${k}.${c}().${m}`)])),
  handle: (s) => {
    const rest = s.api.slice(ASYM.length + 1);
    const key = Object.keys(PQ_KEYS).find((k) => rest.startsWith(`${k}.`))!;
    const { alg, set } = PQ_KEYS[key];
    const use = /\(\)\.(\w+)$/.exec(rest)?.[1];
    const operation: Draft['operation'] = use ? PQ_USE[use] : rest.endsWith('.generate') ? 'keygen' : 'key-import';
    return [implied(alg, { params: { parameterSet: set }, operation, purpose: alg === 'ML-KEM' ? 'key-establishment' : 'authentication' })];
  },
};

/** `key.sign(data, padding, hash)`, `key.sign(data, ec.ECDSA(hash))`, `pub.encrypt(msg, padding.OAEP(...))`, `key.exchange(ec.ECDH(), peer)`. */
function asymUse(s: CallSite, method: string): Draft[] {
  const pad = s.args.find((a) => /asymmetric\.padding\.(PSS|PKCS1v15|OAEP)$/.test(apiOf(a) ?? ''));
  const ecdsa = s.args.find((a) => apiOf(a)?.endsWith('asymmetric.ec.ECDSA'));
  const ecdh = s.args.find((a) => apiOf(a)?.endsWith('asymmetric.ec.ECDH'));
  if (ecdh && method === 'exchange') return [implied('ECDH', { params: {}, operation: 'key-agree', purpose: 'key-establishment', notes: ['Curve follows the key.'] })];
  if (ecdsa && (method === 'sign' || method === 'verify') && ecdsa.kind === 'call') {
    const hash = digestOf(ecdsa.args[0] ?? ecdsa.kwargs.algorithm);
    return [implied('ECDSA', { params: defined({ hash }), operation: method, purpose: 'authentication', notes: ['Curve follows the key.'] })];
  }
  if (pad && pad.kind === 'call') {
    const which = lastSegment(pad.api)!;
    const padding = which === 'PSS' ? 'pss' : which === 'OAEP' ? 'oaep' : 'pkcs1v15';
    const hashArg = s.args.find((a, i) => i > 0 && a !== pad && digestOf(a));
    const hash = digestOf(hashArg) ?? digestOf(pad.kwargs.algorithm);
    const encrypting = method === 'encrypt' || method === 'decrypt';
    const notes = encrypting && padding === 'pkcs1v15' ? ['RSA PKCS#1 v1.5 encryption is open to Bleichenbacher-style padding oracles.'] : [];
    return [implied('RSA', { params: defined({ padding, hash }), operation: method as Draft['operation'], purpose: encrypting ? 'data-encryption' : 'authentication', notes: [...notes, 'Modulus size follows the key.'] })];
  }
  return [];
}

const asymUseRule: Rule = {
  id: 'py.cryptography.asym-use', version: 1, library: CRYPTOGRAPHY,
  apis: ['sign', 'verify', 'encrypt', 'decrypt', 'exchange'].flatMap((m) => [`?.${m}`, `${ASYM}.rsa.generate_private_key().${m}`, `${ASYM}.ec.generate_private_key().${m}`, `${ASYM}.rsa.generate_private_key().public_key().${m}`, `cryptography.hazmat.primitives.serialization.load_pem_private_key().${m}`, `cryptography.hazmat.primitives.serialization.load_pem_public_key().${m}`, `cryptography.hazmat.primitives.serialization.load_der_private_key().${m}`]),
  handle: (s) => {
    const method = s.api.split('.').pop()!;
    const drafts = asymUse(s, method);
    if (!s.api.startsWith('?.')) return drafts;
    return drafts.map((d) => ({ ...d, confidence: 'medium' as const, notes: [...d.notes, 'Receiver type not resolved; matched by the cryptography padding/ECDSA argument.'] }));
  },
};

const CIPHER_CLASSES: Record<string, string> = { AES: 'AES', AES128: 'AES', AES256: 'AES', TripleDES: '3DES', Blowfish: 'Blowfish', ARC4: 'RC4', ChaCha20: 'ChaCha20', CAST5: 'CAST5', SEED: 'SEED', IDEA: 'IDEA', Camellia: 'CAMELLIA', SM4: 'SM4' };
const cipherRule: Rule = {
  id: 'py.cryptography.cipher', version: 1, library: CRYPTOGRAPHY, apis: [`${C}.ciphers.Cipher`, `${C}.ciphers.base.Cipher`],
  handle: (s) => {
    const algo = kw(s, 'algorithm', 0);
    const mode = kw(s, 'mode', 1);
    const cls = lastSegment(apiOf(algo));
    const alg = cls ? CIPHER_CLASSES[cls] : undefined;
    const modeName = lastSegment(apiOf(mode))?.toLowerCase();
    const keySize = cls === 'AES128' ? 128 : cls === 'AES256' ? 256 : algo?.kind === 'call' ? keyBits(algo.args[0]) : undefined;
    if (!alg) return [{ algorithmRaw: cls, params: {}, operation: 'encrypt', purpose: 'data-encryption', resolution: cls ? 'resolved' : 'unresolved', confidence: 'high', notes: [cls ? `Cipher class ${cls} is not in the registry.` : 'Cipher algorithm not resolved from the source.'] }];
    const notes = alg === 'AES' && !keySize ? ['AES key size follows the key bytes passed in.'] : [];
    if (apiOf(algo)?.includes('decrepit')) notes.push('Imported from cryptography.hazmat.decrepit: the library itself classes it as obsolete.');
    return [implied(alg, { algorithmRaw: `${cls}${modeName ? `-${modeName.toUpperCase()}` : ''}`, params: defined({ keySize, mode: modeName }), operation: 'encrypt', purpose: 'data-encryption', notes })];
  },
};

const AEAD: Record<string, { alg: string; mode?: string }> = { AESGCM: { alg: 'AES', mode: 'gcm' }, AESCCM: { alg: 'AES', mode: 'ccm' }, AESOCB3: { alg: 'AES', mode: 'other' }, AESSIV: { alg: 'AES', mode: 'other' }, AESGCMSIV: { alg: 'AES', mode: 'other' }, ChaCha20Poly1305: { alg: 'ChaCha20-Poly1305' } };
const aeadRule: Rule = {
  id: 'py.cryptography.aead', version: 1, library: CRYPTOGRAPHY, apis: Object.keys(AEAD).flatMap((k) => [`${C}.ciphers.aead.${k}`, `${C}.ciphers.aead.${k}.generate_key`]),
  handle: (s) => {
    const cls = s.api.split('.').find((p) => AEAD[p])!;
    const e = AEAD[cls];
    const gen = s.api.endsWith('generate_key');
    const keySize = gen ? num(kw(s, 'bit_length', 0)) : keyBits(s.args[0]);
    return [implied(e.alg, { algorithmRaw: cls, params: defined({ mode: e.mode, keySize: e.alg === 'AES' ? keySize : 256 }), operation: gen ? 'keygen' : 'encrypt', purpose: 'data-encryption', notes: e.alg === 'AES' && !keySize ? ['AES key size follows the key bytes passed in.'] : [] })];
  },
};

const hashRule: Rule = {
  id: 'py.cryptography.hash', version: 1, library: CRYPTOGRAPHY, apis: [`${C}.hashes.Hash`],
  handle: (s) => {
    const a = kw(s, 'algorithm', 0);
    const h = digestOf(a);
    if (h) return [implied(h, { algorithmRaw: lastSegment(apiOf(a)), params: {}, operation: 'digest', purpose: 'integrity' })];
    return [fromValue(undefined, 'digest', { params: {}, operation: 'digest', purpose: 'integrity' })];
  },
};
const hmacRule: Rule = {
  id: 'py.cryptography.hmac', version: 1, library: CRYPTOGRAPHY, apis: [`${C}.hmac.HMAC`],
  handle: (s) => {
    const h = digestOf(kw(s, 'algorithm', 1));
    return [implied('HMAC', { algorithmRaw: `HMAC${h ? `-${h}` : ''}`, params: defined({ hash: h }), operation: 'tag', purpose: 'integrity' })];
  },
};
const kdfRule: Rule = {
  id: 'py.cryptography.kdf', version: 1, library: CRYPTOGRAPHY, apis: [`${C}.kdf.pbkdf2.PBKDF2HMAC`, `${C}.kdf.hkdf.HKDF`, `${C}.kdf.hkdf.HKDFExpand`, `${C}.kdf.scrypt.Scrypt`, `${C}.kdf.argon2.Argon2id`],
  handle: (s) => {
    const cls = lastSegment(s.api)!;
    const hash = digestOf(kw(s, 'algorithm', 0));
    if (cls === 'PBKDF2HMAC') return [implied('PBKDF2', { params: defined({ hash, iterations: num(kw(s, 'iterations', 3)) }), operation: 'keyderive', purpose: 'key-derivation' })];
    if (cls === 'Scrypt') return [implied('scrypt', { params: {}, operation: 'keyderive', purpose: 'key-derivation' })];
    if (cls === 'Argon2id') return [implied('Argon2', { params: {}, operation: 'keyderive', purpose: 'key-derivation' })];
    return [implied('HKDF', { params: defined({ hash }), operation: 'keyderive', purpose: 'key-derivation' })];
  },
};
const fernetRule: Rule = {
  id: 'py.cryptography.fernet', version: 1, library: CRYPTOGRAPHY, apis: ['cryptography.fernet.Fernet', 'cryptography.fernet.Fernet.generate_key'],
  handle: (s) => [implied('Fernet', { params: { keySize: 128, mode: 'cbc' }, operation: s.api.endsWith('generate_key') ? 'keygen' : 'encrypt', purpose: 'data-encryption' })],
};
const x509Sign: Rule = {
  id: 'py.cryptography.x509-sign', version: 1, library: CRYPTOGRAPHY, apis: ['cryptography.x509.CertificateBuilder().sign', 'cryptography.x509.CertificateSigningRequestBuilder().sign', 'cryptography.x509.CertificateRevocationListBuilder().sign'],
  handle: (s) => {
    const hash = digestOf(kw(s, 'algorithm', 1));
    return [{ params: defined({ hash }), operation: 'sign', purpose: 'authentication', resolution: 'unresolved', confidence: 'high', notes: ['X.509 signing: the signature algorithm follows the issuer key (RSA, ECDSA, Ed25519...). Certificates and their chains need a PKI migration plan.'] }];
  },
};

// ---------------- PyCryptodome ----------------

const PC = ['Crypto', 'Cryptodome'];
const pc = (suffix: string) => PC.map((p) => `${p}.${suffix}`);

const pcRsa: Rule = {
  id: 'py.pycryptodome.rsa', version: 1, library: PYCRYPTODOME, apis: pc('PublicKey.RSA.generate'),
  handle: (s) => [implied('RSA', { params: defined({ keySize: num(kw(s, 'bits', 0)) }), operation: 'keygen', purpose: 'unknown', notes: ['An RSA key pair can sign or encrypt; the purpose is decided where the key is used.'] })],
};
const pcDsa: Rule = {
  id: 'py.pycryptodome.dsa', version: 1, library: PYCRYPTODOME, apis: pc('PublicKey.DSA.generate'),
  handle: (s) => [implied('DSA', { params: defined({ keySize: num(kw(s, 'bits', 0)) }), operation: 'keygen', purpose: 'authentication' })],
};
const pcEcc: Rule = {
  id: 'py.pycryptodome.ecc', version: 1, library: PYCRYPTODOME, apis: pc('PublicKey.ECC.generate'),
  handle: (s) => {
    const raw = str(kw(s, 'curve', 0));
    const n = raw ? (raw.toLowerCase() === 'ed25519' ? 'Ed25519' : raw.toLowerCase() === 'ed448' ? 'Ed448' : undefined) : undefined;
    if (n) return [implied(n, { algorithmRaw: raw, params: { curve: n === 'Ed25519' ? 'Curve25519' : 'Curve448' }, operation: 'keygen', purpose: 'authentication' })];
    return [implied('EC', { algorithmRaw: raw, params: defined({ curve: raw ? normalizeCurve(raw) : undefined }), operation: 'keygen', purpose: 'unknown' })];
  },
};
const PC_CIPHERS: Record<string, string> = { AES: 'AES', DES: 'DES', DES3: '3DES', ARC4: 'RC4', ARC2: 'RC2', Blowfish: 'Blowfish', CAST: 'CAST5', ChaCha20: 'ChaCha20', ChaCha20_Poly1305: 'ChaCha20-Poly1305', Salsa20: 'Salsa20' };
const pcCipher: Rule = {
  id: 'py.pycryptodome.cipher', version: 1, library: PYCRYPTODOME, apis: Object.keys(PC_CIPHERS).flatMap((k) => pc(`Cipher.${k}.new`)),
  handle: (s) => {
    const cls = s.api.split('.')[2];
    const alg = PC_CIPHERS[cls];
    const modeApi = apiOf(kw(s, 'mode', 1));
    const mode = modeApi ? /MODE_(\w+)$/.exec(modeApi)?.[1].toLowerCase() : undefined;
    const keySize = keyBits(kw(s, 'key', 0));
    const notes: string[] = [];
    if (alg === 'AES' && !mode && cls === 'AES') notes.push('Mode not resolved from the source.');
    if (alg === 'AES' && !keySize) notes.push('AES key size follows the key bytes passed in.');
    if (alg === 'Salsa20') return [{ algorithmRaw: 'Salsa20', params: {}, operation: 'encrypt', purpose: 'data-encryption', resolution: 'api-implied', confidence: 'high', notes: ['Salsa20 is not in the registry.'] }];
    return [implied(alg, { algorithmRaw: `${cls}${mode ? `-${mode.toUpperCase()}` : ''}`, params: defined({ mode: mode === 'openpgp' || mode === 'eax' || mode === 'siv' ? 'other' : mode, keySize: alg === 'ChaCha20' || alg === 'ChaCha20-Poly1305' ? 256 : keySize }), operation: 'encrypt', purpose: 'data-encryption', notes })];
  },
};
const pcRsaCipher: Rule = {
  id: 'py.pycryptodome.rsa-cipher', version: 1, library: PYCRYPTODOME, apis: [...pc('Cipher.PKCS1_OAEP.new'), ...pc('Cipher.PKCS1_v1_5.new')],
  handle: (s) => {
    const oaep = s.api.includes('OAEP');
    const hash = oaep ? digestOf(kw(s, 'hashAlgo', 1)) ?? 'SHA-1' : undefined;
    return [implied('RSA', { params: defined({ padding: oaep ? 'oaep' : 'pkcs1v15', hash }), operation: 'encrypt', purpose: 'data-encryption', notes: oaep ? (kw(s, 'hashAlgo', 1) ? [] : ['OAEP hash defaults to SHA-1 in PyCryptodome.']) : ['RSA PKCS#1 v1.5 encryption is open to Bleichenbacher-style padding oracles.'] })];
  },
};
const pcSig: Rule = {
  id: 'py.pycryptodome.signature', version: 1, library: PYCRYPTODOME, apis: [...pc('Signature.pkcs1_15.new'), ...pc('Signature.PKCS1_v1_5.new'), ...pc('Signature.pss.new'), ...pc('Signature.PKCS1_PSS.new'), ...pc('Signature.DSS.new'), ...pc('Signature.eddsa.new')],
  handle: (s) => {
    const mod = s.api.split('.')[2];
    if (mod === 'DSS') return [{ params: {}, operation: 'sign', purpose: 'authentication', resolution: 'unresolved', confidence: 'high', notes: ['DSS signs with DSA or ECDSA depending on the key.'] }];
    if (mod === 'eddsa') return [implied('Ed25519', { algorithmRaw: 'EdDSA', params: {}, operation: 'sign', purpose: 'authentication', notes: ['Ed25519 or Ed448 depending on the key.'] })];
    return [implied('RSA', { params: { padding: /pss/i.test(mod) ? 'pss' : 'pkcs1v15' }, operation: 'sign', purpose: 'authentication', notes: ['Modulus size follows the key.'] })];
  },
};
const PC_HASH: Record<string, string> = { MD5: 'MD5', MD4: 'MD4', SHA1: 'SHA-1', SHA: 'SHA-1', SHA224: 'SHA-224', SHA256: 'SHA-256', SHA384: 'SHA-384', SHA512: 'SHA-512', SHA3_256: 'SHA3-256', SHA3_384: 'SHA3-384', SHA3_512: 'SHA3-512', RIPEMD160: 'RIPEMD-160', BLAKE2b: 'BLAKE2', BLAKE2s: 'BLAKE2' };
const pcHash: Rule = {
  id: 'py.pycryptodome.hash', version: 1, library: PYCRYPTODOME, apis: Object.keys(PC_HASH).flatMap((k) => pc(`Hash.${k}.new`)),
  handle: (s) => [implied(PC_HASH[s.api.split('.')[2]], { algorithmRaw: s.api.split('.')[2], params: {}, operation: 'digest', purpose: 'integrity' })],
};
const pcHmac: Rule = {
  id: 'py.pycryptodome.hmac', version: 1, library: PYCRYPTODOME, apis: pc('Hash.HMAC.new'),
  handle: (s) => {
    const dm = kw(s, 'digestmod', 2);
    const hash = dm ? digestOf(dm) : 'MD5';
    return [implied('HMAC', { algorithmRaw: `HMAC-${hash ?? '?'}`, params: defined({ hash }), operation: 'tag', purpose: 'integrity', notes: dm ? [] : ['digestmod not set: PyCryptodome HMAC defaults to MD5.'] })];
  },
};
const pcKdf: Rule = {
  id: 'py.pycryptodome.kdf', version: 1, library: PYCRYPTODOME, apis: [...pc('Protocol.KDF.PBKDF2'), ...pc('Protocol.KDF.scrypt'), ...pc('Protocol.KDF.HKDF'), ...pc('Protocol.KDF.bcrypt')],
  handle: (s) => {
    const fn = lastSegment(s.api)!;
    if (fn === 'PBKDF2') {
      const iterations = num(kw(s, 'count', 3));
      const prf = kw(s, 'hmac_hash_module');
      return [implied('PBKDF2', { params: defined({ iterations: iterations ?? (s.kwargs.count || s.args[3] ? undefined : 1000), hash: prf ? digestOf(prf) : 'SHA-1' }), operation: 'keyderive', purpose: 'key-derivation', notes: [...(iterations ? [] : ['count not set: PyCryptodome PBKDF2 defaults to 1,000 iterations.']), ...(prf ? [] : ['PRF not set: PyCryptodome PBKDF2 defaults to HMAC-SHA1.'])] })];
    }
    if (fn === 'scrypt') return [implied('scrypt', { params: {}, operation: 'keyderive', purpose: 'key-derivation' })];
    if (fn === 'bcrypt') return [implied('bcrypt', { params: {}, operation: 'keyderive', purpose: 'password-storage' })];
    return [implied('HKDF', { params: defined({ hash: digestOf(kw(s, 'hashmod', 3)) }), operation: 'keyderive', purpose: 'key-derivation' })];
  },
};

// ---------------- JWT ----------------

const PY_JWT_DEFAULT = 'HS256';
function jwtEncode(library: Rule['library']) {
  return (s: CallSite): Draft[] => {
    const alg = kw(s, 'algorithm', 2);
    if (!alg) {
      const d = fromValue({ kind: 'string', value: PY_JWT_DEFAULT }, 'jose', { params: {}, operation: 'sign', purpose: 'authentication' });
      return [{ ...d, resolution: 'library-default', confidence: 'medium', notes: [`No algorithm argument: ${library.name} defaults to HS256.`] }];
    }
    return [fromValue(alg, 'jose', { params: {}, operation: 'sign', purpose: 'authentication' })];
  };
}
function jwtDecode(s: CallSite, library: string): Draft[] {
  const algs = s.kwargs.algorithms;
  if (algs?.kind === 'array') return algs.items.map((a) => fromValue(a, 'jose', { params: {}, operation: 'verify', purpose: 'authentication' }));
  if (algs?.kind === 'string') return [fromValue(algs, 'jose', { params: {}, operation: 'verify', purpose: 'authentication' })];
  return [{ params: {}, operation: 'verify', purpose: 'authentication', resolution: 'unresolved', confidence: 'high', notes: [`Accepted algorithms not resolved from the source; pin them in ${library}.`] }];
}
const pyjwtEncode: Rule = { id: 'py.pyjwt.encode', version: 1, library: PYJWT, apis: ['jwt.encode', 'jwt.api_jwt.encode', 'jwt.PyJWT().encode'], handle: jwtEncode(PYJWT) };
const pyjwtDecode: Rule = { id: 'py.pyjwt.decode', version: 1, library: PYJWT, apis: ['jwt.decode', 'jwt.api_jwt.decode', 'jwt.PyJWT().decode'], handle: (s) => jwtDecode(s, 'PyJWT') };
const pyjoseEncode: Rule = { id: 'py.python-jose.encode', version: 1, library: PYJOSE, apis: ['jose.jwt.encode', 'jose.jws.sign'], handle: jwtEncode(PYJOSE) };
const pyjoseDecode: Rule = { id: 'py.python-jose.decode', version: 1, library: PYJOSE, apis: ['jose.jwt.decode', 'jose.jws.verify'], handle: (s) => jwtDecode(s, 'python-jose') };

// ---------------- liboqs ----------------

const oqs: Rule = {
  id: 'py.liboqs', version: 1, library: LIBOQS, apis: ['oqs.KeyEncapsulation', 'oqs.Signature'],
  handle: (s) => {
    const raw = str(kw(s, 'alg_name', 0));
    const n = raw ? normalizeKeyType(raw) : undefined;
    const kem = s.api.endsWith('KeyEncapsulation');
    if (n) return [{ algorithmRaw: raw, algorithm: n.algorithm, params: n.params, operation: kem ? 'encapsulate' : 'sign', purpose: kem ? 'key-establishment' : 'authentication', resolution: 'resolved', confidence: 'high', notes: [] }];
    return [{ algorithmRaw: raw, params: {}, operation: kem ? 'encapsulate' : 'sign', purpose: kem ? 'key-establishment' : 'authentication', resolution: raw ? 'resolved' : 'unresolved', confidence: 'high', notes: [raw ? `liboqs algorithm "${raw}" is not a NIST-standardized parameter set in the registry.` : 'Algorithm not resolved from the source.'] }];
  },
};

// ---------------- ssl ----------------

const PROTOCOLS: Record<string, string> = { PROTOCOL_SSLv2: 'SSLv2', PROTOCOL_SSLv3: 'SSLv3', PROTOCOL_TLSv1: 'TLSv1', PROTOCOL_TLSv1_1: 'TLSv1.1', PROTOCOL_TLSv1_2: 'TLSv1.2' };
const VERSIONS: Record<string, string> = { SSLv3: 'SSLv3', TLSv1: 'TLSv1', TLSv1_1: 'TLSv1.1', TLSv1_2: 'TLSv1.2', TLSv1_3: 'TLSv1.3', MINIMUM_SUPPORTED: 'TLSv1', MAXIMUM_SUPPORTED: 'TLSv1.3' };

function tls(params: CryptoParams, notes: string[], resolution: Draft['resolution'] = 'resolved'): Draft {
  return { algorithmRaw: 'TLS', algorithm: 'TLS', params, operation: 'configure', purpose: 'transport-security', resolution, confidence: 'high', notes };
}

const sslContext: Rule = {
  id: 'py.ssl.context', version: 1, library: SSL, apis: ['ssl.SSLContext', 'ssl.wrap_socket', 'ssl.create_default_context'],
  handle: (s) => {
    const proto = lastSegment(apiOf(kw(s, s.api === 'ssl.wrap_socket' ? 'ssl_version' : 'protocol', s.api === 'ssl.SSLContext' ? 0 : undefined)));
    const v = proto ? PROTOCOLS[proto] : undefined;
    const notes = ['Key exchange groups use the runtime default; whether a hybrid ML-KEM group is offered depends on the Python and OpenSSL versions.'];
    if (s.api === 'ssl.wrap_socket') notes.push('ssl.wrap_socket was removed in Python 3.12.');
    return [tls(defined({ tlsMinVersion: v, tlsMaxVersion: v }), notes, v ? 'resolved' : 'library-default')];
  },
};
const sslCiphers: Rule = {
  id: 'py.ssl.ciphers', version: 1, library: SSL, apis: ['ssl.SSLContext().set_ciphers', '?.set_ciphers'],
  handle: (s) => {
    const c = str(s.args[0]);
    return [{ ...tls(defined({ tlsCiphers: c }), c ? [] : ['Cipher string not resolved from the source.'], c ? 'resolved' : 'unresolved'), confidence: s.api.startsWith('?.') ? 'medium' : 'high' }];
  },
};
const sslCurve: Rule = {
  id: 'py.ssl.ecdh-curve', version: 1, library: SSL, apis: ['ssl.SSLContext().set_ecdh_curve', '?.set_ecdh_curve'],
  handle: (s) => {
    const c = str(s.args[0]);
    const n = c ? normalizeTlsGroup(c) : undefined;
    return [{ ...tls({ tlsGroups: c ? [c] : undefined, parameterSet: n && !/MLKEM/.test(n.algorithm) ? 'classical-groups' : undefined }, ['set_ecdh_curve pins one classical ECDH curve for TLS 1.2 key exchange.']), confidence: s.api.startsWith('?.') ? 'medium' : 'high' }];
  },
};

export const PY_RULES: Rule[] = [
  hashlibFixed, hashlibNew, hashlibPbkdf2, hashlibScrypt, hmacNew,
  rsaGen, dsaGen, dhGen, ecGen, edxGen, edxUse, pqRule, asymUseRule, cipherRule, aeadRule, hashRule, hmacRule, kdfRule, fernetRule, x509Sign,
  pcRsa, pcDsa, pcEcc, pcCipher, pcRsaCipher, pcSig, pcHash, pcHmac, pcKdf,
  pyjwtEncode, pyjwtDecode, pyjoseEncode, pyjoseDecode, oqs,
  sslContext, sslCiphers, sslCurve,
  ...PY_PAIRING,
];

/** `ctx.minimum_version = ssl.TLSVersion.TLSv1` and friends. */
export function pyAssignDraft(attribute: string, value: Value): Draft | undefined {
  if (attribute !== 'minimum_version' && attribute !== 'maximum_version') return undefined;
  const v = lastSegment(apiOf(value));
  const version = v ? VERSIONS[v] : undefined;
  if (!version) return undefined;
  return tls(attribute === 'minimum_version' ? { tlsMinVersion: version } : { tlsMaxVersion: version }, []);
}

export const PY_FACTORIES: Record<string, string> = {
  'ssl.create_default_context': 'ssl.SSLContext',
  'ssl._create_unverified_context': 'ssl.SSLContext',
};
export const PY_WILDCARDS = new Set(['set_ciphers', 'set_ecdh_curve', 'sign', 'verify', 'encrypt', 'decrypt', 'exchange']);
export const PY_ATTRIBUTES = new Set(['minimum_version', 'maximum_version']);
