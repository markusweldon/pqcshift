/**
 * JavaScript/TypeScript rules: Node.js crypto, Web Crypto, tls/https, jsonwebtoken, jose,
 * node-forge, crypto-js, tweetnacl, @noble/curves and @noble/post-quantum.
 */
import type { CryptoParams, Purpose } from '../core/model';
import { digestName, normalizeCurve, normalizeDigest, normalizeKeyType, normalizeTlsGroup } from '../registry/normalize';
import { apiOf, num, prop, str, type Value } from '../detectors/ir';
import { defined, fromValue, implied, lib, type Draft, type Rule } from './helpers';
import { JS_PAIRING } from './pairing';

const NODE = lib('node:crypto', 'builtin');
const WEB = lib('Web Crypto API', 'builtin');
const TLS = lib('node:tls', 'builtin');

/** Purpose implied by a key type or algorithm when nothing else says. */
function purposeFor(algorithm: string | undefined, params: CryptoParams = {}): Purpose {
  switch (algorithm) {
    case 'RSA':
      return params.padding === 'pss' || params.padding === 'pkcs1v15' ? 'authentication' : params.padding === 'oaep' ? 'data-encryption' : 'unknown';
    case 'DSA':
    case 'ECDSA':
    case 'Ed25519':
    case 'Ed448':
    case 'ML-DSA':
    case 'SLH-DSA':
      return 'authentication';
    case 'DH':
    case 'ECDH':
    case 'X25519':
    case 'X448':
    case 'ML-KEM':
      return 'key-establishment';
    case 'AES':
    case 'ChaCha20-Poly1305':
    case '3DES':
    case 'DES':
    case 'RC4':
    case 'Blowfish':
      return 'data-encryption';
    case 'HMAC':
      return 'integrity';
    case 'PBKDF2':
    case 'HKDF':
    case 'scrypt':
      return 'key-derivation';
    default:
      return 'unknown';
  }
}

// ---------------- node:crypto ----------------

const createHash: Rule = {
  id: 'js.node-crypto.hash', version: 1, library: NODE, apis: ['crypto.createHash', 'crypto.hash'],
  handle: (s) => [fromValue(s.args[0], 'digest', { params: {}, operation: 'digest', purpose: 'integrity' })],
};

const createHmac: Rule = {
  id: 'js.node-crypto.hmac', version: 1, library: NODE, apis: ['crypto.createHmac'],
  handle: (s) => {
    const d = fromValue(s.args[0], 'digest', { params: {}, operation: 'tag', purpose: 'integrity' });
    return [{ ...d, algorithmRaw: d.algorithmRaw ? `HMAC-${d.algorithmRaw}` : undefined, algorithm: 'HMAC', params: { hash: d.algorithm }, resolution: d.algorithm ? 'resolved' : d.resolution }];
  },
};

const cipher: Rule = {
  id: 'js.node-crypto.cipher', version: 1, library: NODE, apis: ['crypto.createCipheriv', 'crypto.createDecipheriv', 'crypto.createCipher', 'crypto.createDecipher'],
  handle: (s) => {
    const decrypt = s.api.includes('Decipher');
    const legacy = !s.api.endsWith('iv');
    const notes = legacy ? ['createCipher/createDecipher derive the key with MD5 and no salt (EVP_BytesToKey); they were removed in Node.js 22.'] : [];
    return [fromValue(s.args[0], 'cipher', { params: {}, operation: decrypt ? 'decrypt' : 'encrypt', purpose: 'data-encryption', notes })];
  },
};

function keyPairParams(opts: Value | undefined): CryptoParams {
  return defined({
    keySize: num(prop(opts, 'modulusLength')) ?? num(prop(opts, 'primeLength')),
    curve: str(prop(opts, 'namedCurve')) ? normalizeCurve(str(prop(opts, 'namedCurve'))!) ?? str(prop(opts, 'namedCurve')) : undefined,
    hash: str(prop(opts, 'hashAlgorithm')) ? digestName(str(prop(opts, 'hashAlgorithm'))!) : undefined,
  });
}

const generateKeyPair: Rule = {
  id: 'js.node-crypto.keypair', version: 1, library: NODE, apis: ['crypto.generateKeyPair', 'crypto.generateKeyPairSync'],
  handle: (s) => {
    const d = fromValue(s.args[0], 'keytype', { params: keyPairParams(s.args[1]), operation: 'keygen', purpose: 'unknown' });
    if (d.algorithm === 'EC' && d.params.curve) d.notes.push('An EC key pair can serve ECDSA or ECDH; the purpose is decided where the key is used.');
    if (d.algorithm === 'RSA' && !d.params.padding) d.notes.push('An RSA key pair can sign or encrypt; the purpose is decided where the key is used.');
    return [{ ...d, purpose: purposeFor(d.algorithm, d.params) }];
  },
};

const generateKey: Rule = {
  id: 'js.node-crypto.secret-key', version: 1, library: NODE, apis: ['crypto.generateKey', 'crypto.generateKeySync'],
  handle: (s) => {
    const type = str(s.args[0]);
    const length = num(prop(s.args[1], 'length'));
    if (type === 'aes') return [implied('AES', { algorithmRaw: `aes-${length ?? '?'}`, params: defined({ keySize: length }), operation: 'keygen', purpose: 'data-encryption' })];
    if (type === 'hmac') return [implied('HMAC', { algorithmRaw: 'hmac', params: {}, operation: 'keygen', purpose: 'integrity' })];
    return [fromValue(s.args[0], 'keytype', { params: {}, operation: 'keygen', purpose: 'unknown' })];
  },
};

const signVerify: Rule = {
  id: 'js.node-crypto.sign', version: 1, library: NODE, apis: ['crypto.createSign', 'crypto.createVerify', 'crypto.sign', 'crypto.verify'],
  handle: (s) => {
    const op = /verify/i.test(s.api) ? 'verify' : 'sign';
    const alg = s.args[0];
    if (!alg || alg.kind === 'null') {
      return [{ params: {}, operation: op, purpose: 'authentication', resolution: 'unresolved', confidence: 'high', notes: ['No digest given: the signature algorithm follows the key type (Ed25519, Ed448, ML-DSA, ...).'] }];
    }
    if (alg?.kind === 'string') {
      const n = normalizeDigest(alg.value);
      if (n && (n.algorithm === 'RSA' || n.algorithm === 'ECDSA' || n.algorithm === 'DSA')) {
        return [{ algorithmRaw: alg.value, algorithm: n.algorithm, params: n.params, operation: op, purpose: 'authentication', resolution: 'resolved', confidence: 'high', notes: [] }];
      }
      if (n) {
        return [{ algorithmRaw: alg.value, params: { hash: n.algorithm }, operation: op, purpose: 'authentication', resolution: 'unresolved', confidence: 'high', notes: [`Digest ${n.algorithm} is set here; the signature algorithm (RSA, ECDSA, ...) follows the key type.`] }];
      }
    }
    return [fromValue(alg, 'digest', { params: {}, operation: op, purpose: 'authentication' })];
  },
};

const ecdh: Rule = {
  id: 'js.node-crypto.ecdh', version: 1, library: NODE, apis: ['crypto.createECDH'],
  handle: (s) => {
    const raw = str(s.args[0]);
    const curve = raw ? normalizeCurve(raw) : undefined;
    if (raw && curve) return [{ algorithmRaw: raw, algorithm: 'ECDH', params: { curve }, operation: 'key-agree', purpose: 'key-establishment', resolution: 'resolved', confidence: 'high', notes: [] }];
    return [{ algorithmRaw: raw, algorithm: 'ECDH', params: {}, operation: 'key-agree', purpose: 'key-establishment', resolution: 'api-implied', confidence: 'high', notes: raw ? [`Curve "${raw}" is not in the registry.`] : ['Curve not resolved from the source.'] }];
  },
};

const MODP: Record<string, number> = { modp1: 768, modp2: 1024, modp5: 1536, modp14: 2048, modp15: 3072, modp16: 4096, modp17: 6144, modp18: 8192 };

const dh: Rule = {
  id: 'js.node-crypto.dh', version: 1, library: NODE, apis: ['crypto.createDiffieHellman', 'crypto.getDiffieHellman', 'crypto.createDiffieHellmanGroup'],
  handle: (s) => {
    const a = s.args[0];
    const keySize = num(a) ?? (str(a) ? MODP[str(a)!] : undefined);
    return [implied('DH', { algorithmRaw: str(a) ?? (keySize ? `dh-${keySize}` : 'DH'), params: defined({ keySize }), operation: 'key-agree', purpose: 'key-establishment', notes: keySize ? [] : ['Group size not resolved from the source.'] })];
  },
};

const diffieHellman: Rule = {
  id: 'js.node-crypto.dh-agree', version: 1, library: NODE, apis: ['crypto.diffieHellman'],
  handle: () => [{ params: {}, operation: 'key-agree', purpose: 'key-establishment', resolution: 'unresolved', confidence: 'high', notes: ['Key agreement whose algorithm (DH, ECDH, X25519, X448) follows the key type.'] }],
};

const rsaEncrypt: Rule = {
  id: 'js.node-crypto.rsa-encrypt', version: 1, library: NODE, apis: ['crypto.publicEncrypt', 'crypto.privateDecrypt', 'crypto.privateEncrypt', 'crypto.publicDecrypt'],
  handle: (s) => {
    const raw = s.api.endsWith('privateEncrypt') || s.api.endsWith('publicDecrypt');
    const pad = apiOf(prop(s.args[0], 'padding'));
    const padding = pad?.endsWith('RSA_PKCS1_PADDING') ? 'pkcs1v15' : pad?.endsWith('RSA_NO_PADDING') ? 'raw' : pad?.endsWith('RSA_PKCS1_OAEP_PADDING') ? 'oaep' : raw ? 'pkcs1v15' : undefined;
    const hash = str(prop(s.args[0], 'oaepHash'));
    const notes: string[] = [];
    if (!padding) notes.push('Padding not set: Node.js defaults to OAEP for publicEncrypt/privateDecrypt.');
    if (padding === 'pkcs1v15' && !raw) notes.push('RSA PKCS#1 v1.5 encryption is open to Bleichenbacher-style padding oracles.');
    return [implied('RSA', {
      algorithmRaw: 'RSA', params: defined({ padding: padding ?? 'oaep', hash: hash ? digestName(hash) : undefined }),
      operation: raw ? (s.api.endsWith('privateEncrypt') ? 'sign' : 'verify') : s.api.endsWith('Encrypt') ? 'encrypt' : 'decrypt',
      purpose: raw ? 'authentication' : 'data-encryption', notes,
    })];
  },
};

const pbkdf2: Rule = {
  id: 'js.node-crypto.pbkdf2', version: 1, library: NODE, apis: ['crypto.pbkdf2', 'crypto.pbkdf2Sync'],
  handle: (s) => {
    const digest = str(s.args[4]);
    return [implied('PBKDF2', { algorithmRaw: `PBKDF2${digest ? `-${digest}` : ''}`, params: defined({ iterations: num(s.args[2]), hash: digest ? digestName(digest) : undefined, outputLength: num(s.args[3]) }), operation: 'keyderive', purpose: 'key-derivation' })];
  },
};

const scrypt: Rule = {
  id: 'js.node-crypto.scrypt', version: 1, library: NODE, apis: ['crypto.scrypt', 'crypto.scryptSync'],
  handle: () => [implied('scrypt', { params: {}, operation: 'keyderive', purpose: 'key-derivation' })],
};

const hkdf: Rule = {
  id: 'js.node-crypto.hkdf', version: 1, library: NODE, apis: ['crypto.hkdf', 'crypto.hkdfSync'],
  handle: (s) => {
    const d = str(s.args[0]);
    return [implied('HKDF', { algorithmRaw: `HKDF${d ? `-${d}` : ''}`, params: defined({ hash: d ? digestName(d) : undefined }), operation: 'keyderive', purpose: 'key-derivation' })];
  },
};

const kem: Rule = {
  id: 'js.node-crypto.kem', version: 1, library: NODE, apis: ['crypto.encapsulate', 'crypto.decapsulate'],
  handle: (s) => [{ params: {}, operation: s.api.endsWith('encapsulate') && !s.api.endsWith('decapsulate') ? 'encapsulate' : 'decapsulate', purpose: 'key-establishment', resolution: 'unresolved', confidence: 'high', notes: ['The KEM (ML-KEM, DHKEM over EC/X25519, or RSASVE) follows the key type.'] }],
};

// ---------------- Web Crypto ----------------

function webAlgo(v: Value | undefined): { name?: Value; params: CryptoParams } {
  if (v?.kind === 'string') return { name: v, params: {} };
  if (v?.kind === 'object') {
    const hashV = prop(v, 'hash');
    const hashName = str(hashV) ?? str(prop(hashV, 'name'));
    const curve = str(prop(v, 'namedCurve'));
    return {
      name: prop(v, 'name'),
      params: defined({
        keySize: num(prop(v, 'modulusLength')) ?? num(prop(v, 'length')),
        curve: curve ? normalizeCurve(curve) ?? curve : undefined,
        hash: hashName ? digestName(hashName) : undefined,
        iterations: num(prop(v, 'iterations')),
        outputLength: num(prop(v, 'length')),
      }),
    };
  }
  return { name: v, params: {} };
}

function webDraft(v: Value | undefined, operation: Draft['operation'], usages?: Value): Draft {
  const { name, params } = webAlgo(v);
  const d = fromValue(name, 'webcrypto', { params, operation, purpose: 'unknown' });
  if (d.algorithm === 'AES' && params.keySize) d.params.keySize = params.keySize;
  if (d.algorithm === 'HMAC' || d.algorithm === 'PBKDF2' || d.algorithm === 'HKDF') delete d.params.keySize;
  if (d.algorithm !== 'PBKDF2') delete d.params.iterations;
  if (d.algorithm !== 'HKDF' && d.algorithm !== 'PBKDF2') delete d.params.outputLength;
  let purpose = purposeFor(d.algorithm, d.params);
  const u = usages?.kind === 'array' ? usages.items.map(str).filter(Boolean) : [];
  if (purpose === 'unknown' && u.some((x) => x === 'sign' || x === 'verify')) purpose = 'authentication';
  if (d.algorithm === 'RSA' && d.params.padding === 'oaep' && u.some((x) => x === 'wrapKey' || x === 'unwrapKey')) purpose = 'key-establishment';
  return { ...d, purpose };
}

const webGenerate: Rule = {
  id: 'js.webcrypto.keygen', version: 1, library: WEB, apis: ['webcrypto.subtle.generateKey'],
  handle: (s) => [webDraft(s.args[0], 'keygen', s.args[2])],
};
const webImport: Rule = {
  id: 'js.webcrypto.import', version: 1, library: WEB, apis: ['webcrypto.subtle.importKey'],
  handle: (s) => [webDraft(s.args[2], 'key-import', s.args[4])],
};
const webSign: Rule = {
  id: 'js.webcrypto.sign', version: 1, library: WEB, apis: ['webcrypto.subtle.sign', 'webcrypto.subtle.verify'],
  handle: (s) => {
    const d = webDraft(s.args[0], s.api.endsWith('verify') ? 'verify' : 'sign');
    return [{ ...d, purpose: d.algorithm === 'HMAC' ? 'integrity' : 'authentication' }];
  },
};
const webEncrypt: Rule = {
  id: 'js.webcrypto.encrypt', version: 1, library: WEB, apis: ['webcrypto.subtle.encrypt', 'webcrypto.subtle.decrypt'],
  handle: (s) => [webDraft(s.args[0], s.api.endsWith('decrypt') ? 'decrypt' : 'encrypt')],
};
const webDigest: Rule = {
  id: 'js.webcrypto.digest', version: 1, library: WEB, apis: ['webcrypto.subtle.digest'],
  handle: (s) => [{ ...webDraft(s.args[0], 'digest'), purpose: 'integrity' }],
};
const webDerive: Rule = {
  id: 'js.webcrypto.derive', version: 1, library: WEB, apis: ['webcrypto.subtle.deriveKey', 'webcrypto.subtle.deriveBits'],
  handle: (s) => {
    const d = webDraft(s.args[0], 'keyderive');
    if (d.algorithm === 'ECDH' || d.algorithm === 'X25519' || d.algorithm === 'X448') return [{ ...d, operation: 'key-agree', purpose: 'key-establishment' }];
    return [{ ...d, purpose: 'key-derivation' }];
  },
};
const webWrap: Rule = {
  id: 'js.webcrypto.wrap', version: 2, library: WEB, apis: ['webcrypto.subtle.wrapKey', 'webcrypto.subtle.unwrapKey'],
  // wrapKey(format, key, wrappingKey, wrapAlgorithm) and unwrapKey(format, wrapped, unwrappingKey, unwrapAlgorithm, ...):
  // the wrapping algorithm is the cryptographic operation; the unwrapped key's own algorithm is not.
  handle: (s) => [{ ...webDraft(s.args[3], s.api.endsWith('unwrapKey') ? 'decrypt' : 'encrypt'), purpose: 'key-establishment' }],
};
const webKem: Rule = {
  id: 'js.webcrypto.kem', version: 1, library: WEB, apis: ['webcrypto.subtle.encapsulateKey', 'webcrypto.subtle.encapsulateBits', 'webcrypto.subtle.decapsulateKey', 'webcrypto.subtle.decapsulateBits'],
  handle: (s) => [{ ...webDraft(s.args[0], s.api.includes('decap') ? 'decapsulate' : 'encapsulate'), purpose: 'key-establishment' }],
};

// ---------------- TLS ----------------

const TLS_METHODS: Record<string, string> = { TLSv1_method: 'TLSv1', TLSv1_1_method: 'TLSv1.1', TLSv1_2_method: 'TLSv1.2', SSLv3_method: 'SSLv3', SSLv23_method: 'TLSv1' };

/** One TLS observation for an options object; groups and versions come from the options. */
export function tlsDraft(opts: Value | undefined, operation: Draft['operation'] = 'configure'): Draft {
  const min = str(prop(opts, 'minVersion'));
  const max = str(prop(opts, 'maxVersion'));
  const secureProtocol = str(prop(opts, 'secureProtocol'));
  const ciphers = str(prop(opts, 'ciphers'));
  const curves = str(prop(opts, 'ecdhCurve'));
  const groups = curves ? curves.split(':').map((g) => g.trim()).filter(Boolean) : undefined;
  const params: CryptoParams = defined({ tlsMinVersion: min ?? (secureProtocol ? TLS_METHODS[secureProtocol] : undefined), tlsMaxVersion: max, tlsCiphers: ciphers, tlsGroups: groups });
  const notes: string[] = [];
  let algorithm: string | undefined = 'TLS';
  let resolution: Draft['resolution'] = 'resolved';
  if (groups?.length) {
    const norm = groups.map((g) => normalizeTlsGroup(g));
    const hybrid = norm.find((n) => n && /MLKEM|ML-KEM/.test(n.algorithm));
    if (hybrid) {
      algorithm = hybrid.algorithm;
      params.parameterSet = hybrid.params.parameterSet;
      notes.push(`Key exchange groups include ${hybrid.algorithm}; classical groups remain as fallback for older peers.`);
    } else if (norm.every(Boolean)) {
      notes.push(`Key exchange is pinned to classical groups (${groups.join(', ')}): no post-quantum or hybrid group can be negotiated.`);
      algorithm = 'TLS';
      params.parameterSet = 'classical-groups';
    }
  } else {
    notes.push('Key exchange groups use the runtime default; whether a hybrid ML-KEM group is offered depends on the Node.js and OpenSSL versions.');
    resolution = 'library-default';
  }
  if (opts && opts.kind !== 'object') resolution = 'unresolved';
  return { algorithmRaw: groups?.join(':') ?? 'TLS', algorithm, params, operation, purpose: 'transport-security', resolution, confidence: 'high', notes };
}

const tls: Rule = {
  id: 'js.tls.options', version: 1, library: TLS, apis: ['tls.createServer', 'tls.connect', 'tls.createSecureContext', 'https.createServer', 'https.Agent', 'http2.createSecureServer', 'http2.connect'],
  handle: (s) => {
    const opts = s.args.find((a) => a.kind === 'object');
    if (s.api === 'http2.connect' && !opts) return [];
    return [tlsDraft(opts)];
  },
};

// ---------------- jsonwebtoken ----------------

const JWT = lib('jsonwebtoken', 'npm');

const jwtSign: Rule = {
  id: 'js.jsonwebtoken.sign', version: 1, library: JWT, apis: ['jsonwebtoken.sign'],
  handle: (s) => {
    const opts = s.args[2];
    const alg = prop(opts, 'algorithm');
    if (!alg && (opts === undefined || (opts.kind === 'object' && !opts.spread))) {
      const d = fromValue({ kind: 'string', value: 'HS256' }, 'jose', { params: {}, operation: 'sign', purpose: 'authentication' });
      return [{ ...d, resolution: 'library-default', confidence: 'medium', notes: ['No algorithm option: jsonwebtoken defaults to HS256.'] }];
    }
    return [fromValue(alg, 'jose', { params: {}, operation: 'sign', purpose: 'authentication' })];
  },
};

function algorithmList(v: Value | undefined, op: Draft['operation'], notes: string[]): Draft[] {
  if (v?.kind === 'array') return v.items.map((it) => fromValue(it, 'jose', { params: {}, operation: op, purpose: 'authentication' }));
  return [{ params: {}, operation: op, purpose: 'authentication', resolution: 'unresolved', confidence: 'high', notes }];
}

const jwtVerify: Rule = {
  id: 'js.jsonwebtoken.verify', version: 1, library: JWT, apis: ['jsonwebtoken.verify'],
  handle: (s) => algorithmList(prop(s.args[2], 'algorithms'), 'verify', ['No algorithms option: accepted algorithms follow the key type. Pin them explicitly.']),
};

// ---------------- jose ----------------

const JOSE = lib('jose', 'npm');
const JOSE_SIGNERS = ['jose.SignJWT', 'jose.CompactSign', 'jose.FlattenedSign', 'jose.GeneralSign().addSignature', 'jose.UnsecuredJWT'];
const JOSE_ENCRYPTERS = ['jose.EncryptJWT', 'jose.CompactEncrypt', 'jose.FlattenedEncrypt', 'jose.GeneralEncrypt'];
export const JOSE_FLUENT = new Set([...JOSE_SIGNERS, ...JOSE_ENCRYPTERS]);

const joseHeader: Rule = {
  id: 'js.jose.header', version: 1, library: JOSE,
  apis: [...JOSE_SIGNERS, ...JOSE_ENCRYPTERS].map((c) => `${c}().setProtectedHeader`),
  handle: (s) => {
    const header = s.args[0];
    const encrypting = JOSE_ENCRYPTERS.some((c) => s.api.startsWith(c));
    if (!encrypting) return [fromValue(prop(header, 'alg'), 'jose', { params: {}, operation: 'sign', purpose: 'authentication' })];
    const keyMgmt = fromValue(prop(header, 'alg'), 'jose', { params: {}, operation: 'encrypt', purpose: 'key-establishment' });
    const content = fromValue(prop(header, 'enc'), 'jwe-enc', { params: {}, operation: 'encrypt', purpose: 'data-encryption' });
    return [keyMgmt, content];
  },
};

const joseImport: Rule = {
  id: 'js.jose.import', version: 1, library: JOSE, apis: ['jose.importPKCS8', 'jose.importSPKI', 'jose.importX509', 'jose.importJWK', 'jose.generateKeyPair', 'jose.generateSecret'],
  handle: (s) => {
    const gen = s.api.startsWith('jose.generate');
    const alg = gen ? s.args[0] : s.args[1];
    let d = fromValue(alg, 'jose', { params: {}, operation: gen ? 'keygen' : 'key-import', purpose: 'unknown' });
    // generateSecret also takes JWE content-encryption names (A256GCM, A128CBC-HS256).
    if (!d.algorithm && str(alg)) {
      const enc = fromValue(alg, 'jwe-enc', { params: {}, operation: 'keygen', purpose: 'data-encryption' });
      if (enc.algorithm) d = enc;
    }
    const crv = str(prop(gen ? s.args[1] : undefined, 'crv'));
    if (crv === 'Ed448') d.algorithm = 'Ed448';
    const purpose: Purpose = d.algorithm === 'RSA' && d.params.padding === 'oaep' ? 'key-establishment' : d.algorithm === 'ECDH' ? 'key-establishment' : d.algorithm === 'AES' ? (d.purpose === 'data-encryption' ? 'data-encryption' : 'key-establishment') : d.algorithm === 'HMAC' ? 'integrity' : d.algorithm ? 'authentication' : 'unknown';
    return alg === undefined && !gen ? [] : [{ ...d, purpose }];
  },
};

const joseVerify: Rule = {
  id: 'js.jose.verify', version: 1, library: JOSE, apis: ['jose.jwtVerify', 'jose.compactVerify', 'jose.flattenedVerify', 'jose.generalVerify'],
  handle: (s) => algorithmList(prop(s.args[2], 'algorithms'), 'verify', ['No algorithms option: jose accepts any algorithm the key supports. Pin them explicitly.']),
};

// ---------------- node-forge ----------------

const FORGE = lib('node-forge', 'npm');
const forgeRsa: Rule = {
  id: 'js.node-forge.rsa', version: 1, library: FORGE, apis: ['node-forge.pki.rsa.generateKeyPair'],
  handle: (s) => [implied('RSA', { params: defined({ keySize: num(s.args[0]) ?? num(prop(s.args[0], 'bits')) }), operation: 'keygen', purpose: 'unknown', notes: ['An RSA key pair can sign or encrypt; the purpose is decided where the key is used.'] })],
};
const FORGE_MD: Record<string, string> = { md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
const forgeMd: Rule = {
  id: 'js.node-forge.md', version: 1, library: FORGE, apis: Object.keys(FORGE_MD).map((k) => `node-forge.md.${k}.create`),
  handle: (s) => [implied(FORGE_MD[s.api.split('.')[2]], { params: {}, operation: 'digest', purpose: 'integrity' })],
};
const forgeCipher: Rule = {
  id: 'js.node-forge.cipher', version: 1, library: FORGE, apis: ['node-forge.cipher.createCipher', 'node-forge.cipher.createDecipher'],
  handle: (s) => {
    const raw = str(s.args[0]);
    const m = raw ? /^(AES|3DES|DES|RC2)-(ECB|CBC|CFB|OFB|CTR|GCM)$/i.exec(raw) : null;
    const op = s.api.endsWith('Decipher') ? 'decrypt' : 'encrypt';
    if (m) {
      const alg = m[1].toUpperCase() === '3DES' ? '3DES' : m[1].toUpperCase();
      return [{ algorithmRaw: raw, algorithm: alg, params: { mode: m[2].toLowerCase() }, operation: op, purpose: 'data-encryption', resolution: 'resolved', confidence: 'high', notes: alg === 'AES' ? ['AES key size follows the key passed in.'] : [] }];
    }
    return [fromValue(s.args[0], 'cipher', { params: {}, operation: op, purpose: 'data-encryption' })];
  },
};

// ---------------- crypto-js ----------------

const CJS = lib('crypto-js', 'npm');
const CJS_HASH: Record<string, string> = { MD5: 'MD5', SHA1: 'SHA-1', SHA224: 'SHA-224', SHA256: 'SHA-256', SHA384: 'SHA-384', SHA512: 'SHA-512', SHA3: 'SHA3-512', RIPEMD160: 'RIPEMD-160' };
const cjsHash: Rule = {
  id: 'js.crypto-js.hash', version: 1, library: CJS, apis: Object.keys(CJS_HASH).map((k) => `crypto-js.${k}`),
  handle: (s) => {
    const k = s.api.split('.')[1];
    const notes = k === 'SHA3' ? ['crypto-js SHA3 defaults to 512-bit output and implements the final FIPS 202 padding only from v4.'] : [];
    return [implied(CJS_HASH[k], { algorithmRaw: k, params: {}, operation: 'digest', purpose: 'integrity', notes })];
  },
};
const cjsHmac: Rule = {
  id: 'js.crypto-js.hmac', version: 1, library: CJS, apis: ['HmacMD5', 'HmacSHA1', 'HmacSHA256', 'HmacSHA384', 'HmacSHA512'].map((k) => `crypto-js.${k}`),
  handle: (s) => {
    const k = s.api.split('.')[1];
    return [implied('HMAC', { algorithmRaw: k, params: { hash: CJS_HASH[k.slice(4)] }, operation: 'tag', purpose: 'integrity' })];
  },
};
const CJS_CIPHER: Record<string, string> = { AES: 'AES', DES: 'DES', TripleDES: '3DES', RC4: 'RC4', Rabbit: 'Rabbit' };
const cjsCipher: Rule = {
  id: 'js.crypto-js.cipher', version: 1, library: CJS, apis: Object.keys(CJS_CIPHER).flatMap((k) => [`crypto-js.${k}.encrypt`, `crypto-js.${k}.decrypt`]),
  handle: (s) => {
    const k = s.api.split('.')[1];
    const alg = CJS_CIPHER[k];
    const notes: string[] = [];
    const modeApi = apiOf(prop(s.args[2], 'mode'));
    const mode = modeApi ? modeApi.split('.').pop()!.toLowerCase() : alg === 'AES' || alg === 'DES' || alg === '3DES' ? 'cbc' : undefined;
    if (s.args[1]?.kind === 'string' || s.args[1]?.kind === 'unknown') notes.push('If the key is a string, crypto-js treats it as a passphrase and derives the key with one round of MD5 (EVP_BytesToKey): offline guessing is cheap.');
    if (alg === 'Rabbit') return [{ algorithmRaw: 'Rabbit', params: {}, operation: s.api.endsWith('decrypt') ? 'decrypt' : 'encrypt', purpose: 'data-encryption', resolution: 'api-implied', confidence: 'high', notes: ['Rabbit is not in the registry.'] }];
    return [implied(alg, { algorithmRaw: `${k}${mode ? `-${mode.toUpperCase()}` : ''}`, params: defined({ mode }), operation: s.api.endsWith('decrypt') ? 'decrypt' : 'encrypt', purpose: 'data-encryption', notes })];
  },
};
const cjsPbkdf2: Rule = {
  id: 'js.crypto-js.pbkdf2', version: 1, library: CJS, apis: ['crypto-js.PBKDF2'],
  handle: (s) => {
    const iterations = num(prop(s.args[2], 'iterations'));
    const hasher = apiOf(prop(s.args[2], 'hasher'))?.split('.').pop();
    return [implied('PBKDF2', { params: defined({ iterations, hash: hasher ? CJS_HASH[hasher] : undefined }), operation: 'keyderive', purpose: 'key-derivation', notes: iterations ? [] : ['Iterations not set: crypto-js 3.x defaults to 1 iteration with SHA-1; 4.2+ defaults to 250,000 with SHA-256.'] })];
  },
};

// ---------------- tweetnacl ----------------

const NACL = lib('tweetnacl', 'npm');
const nacl: Rule = {
  id: 'js.tweetnacl', version: 1, library: NACL,
  apis: ['tweetnacl.box', 'tweetnacl.box.keyPair', 'tweetnacl.box.before', 'tweetnacl.box.open', 'tweetnacl.sign', 'tweetnacl.sign.keyPair', 'tweetnacl.sign.detached', 'tweetnacl.sign.detached.verify', 'tweetnacl.secretbox', 'tweetnacl.secretbox.open', 'tweetnacl.scalarMult'],
  handle: (s) => {
    if (s.api.startsWith('tweetnacl.sign')) return [implied('Ed25519', { params: { curve: 'Curve25519' }, operation: s.api.endsWith('keyPair') ? 'keygen' : s.api.endsWith('verify') ? 'verify' : 'sign', purpose: 'authentication' })];
    if (s.api.startsWith('tweetnacl.secretbox')) return [implied('XSalsa20-Poly1305', { params: { keySize: 256 }, operation: s.api.endsWith('open') ? 'decrypt' : 'encrypt', purpose: 'data-encryption' })];
    return [implied('X25519', { params: { curve: 'Curve25519' }, operation: s.api.endsWith('keyPair') ? 'keygen' : 'key-agree', purpose: 'key-establishment', notes: s.api.startsWith('tweetnacl.box') ? ['nacl.box: X25519 key agreement with XSalsa20-Poly1305.'] : [] })];
  },
};

// ---------------- @noble ----------------

const NOBLE_CURVES = lib('@noble/curves', 'npm');
const NOBLE_ECDSA: Record<string, string> = { secp256k1: 'secp256k1', p256: 'P-256', p384: 'P-384', p521: 'P-521', secp256r1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521' };
const nobleCurves: Rule = {
  id: 'js.noble-curves', version: 1, library: NOBLE_CURVES,
  apis: [
    ...Object.keys(NOBLE_ECDSA).flatMap((c) => ['sign', 'verify', 'getSharedSecret', 'keygen'].map((m) => `@noble/curves.${c}.${m}`)),
    ...['ed25519', 'ed448'].flatMap((c) => ['sign', 'verify', 'keygen'].map((m) => `@noble/curves.${c}.${m}`)),
    ...['x25519', 'x448'].flatMap((c) => ['getSharedSecret', 'scalarMult', 'keygen'].map((m) => `@noble/curves.${c}.${m}`)),
  ],
  handle: (s) => {
    const [, curve, method] = s.api.split('.');
    const op = method === 'sign' ? 'sign' : method === 'verify' ? 'verify' : method === 'keygen' ? 'keygen' : 'key-agree';
    if (curve === 'ed25519' || curve === 'ed448') return [implied(curve === 'ed25519' ? 'Ed25519' : 'Ed448', { params: { curve: curve === 'ed25519' ? 'Curve25519' : 'Curve448' }, operation: op, purpose: 'authentication' })];
    if (curve === 'x25519' || curve === 'x448') return [implied(curve === 'x25519' ? 'X25519' : 'X448', { params: { curve: curve === 'x25519' ? 'Curve25519' : 'Curve448' }, operation: op, purpose: 'key-establishment' })];
    const c = NOBLE_ECDSA[curve];
    if (op === 'key-agree') return [implied('ECDH', { params: { curve: c }, operation: op, purpose: 'key-establishment' })];
    if (op === 'keygen') return [implied('EC', { params: { curve: c }, operation: op, purpose: 'unknown' })];
    return [implied('ECDSA', { params: { curve: c }, operation: op, purpose: 'authentication' })];
  },
};

const NOBLE_PQ = lib('@noble/post-quantum', 'npm');
const noblePq: Rule = {
  id: 'js.noble-post-quantum', version: 1, library: NOBLE_PQ,
  apis: [
    ...['ml_kem512', 'ml_kem768', 'ml_kem1024'].flatMap((k) => ['keygen', 'encapsulate', 'decapsulate'].map((m) => `@noble/post-quantum.${k}.${m}`)),
    ...['ml_dsa44', 'ml_dsa65', 'ml_dsa87'].flatMap((k) => ['keygen', 'sign', 'verify'].map((m) => `@noble/post-quantum.${k}.${m}`)),
    ...['slh_dsa_sha2_128f', 'slh_dsa_sha2_128s', 'slh_dsa_sha2_192f', 'slh_dsa_sha2_192s', 'slh_dsa_sha2_256f', 'slh_dsa_sha2_256s', 'slh_dsa_shake_128f', 'slh_dsa_shake_128s', 'slh_dsa_shake_192f', 'slh_dsa_shake_192s', 'slh_dsa_shake_256f', 'slh_dsa_shake_256s'].flatMap((k) => ['keygen', 'sign', 'verify'].map((m) => `@noble/post-quantum.${k}.${m}`)),
  ],
  handle: (s) => {
    const [, scheme, method] = s.api.split('.');
    const n = normalizeKeyType(scheme.replace(/_/g, '-'));
    if (!n) return [];
    const op = method as Draft['operation'];
    return [implied(n.algorithm, { algorithmRaw: scheme, params: n.params, operation: op, purpose: n.algorithm === 'ML-KEM' ? 'key-establishment' : 'authentication' })];
  },
};

export const JS_RULES: Rule[] = [
  createHash, createHmac, cipher, generateKeyPair, generateKey, signVerify, ecdh, dh, diffieHellman, rsaEncrypt, pbkdf2, scrypt, hkdf, kem,
  webGenerate, webImport, webSign, webEncrypt, webDigest, webDerive, webWrap, webKem,
  tls,
  jwtSign, jwtVerify, joseHeader, joseImport, joseVerify,
  forgeRsa, forgeMd, forgeCipher,
  cjsHash, cjsHmac, cjsCipher, cjsPbkdf2,
  nacl, nobleCurves, noblePq,
  ...JS_PAIRING,
];
