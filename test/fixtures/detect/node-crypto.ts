import crypto, { createHash, createHmac, generateKeyPairSync, createSign, createVerify, sign, verify, createCipheriv, createDecipheriv, publicEncrypt, privateDecrypt, constants, pbkdf2Sync, scryptSync, hkdfSync, createECDH, getDiffieHellman, createDiffieHellman, diffieHellman, generateKeySync, randomBytes } from 'node:crypto';

// Hashes
export const a = createHash('md5'); // pqs: MD5 integrity
export const b = createHash('sha1'); // pqs: SHA-1 integrity
export const c = crypto.createHash('sha256'); // pqs: SHA-256 integrity
export const d = createHash('sha3-512'); // pqs: SHA3-512 integrity
export const e = crypto.hash('sha512', 'data'); // pqs: SHA-512 integrity
const ALG = 'sha384';
export const f = createHash(ALG); // pqs: SHA-384 integrity
export const g = createHash(process.env.HASH_ALG!); // pqs: ? integrity

// MACs
export const h = createHmac('sha256', randomBytes(32)); // pqs: HMAC integrity hash=SHA-256
export const i = createHmac('md5', 'k'); // pqs: HMAC integrity hash=MD5

// Key pairs
export const k1 = generateKeyPairSync('rsa', { modulusLength: 2048 }); // pqs: RSA unknown keySize=2048
export const k2 = generateKeyPairSync('rsa', { modulusLength: 1024 }); // pqs: RSA unknown keySize=1024
export const k3 = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }); // pqs: EC unknown curve=P-256
export const k4 = generateKeyPairSync('ed25519'); // pqs: Ed25519 authentication
export const k5 = generateKeyPairSync('x25519'); // pqs: X25519 key-establishment
export const k6 = generateKeyPairSync('ml-kem-768'); // pqs: ML-KEM key-establishment parameterSet=ML-KEM-768
export const k7 = generateKeyPairSync('ml-dsa-65'); // pqs: ML-DSA authentication parameterSet=ML-DSA-65

// Signatures
export const s1 = createSign('RSA-SHA256'); // pqs: RSA authentication hash=SHA-256
export const s2 = createVerify('sha256'); // pqs: ? authentication hash=SHA-256
export const s3 = sign(null, Buffer.from('x'), k4.privateKey); // pqs: ? authentication
export const s4 = verify('sha256', Buffer.from('x'), k1.publicKey, Buffer.alloc(0)); // pqs: ? authentication hash=SHA-256

// Ciphers
const key = randomBytes(32);
export const c1 = createCipheriv('aes-256-gcm', key, randomBytes(12)); // pqs: AES data-encryption keySize=256 mode=gcm
export const c2 = createCipheriv('aes-128-ecb', key, null); // pqs: AES data-encryption keySize=128 mode=ecb
export const c3 = createDecipheriv('des-ede3-cbc', key, randomBytes(8)); // pqs: 3DES data-encryption
export const c4 = createCipheriv('chacha20-poly1305', key, randomBytes(12), { authTagLength: 16 }); // pqs: ChaCha20-Poly1305 data-encryption
export const c5 = createCipheriv('rc4', key, null); // pqs: RC4 data-encryption

// RSA encryption
export const r1 = publicEncrypt({ key: k1.publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from('x')); // pqs: RSA data-encryption padding=oaep
export const r2 = privateDecrypt({ key: k1.privateKey, padding: constants.RSA_PKCS1_PADDING }, Buffer.alloc(0)); // pqs: RSA data-encryption padding=pkcs1v15

// KDFs
export const p1 = pbkdf2Sync('pw', 'salt', 1000, 32, 'sha1'); // pqs: PBKDF2 key-derivation iterations=1000
export const p2 = pbkdf2Sync('pw', 'salt', 600000, 32, 'sha256'); // pqs: PBKDF2 key-derivation iterations=600000
export const p3 = scryptSync('pw', 'salt', 64); // pqs: scrypt key-derivation
export const p4 = hkdfSync('sha256', key, 'salt', 'info', 32); // pqs: HKDF key-derivation hash=SHA-256

// Key agreement
export const x1 = createECDH('secp256k1'); // pqs: ECDH key-establishment curve=secp256k1
export const x2 = getDiffieHellman('modp14'); // pqs: DH key-establishment keySize=2048
export const x3 = createDiffieHellman(1024); // pqs: DH key-establishment keySize=1024
export const x4 = diffieHellman({ privateKey: k5.privateKey, publicKey: k5.publicKey }); // pqs: ? key-establishment

// Symmetric keys
export const sk = generateKeySync('aes', { length: 128 }); // pqs: AES data-encryption keySize=128

// Not cryptography: must stay silent
export const n1 = randomBytes(16);
export const n2 = 'createHash("md5")';
// createHash('md5') in a comment
export function n3(createHash: (s: string) => string) {
  return createHash('md5');
}
export const n4 = new Map([['sha1', 1]]);
