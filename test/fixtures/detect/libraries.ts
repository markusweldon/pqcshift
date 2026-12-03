import jwt from 'jsonwebtoken';
import * as jose from 'jose';
import forge from 'node-forge';
import CryptoJS from 'crypto-js';
import nacl from 'tweetnacl';
import { p256 } from '@noble/curves/nist';
import { ed25519 } from '@noble/curves/ed25519';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';

declare const key: string;
declare const secret: string;

// jsonwebtoken
export const t1 = jwt.sign({ sub: 1 }, key, { algorithm: 'RS256' }); // pqs: RSA authentication hash=SHA-256
export const t2 = jwt.sign({ sub: 1 }, secret); // pqs: HMAC authentication hash=SHA-256
export const t3 = jwt.verify('t', key, { algorithms: ['ES256'] }); // pqs: ECDSA authentication curve=P-256
export const t4 = jwt.sign({ sub: 1 }, key, { algorithm: 'none' }); // pqs: none authentication

// jose
export const j1 = await new jose.SignJWT({ sub: '1' }).setProtectedHeader({ alg: 'ES384' }).sign(await jose.importPKCS8(key, 'ES384')); // pqs: ECDSA authentication curve=P-384; ECDSA authentication curve=P-384
export const j2 = await jose.importSPKI(key, 'RS256'); // pqs: RSA authentication hash=SHA-256

// node-forge
export const f1 = forge.pki.rsa.generateKeyPair({ bits: 2048 }); // pqs: RSA unknown keySize=2048
export const f2 = forge.md.md5.create(); // pqs: MD5 integrity
export const f3 = forge.cipher.createCipher('AES-CBC', 'k'); // pqs: AES data-encryption mode=cbc

// crypto-js
export const cj1 = CryptoJS.MD5('x'); // pqs: MD5 integrity
export const cj2 = CryptoJS.SHA256('x'); // pqs: SHA-256 integrity
export const cj3 = CryptoJS.HmacSHA1('x', 'k'); // pqs: HMAC integrity hash=SHA-1
export const cj4 = CryptoJS.AES.encrypt('x', 'passphrase'); // pqs: AES data-encryption
export const cj5 = CryptoJS.DES.encrypt('x', 'k'); // pqs: DES data-encryption
export const cj6 = CryptoJS.PBKDF2('pw', 'salt', { keySize: 8 }); // pqs: PBKDF2 key-derivation

// tweetnacl
export const n1 = nacl.sign.keyPair(); // pqs: Ed25519 authentication
export const n2 = nacl.box.keyPair(); // pqs: X25519 key-establishment
export const n3 = nacl.secretbox(new Uint8Array(1), new Uint8Array(24), new Uint8Array(32)); // pqs: XSalsa20-Poly1305 data-encryption

// noble
export const nc1 = p256.sign(new Uint8Array(32), new Uint8Array(32)); // pqs: ECDSA authentication curve=P-256
export const nc2 = ed25519.sign(new Uint8Array(1), new Uint8Array(32)); // pqs: Ed25519 authentication
export const pq1 = ml_kem768.keygen(); // pqs: ML-KEM key-establishment parameterSet=ML-KEM-768
export const pq2 = ml_dsa65.sign(new Uint8Array(1), new Uint8Array(32)); // pqs: ML-DSA authentication parameterSet=ML-DSA-65
