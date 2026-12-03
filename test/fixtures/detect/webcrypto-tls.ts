import tls from 'node:tls';
import https from 'node:https';

const subtle = globalThis.crypto.subtle;
export const w1 = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign']); // pqs: RSA authentication keySize=2048
export const w2 = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']); // pqs: ECDH key-establishment curve=P-256
export const w3 = await subtle.digest('SHA-1', new Uint8Array(1)); // pqs: SHA-1 integrity
export const w4 = await subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, {} as CryptoKey, new Uint8Array(1)); // pqs: AES data-encryption mode=gcm
export const w5 = await subtle.sign('Ed25519', {} as CryptoKey, new Uint8Array(1)); // pqs: Ed25519 authentication
export const w6 = await subtle.importKey('raw', new Uint8Array(32), 'HKDF', false, ['deriveKey']); // pqs: HKDF key-derivation
export const w7 = await subtle.unwrapKey('raw', new Uint8Array(40), {} as CryptoKey, 'AES-KW', { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']); // pqs: AES key-establishment

// TLS
export const s1 = tls.createServer({ minVersion: 'TLSv1' }); // pqs: TLS transport-security tlsMinVersion=TLSv1
export const s2 = https.createServer({ minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519' }); // pqs: X25519MLKEM768 transport-security parameterSet=X25519MLKEM768
export const s3 = tls.connect({ host: 'example.com', port: 443, ecdhCurve: 'P-256:X25519' }); // pqs: TLS transport-security parameterSet=classical-groups
