// Real cryptography for the previews: every key, share and ciphertext shown is made here, in the
// visitor's browser. Only the quantum attacks are simulated.
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { x25519 } from '@noble/curves/ed25519.js';

const enc = new TextEncoder();
const sha256 = async (...parts: Uint8Array[]) => {
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) all.set(p, o), (o += p.length);
  return new Uint8Array(await crypto.subtle.digest('SHA-256', all));
};
const aes = async (keyBytes: Uint8Array, plain: string) => {
  const key = await crypto.subtle.importKey('raw', keyBytes as BufferSource, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plain)));
  // The receiver, who holds the key, reads it back: proof the bytes are a real encryption.
  const back = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct));
  return { ct, ok: back === plain };
};

/** A session keyed with ECDH P-256, payload sealed with AES-256-GCM. */
export async function classical(plain: string) {
  const server = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const client = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const share = new Uint8Array(await crypto.subtle.exportKey('raw', client.publicKey));
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: server.publicKey }, client.privateKey, 256));
  const { ct, ok } = await aes(await sha256(secret), plain);
  return { share, ct, ok };
}

/** A session keyed with X25519MLKEM768 (ML-KEM-768 and X25519 together), payload sealed with AES-256-GCM. */
export async function hybrid(plain: string) {
  const server = ml_kem768.keygen();
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(server.publicKey);
  const serverX = x25519.utils.randomSecretKey();
  const clientX = x25519.utils.randomSecretKey();
  const xShare = x25519.getPublicKey(clientX);
  const xSecret = x25519.getSharedSecret(clientX, x25519.getPublicKey(serverX));
  const back = ml_kem768.decapsulate(cipherText, server.secretKey);
  const { ct, ok } = await aes(await sha256(sharedSecret, xSecret), plain);
  return { xShare, kemCt: cipherText, ct, ok: ok && back.every((b, i) => b === sharedSecret[i]) };
}
