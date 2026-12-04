/** Sample code for the live demo. Edit freely in the page; the engine runs in the browser. */
export interface Sample {
  id: string;
  label: string;
  path: string;
  source: string;
}

export const SAMPLES: Sample[] = [
  {
    id: 'node',
    label: 'Node service',
    path: 'src/tokens.ts',
    source: `import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import jwt from 'jsonwebtoken';

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });

export function issue(userId: string) {
  return jwt.sign({ sub: userId }, privateKey, { algorithm: 'RS256' });
}

export function etag(body: string) {
  return createHash('md5').update(body).digest('hex');
}

export function signReceipt(data: Buffer) {
  return createSign('RSA-SHA256').update(data).sign(privateKey);
}
`,
  },
  {
    id: 'python',
    label: 'Python API',
    path: 'app/crypto.py',
    source: `import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def handshake(peer_public):
    me = x25519.X25519PrivateKey.generate()
    return me.exchange(peer_public)


def sign(data):
    key = ec.generate_private_key(ec.SECP256R1())
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def legacy_password(password):
    return hashlib.sha1(password.encode()).hexdigest()


def seal(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)
`,
  },
  {
    id: 'pq',
    label: 'Already post-quantum',
    path: 'src/pq.ts',
    source: `import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { createServer } from 'node:tls';

const kem = ml_kem768.keygen();
export const share = () => ml_kem768.encapsulate(kem.publicKey);

const signer = ml_dsa65.keygen();
export const sign = (msg: Uint8Array) => ml_dsa65.sign(signer.secretKey, msg);

export const server = createServer({ ecdhCurve: 'X25519MLKEM768:X25519' });
`,
  },
];
