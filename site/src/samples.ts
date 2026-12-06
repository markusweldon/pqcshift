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
    label: 'Node',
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
    label: 'Python',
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
    id: 'java',
    label: 'Java',
    path: 'src/main/java/com/example/Payments.java',
    source: `package com.example;

import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.net.ssl.SSLContext;

public class Payments {
  private static final String CARD_CIPHER = "AES/ECB/PKCS5Padding";

  public byte[] signReceipt(PrivateKey key, byte[] receipt) throws Exception {
    Signature s = Signature.getInstance("SHA256withRSA");
    s.initSign(key);
    s.update(receipt);
    return s.sign();
  }

  public Cipher cardCipher() throws Exception {
    return Cipher.getInstance(CARD_CIPHER);
  }

  public KeyAgreement session() throws Exception {
    return KeyAgreement.getInstance("ECDH");
  }

  public byte[] fingerprint(byte[] data) throws Exception {
    return MessageDigest.getInstance("SHA-1").digest(data);
  }

  public SSLContext tls() throws Exception {
    return SSLContext.getInstance("TLSv1.1");
  }
}
`,
  },
  {
    id: 'go',
    label: 'Go',
    path: 'internal/server/crypto.go',
    source: `package server

import (
\t"crypto/aes"
\t"crypto/cipher"
\t"crypto/ecdsa"
\t"crypto/elliptic"
\t"crypto/md5"
\t"crypto/rand"
\t"crypto/tls"
)

func TLSConfig() *tls.Config {
\treturn &tls.Config{
\t\tMinVersion:       tls.VersionTLS12,
\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
\t}
}

func SigningKey() (*ecdsa.PrivateKey, error) {
\treturn ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func Seal(key, nonce, data []byte) ([]byte, error) {
\tblock, err := aes.NewCipher(key)
\tif err != nil {
\t\treturn nil, err
\t}
\tgcm, err := cipher.NewGCM(block)
\tif err != nil {
\t\treturn nil, err
\t}
\treturn gcm.Seal(nil, nonce, data, nil), nil
}

func ETag(body []byte) [16]byte {
\treturn md5.Sum(body)
}
`,
  },
  {
    id: 'ssh',
    label: 'SSH',
    path: 'etc/ssh/sshd_config',
    source: `# Host keys
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key

# Hybrid post-quantum key exchange first, classical as fallback
KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256

HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,ssh-rsa
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-cbc
MACs hmac-sha2-256-etm@openssh.com,hmac-sha1
`,
  },
  {
    id: 'nginx',
    label: 'nginx',
    path: 'nginx/site.conf',
    source: `server {
    listen 443 ssl;
    server_name example.com;

    ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:RC4-SHA;
    ssl_ecdh_curve X25519:prime256v1;

    location /api/ {
        proxy_pass https://backend;
        proxy_ssl_protocols TLSv1.3;
    }
}
`,
  },
  {
    id: 'pq',
    label: 'Post-quantum',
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
