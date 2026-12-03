/**
 * Declared cryptographic libraries from package.json, requirements*.txt and pyproject.toml.
 * Inventory only: a dependency is not a finding. What a package provides comes from this table,
 * never from guessing at its name.
 */
import type { LibraryAsset, LibraryRef, QuantumStatus } from '../../core/model';

interface Known {
  provides: string[];
  quantum: QuantumStatus;
  note: string;
}

const NPM: Record<string, Known> = {
  jsonwebtoken: { provides: ['JWS: HS*, RS*, PS*, ES*'], quantum: 'vulnerable', note: 'Asymmetric JWT algorithms are quantum-vulnerable; no ML-DSA support.' },
  jose: { provides: ['JWS/JWE/JWK: RSA, ECDSA, EdDSA, ECDH-ES, AES'], quantum: 'unknown', note: 'Check the installed version for ML-DSA support.' },
  'node-forge': { provides: ['RSA', 'X.509', 'AES', 'DES', 'MD5', 'SHA-1', 'TLS (pure JS)'], quantum: 'vulnerable', note: 'Pure-JS RSA and X.509; no post-quantum algorithms.' },
  'crypto-js': { provides: ['AES', 'DES', '3DES', 'RC4', 'MD5', 'SHA-1', 'SHA-2', 'PBKDF2'], quantum: 'reduced', note: 'Symmetric only. Discontinued by its maintainers in 2023.' },
  tweetnacl: { provides: ['X25519', 'Ed25519', 'XSalsa20-Poly1305'], quantum: 'vulnerable', note: 'Curve25519 key agreement and signatures are quantum-vulnerable.' },
  'tweetnacl-util': { provides: [], quantum: 'unknown', note: 'Encoding helpers only.' },
  '@noble/curves': { provides: ['ECDSA', 'ECDH', 'Ed25519', 'Ed448', 'X25519', 'X448'], quantum: 'vulnerable', note: 'Elliptic-curve primitives are quantum-vulnerable.' },
  '@noble/hashes': { provides: ['SHA-2', 'SHA-3', 'BLAKE', 'HMAC', 'HKDF', 'PBKDF2', 'scrypt', 'Argon2'], quantum: 'reduced', note: 'Hashes and KDFs.' },
  '@noble/post-quantum': { provides: ['ML-KEM', 'ML-DSA', 'SLH-DSA'], quantum: 'resistant', note: 'FIPS 203/204/205 implementations.' },
  elliptic: { provides: ['ECDSA', 'ECDH', 'EdDSA'], quantum: 'vulnerable', note: 'Elliptic-curve primitives are quantum-vulnerable.' },
  'node-rsa': { provides: ['RSA'], quantum: 'vulnerable', note: 'RSA only.' },
  sshpk: { provides: ['SSH keys: RSA, DSA, ECDSA, Ed25519'], quantum: 'vulnerable', note: 'SSH key handling.' },
  openpgp: { provides: ['OpenPGP: RSA, ECC, AES'], quantum: 'unknown', note: 'Check the installed version for post-quantum OpenPGP support.' },
  bcrypt: { provides: ['bcrypt'], quantum: 'reduced', note: 'Password hashing.' },
  bcryptjs: { provides: ['bcrypt'], quantum: 'reduced', note: 'Password hashing.' },
  argon2: { provides: ['Argon2'], quantum: 'reduced', note: 'Password hashing.' },
  pkijs: { provides: ['X.509', 'CMS', 'RSA', 'ECDSA'], quantum: 'vulnerable', note: 'PKI structures with classical algorithms.' },
  '@peculiar/x509': { provides: ['X.509'], quantum: 'unknown', note: 'Algorithms follow the keys used.' },
  'jwk-to-pem': { provides: ['JWK conversion: RSA, EC'], quantum: 'vulnerable', note: 'Classical key formats.' },
  'jwks-rsa': { provides: ['JWKS retrieval for RSA/EC keys'], quantum: 'vulnerable', note: 'Classical JWT verification keys.' },
  'passport-jwt': { provides: ['JWT verification'], quantum: 'unknown', note: 'Algorithms follow configuration.' },
};

const PYPI: Record<string, Known> = {
  cryptography: { provides: ['RSA', 'ECDSA', 'ECDH', 'EdDSA', 'X25519', 'AES', 'ChaCha20-Poly1305', 'X.509', 'HKDF', 'PBKDF2'], quantum: 'unknown', note: 'Check the installed version for post-quantum algorithm support.' },
  pycryptodome: { provides: ['RSA', 'DSA', 'ECC', 'AES', 'DES', '3DES', 'RC4', 'MD5', 'SHA-1', 'SHA-2'], quantum: 'vulnerable', note: 'Classical public-key algorithms only.' },
  pycryptodomex: { provides: ['RSA', 'DSA', 'ECC', 'AES', 'DES', '3DES', 'RC4', 'MD5', 'SHA-1', 'SHA-2'], quantum: 'vulnerable', note: 'Classical public-key algorithms only.' },
  pyjwt: { provides: ['JWS: HS*, RS*, PS*, ES*, EdDSA'], quantum: 'vulnerable', note: 'Asymmetric JWT algorithms are quantum-vulnerable.' },
  'python-jose': { provides: ['JWS/JWE: RSA, ECDSA, AES'], quantum: 'vulnerable', note: 'Classical JOSE algorithms only.' },
  pyopenssl: { provides: ['OpenSSL bindings: TLS, X.509'], quantum: 'unknown', note: 'Depends on the linked OpenSSL version.' },
  paramiko: { provides: ['SSH: RSA, ECDSA, Ed25519, DH, ECDH'], quantum: 'vulnerable', note: 'SSH key exchange and host keys are classical.' },
  pynacl: { provides: ['X25519', 'Ed25519', 'XSalsa20-Poly1305', 'Argon2'], quantum: 'vulnerable', note: 'Curve25519 key agreement and signatures are quantum-vulnerable.' },
  ecdsa: { provides: ['ECDSA', 'ECDH'], quantum: 'vulnerable', note: 'Pure-Python ECDSA; the maintainers warn it is not side-channel safe.' },
  rsa: { provides: ['RSA'], quantum: 'vulnerable', note: 'Pure-Python RSA.' },
  bcrypt: { provides: ['bcrypt'], quantum: 'reduced', note: 'Password hashing.' },
  'argon2-cffi': { provides: ['Argon2'], quantum: 'reduced', note: 'Password hashing.' },
  'passlib': { provides: ['Password hashing schemes'], quantum: 'reduced', note: 'Password hashing.' },
  'liboqs-python': { provides: ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'other liboqs schemes'], quantum: 'resistant', note: 'Open Quantum Safe bindings; check that only standardized parameter sets are used.' },
  'oqs': { provides: ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'other liboqs schemes'], quantum: 'resistant', note: 'Open Quantum Safe bindings.' },
};

function asset(name: string, ecosystem: LibraryRef['ecosystem'], version: string | undefined, manifest: string, k: Known): LibraryAsset {
  return { library: { name, ecosystem, ...(version ? { version } : {}) }, manifest, provides: k.provides, quantum: k.quantum, note: k.note };
}

export function isManifest(path: string): boolean {
  const base = path.split('/').pop()!.toLowerCase();
  return base === 'package.json' || /^requirements.*\.txt$/.test(base) || base === 'pyproject.toml';
}

export function detectManifest(path: string, source: string): LibraryAsset[] {
  const base = path.split('/').pop()!.toLowerCase();
  const out: LibraryAsset[] = [];
  if (base === 'package.json') {
    let pkg: Record<string, unknown>;
    try {
      pkg = JSON.parse(source) as Record<string, unknown>;
    } catch {
      return out;
    }
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies']) {
      const deps = pkg[field];
      if (!deps || typeof deps !== 'object') continue;
      for (const [name, range] of Object.entries(deps as Record<string, unknown>)) {
        const k = NPM[name];
        if (k) out.push(asset(name, 'npm', typeof range === 'string' ? range : undefined, path, field === 'devDependencies' ? { ...k, note: `${k.note} (devDependency)` } : k));
      }
    }
    return out;
  }
  const lines = base === 'pyproject.toml' ? [...source.matchAll(/["']([A-Za-z0-9_.\-[\]]+)\s*([<>=!~][^"']*)?["']/g)].map((m) => `${m[1]}${m[2] ?? ''}`) : source.split('\n');
  for (const raw of lines) {
    const line = raw.replace(/#.*/, '').trim();
    const m = /^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*((?:==|>=|<=|~=|!=|>|<)\s*[^;\s]+)?/.exec(line);
    if (!m) continue;
    const name = m[1].toLowerCase();
    const k = PYPI[name];
    if (k) out.push(asset(name, 'pypi', m[2]?.replace(/\s+/g, ''), path, k));
  }
  return out;
}
