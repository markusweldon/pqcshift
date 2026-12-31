/**
 * Declared cryptographic libraries from package.json, requirements*.txt, pyproject.toml, go.mod,
 * pom.xml and Gradle build files.
 * Inventory only: a dependency is not a finding. What a package provides comes from this table,
 * never from guessing at its name.
 */
import type { LibraryAsset, LibraryRef, QuantumStatus } from '../../core/model';

interface Known {
  provides: string[];
  quantum: QuantumStatus;
  note: string;
}

const PAIRING: Known = { provides: ['BLS signatures', 'pairings'], quantum: 'vulnerable', note: 'Pairing-based cryptography: among the most vulnerable, per the joint US government statement of December 30, 2026.' };
const PROOFS: Known = { provides: ['Zero-knowledge proofs (Groth16, PLONK)'], quantum: 'vulnerable', note: 'Proofs rest on pairings: among the most vulnerable, per the joint US government statement of December 30, 2026.' };

const NPM: Record<string, Known> = {
  jsonwebtoken: { provides: ['JWS: HS*, RS*, PS*, ES*'], quantum: 'vulnerable', note: 'Asymmetric JWT algorithms are quantum-vulnerable; no ML-DSA support.' },
  jose: { provides: ['JWS/JWE/JWK: RSA, ECDSA, EdDSA, ECDH-ES, AES'], quantum: 'unknown', note: 'Check the installed version for ML-DSA support.' },
  'node-forge': { provides: ['RSA', 'X.509', 'AES', 'DES', 'MD5', 'SHA-1', 'TLS (pure JS)'], quantum: 'vulnerable', note: 'Pure-JS RSA and X.509; no post-quantum algorithms.' },
  'crypto-js': { provides: ['AES', 'DES', '3DES', 'RC4', 'MD5', 'SHA-1', 'SHA-2', 'PBKDF2'], quantum: 'reduced', note: 'Symmetric only. Discontinued by its maintainers in 2023.' },
  tweetnacl: { provides: ['X25519', 'Ed25519', 'XSalsa20-Poly1305'], quantum: 'vulnerable', note: 'Curve25519 key agreement and signatures are quantum-vulnerable.' },
  'tweetnacl-util': { provides: [], quantum: 'unknown', note: 'Encoding helpers only.' },
  '@noble/curves': { provides: ['ECDSA', 'ECDH', 'Ed25519', 'Ed448', 'X25519', 'X448', 'BLS', 'pairings'], quantum: 'vulnerable', note: 'Elliptic-curve primitives are quantum-vulnerable.' },
  '@noble/bls12-381': PAIRING,
  '@chainsafe/bls': PAIRING,
  '@chainsafe/blst': PAIRING,
  'bls-eth-wasm': PAIRING,
  'mcl-wasm': PAIRING,
  snarkjs: PROOFS,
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
  'py-ecc': PAIRING,
  py_ecc: PAIRING,
  blspy: PAIRING,
  'chia-rs': PAIRING,
  chia_rs: PAIRING,
  'liboqs-python': { provides: ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'other liboqs schemes'], quantum: 'resistant', note: 'Open Quantum Safe bindings; check that only standardized parameter sets are used.' },
  'oqs': { provides: ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'other liboqs schemes'], quantum: 'resistant', note: 'Open Quantum Safe bindings.' },
};

/** Go modules, by module path without the major-version suffix. */
const GO: Record<string, Known> = {
  'golang.org/x/crypto': { provides: ['SSH', 'Curve25519', 'NaCl', 'ChaCha20-Poly1305', 'Argon2', 'bcrypt', 'scrypt', 'HKDF', 'PBKDF2'], quantum: 'unknown', note: 'Classical public-key code next to symmetric primitives and KDFs; the code scan shows which packages are used.' },
  'github.com/golang-jwt/jwt': { provides: ['JWS: HS*, RS*, PS*, ES*, EdDSA'], quantum: 'vulnerable', note: 'Asymmetric JWT algorithms are quantum-vulnerable.' },
  'github.com/dgrijalva/jwt-go': { provides: ['JWS: HS*, RS*, PS*, ES*'], quantum: 'vulnerable', note: 'Unmaintained; its successor is github.com/golang-jwt/jwt.' },
  'github.com/go-jose/go-jose': { provides: ['JWS/JWE/JWK: RSA, ECDSA, EdDSA, ECDH-ES, AES'], quantum: 'vulnerable', note: 'Classical JOSE algorithms.' },
  'gopkg.in/square/go-jose.v2': { provides: ['JWS/JWE/JWK: RSA, ECDSA, EdDSA, ECDH-ES, AES'], quantum: 'vulnerable', note: 'Classical JOSE algorithms; superseded by github.com/go-jose/go-jose.' },
  'github.com/lestrrat-go/jwx': { provides: ['JWS/JWE/JWK: RSA, ECDSA, EdDSA, ECDH-ES, AES'], quantum: 'unknown', note: 'Check the installed version for post-quantum algorithm support.' },
  'github.com/cloudflare/circl': { provides: ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'HPKE', 'X25519', 'Ed25519'], quantum: 'unknown', note: 'Post-quantum and classical schemes; the code scan shows which are used.' },
  'github.com/consensys/gnark': PROOFS,
  'github.com/consensys/gnark-crypto': PAIRING,
  'github.com/supranational/blst': PAIRING,
  'github.com/herumi/bls-eth-go-binary': PAIRING,
  'github.com/cloudflare/bn256': PAIRING,
  'github.com/kilic/bls12-381': PAIRING,
  'github.com/drand/kyber': PAIRING,
  'filippo.io/hpke': { provides: ['HPKE: DHKEM, ML-KEM, hybrid ML-KEM'], quantum: 'unknown', note: 'Offers hybrid ML-KEM KEMs; the code scan shows which KEM is used.' },
  'github.com/open-quantum-safe/liboqs-go': { provides: ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'other liboqs schemes'], quantum: 'resistant', note: 'Open Quantum Safe bindings; check that only standardized parameter sets are used.' },
};

/** Maven artifacts, as group/artifact. Bouncy Castle is matched on the artifact family. */
const MAVEN: Record<string, Known> = {
  'org.bouncycastle/bcprov': { provides: ['RSA', 'ECDSA', 'ECDH', 'EdDSA', 'AES', 'ML-KEM', 'ML-DSA', 'SLH-DSA'], quantum: 'unknown', note: 'Recent releases include ML-KEM, ML-DSA and SLH-DSA alongside classical algorithms; the code scan shows which are used.' },
  'org.bouncycastle/bcpkix': { provides: ['X.509', 'CMS', 'PKCS#10'], quantum: 'unknown', note: 'Certificate and CMS signatures follow the keys used.' },
  'org.bouncycastle/bcpg': { provides: ['OpenPGP: RSA, ECC, AES'], quantum: 'unknown', note: 'Check the installed version for post-quantum OpenPGP support.' },
  'tech.pegasys/jblst': PAIRING,
  'org.miracl.milagro.amcl/milagro-crypto-java': PAIRING,
  'com.auth0/java-jwt': { provides: ['JWS: HS*, RS*, ES*'], quantum: 'vulnerable', note: 'Asymmetric JWT algorithms are quantum-vulnerable.' },
  'io.jsonwebtoken/jjwt': { provides: ['JWS/JWE: HS*, RS*, PS*, ES*, EdDSA'], quantum: 'vulnerable', note: 'Asymmetric JWT algorithms are quantum-vulnerable.' },
  'io.jsonwebtoken/jjwt-api': { provides: ['JWS/JWE: HS*, RS*, PS*, ES*, EdDSA'], quantum: 'vulnerable', note: 'Asymmetric JWT algorithms are quantum-vulnerable.' },
  'com.nimbusds/nimbus-jose-jwt': { provides: ['JWS/JWE/JWK: RSA, ECDSA, EdDSA, ECDH-ES, AES'], quantum: 'unknown', note: 'Check the installed version for post-quantum algorithm support.' },
  'org.bitbucket.b_c/jose4j': { provides: ['JWS/JWE: RSA, ECDSA, AES'], quantum: 'vulnerable', note: 'Classical JOSE algorithms.' },
  'com.google.crypto.tink/tink': { provides: ['AEAD', 'MAC', 'signatures', 'hybrid encryption'], quantum: 'unknown', note: 'Check the installed version and key templates for post-quantum support.' },
  'commons-codec/commons-codec': { provides: ['MD5', 'SHA-1', 'SHA-2', 'SHA-3', 'HMAC'], quantum: 'reduced', note: 'Digest and HMAC helpers.' },
  'org.mindrot/jbcrypt': { provides: ['bcrypt'], quantum: 'reduced', note: 'Password hashing.' },
};

function mavenKnown(group: string, artifact: string): { name: string; k: Known } | undefined {
  const name = `${group}/${artifact}`;
  if (MAVEN[name]) return { name, k: MAVEN[name] };
  const family = /^org\.bouncycastle\/(bcprov|bcpkix|bcpg)-/.exec(name)?.[1];
  return family ? { name, k: MAVEN[`org.bouncycastle/${family}`] } : undefined;
}

function asset(name: string, ecosystem: LibraryRef['ecosystem'], version: string | undefined, manifest: string, k: Known): LibraryAsset {
  return { library: { name, ecosystem, ...(version ? { version } : {}) }, manifest, provides: k.provides, quantum: k.quantum, note: k.note };
}

export function isManifest(path: string): boolean {
  const base = path.split('/').pop()!.toLowerCase();
  return base === 'package.json' || /^requirements.*\.txt$/.test(base) || base === 'pyproject.toml' || base === 'go.mod' || base === 'pom.xml' || base === 'build.gradle' || base === 'build.gradle.kts';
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
  if (base === 'go.mod') {
    // `require path v1.2.3` and the lines of a `require ( ... )` block.
    for (const m of source.matchAll(/^\s*(?:require\s+)?([a-z0-9][\w.~/-]*\.[\w.~/-]+)\s+(v[\w.+-]+)/gim)) {
      const mod = m[1].replace(/\/v\d+$/, '');
      const k = GO[mod];
      if (k) out.push(asset(mod, 'golang', m[2], path, k));
    }
    return out;
  }
  if (base === 'pom.xml') {
    for (const dep of source.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const tag = (t: string) => new RegExp(`<${t}>\\s*([^<\\s]+)\\s*</${t}>`).exec(dep[1])?.[1];
      const g = tag('groupId');
      const a = tag('artifactId');
      const found = g && a ? mavenKnown(g, a) : undefined;
      if (!found) continue;
      const v = tag('version');
      const k = tag('scope') === 'test' ? { ...found.k, note: `${found.k.note} (test scope)` } : found.k;
      out.push(asset(found.name, 'maven', v && !v.startsWith('${') ? v : undefined, path, k));
    }
    return out;
  }
  if (base === 'build.gradle' || base === 'build.gradle.kts') {
    // An optional configuration name before the coordinate, e.g. `testImplementation 'g:a:v'`.
    for (const m of source.matchAll(/(?:\b(\w+)\s*\(?\s*)?["']([\w.-]+):([\w.-]+)(?::([^"'\s:@]+))?["']/g)) {
      const found = mavenKnown(m[2], m[3]);
      if (!found) continue;
      const k = m[1] && /^test[A-Z]/.test(m[1]) ? { ...found.k, note: `${found.k.note} (${m[1]})` } : found.k;
      out.push(asset(found.name, 'maven', m[4] && !m[4].startsWith('$') ? m[4] : undefined, path, k));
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
