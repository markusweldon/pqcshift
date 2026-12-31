import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/scan';
import { BUILTIN_PACKS, CNSA_2_0, NIST_IR_8547, NSA_IMMEDIATE } from '../src/policy/packs';
import { loadConfig, loadPacks, ConfigError } from '../src/policy/config';
import { worst } from '../src/policy/engine';
import { PolicyPackSchema } from '../src/policy/types';
import { tempProject } from './helpers';

const SRC = { 'src/a.ts': `import jwt from 'jsonwebtoken';\nimport { createHash, createCipheriv } from 'crypto';\nexport const t = jwt.sign({}, k, { algorithm: 'RS256' });\nexport const h = createHash('sha1');\nexport const c = createCipheriv('aes-128-gcm', k, iv);\n`, 'test/a.test.ts': `import { createHash } from 'crypto';\ncreateHash('md5');\n` };
const levels = (asOf: string, packs = [BUILTIN_PACKS['pqcshift-baseline'], NIST_IR_8547]) => {
  const r = scan(tempProject(SRC), { packs, asOf }).result;
  return Object.fromEntries(r.findings.map((f) => [`${f.location.path}:${f.algorithm}`, worst(f.policy)]));
};

describe('phased policies follow the as-of date', () => {
  it('quantum-vulnerable signatures: warning now, error after 2035', () => {
    expect(levels('2026-12-03')['src/a.ts:RSA']).toBe('warning');
    expect(levels('2031-06-01')['src/a.ts:RSA']).toBe('warning');
    expect(levels('2036-01-01')['src/a.ts:RSA']).toBe('error');
  });

  it('SHA-1 becomes an error after 2030', () => {
    expect(levels('2030-12-31')['src/a.ts:SHA-1']).toBe('warning');
    expect(levels('2031-01-01')['src/a.ts:SHA-1']).toBe('error');
  });

  it('caps test code at note by default', () => {
    expect(levels('2036-01-01')['test/a.test.ts:MD5']).toBe('note');
  });

  it('CNSA 2.0 asks for AES-256', () => {
    expect(levels('2026-12-03', [CNSA_2_0])['src/a.ts:AES']).toBe('warning');
    expect(levels('2026-12-03')['src/a.ts:AES']).toBe('pass');
  });
});

describe('suppressions', () => {
  it('apply until they expire, then are reported', () => {
    const dir = tempProject(SRC);
    const packs = [BUILTIN_PACKS['pqcshift-baseline'], NIST_IR_8547];
    const live = scan(dir, { packs, asOf: '2027-01-01', suppressions: [{ algorithm: 'SHA-1', reason: 'legacy checksum', expires: '2027-06-30' }] });
    expect(live.result.findings.find((f) => f.algorithm === 'SHA-1')!.suppressed?.reason).toBe('legacy checksum');
    expect(live.result.summary.suppressed).toBe(1);
    const late = scan(dir, { packs, asOf: '2027-07-01', suppressions: [{ algorithm: 'SHA-1', reason: 'legacy checksum', expires: '2027-06-30' }] });
    expect(late.result.findings.find((f) => f.algorithm === 'SHA-1')!.suppressed).toBeUndefined();
    expect(late.expiredSuppressions).toHaveLength(1);
  });
});

describe('CNSA 2.0 algorithm table', () => {
  it('allows only AES-256, SHA-384/512 and HMAC over them, and flags everything else', () => {
    const dir = tempProject({
      'a.py': "import hashlib, hmac\nfrom cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305, AESGCM\nfrom cryptography.hazmat.primitives.kdf.hkdf import HKDF\nfrom cryptography.hazmat.primitives import hashes\nhashlib.sha256(b'x')\nhashlib.sha384(b'x')\nhashlib.sha3_512(b'x')\nhmac.new(k, m, hashlib.sha1)\nhmac.new(k, m, hashlib.sha512)\nChaCha20Poly1305(key)\nAESGCM(AESGCM.generate_key(bit_length=256))\nHKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'')\nHKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=b'')\nhashlib.md5(b'x', usedforsecurity=False)\nhashlib.scrypt(b'p', salt=b's', n=16384, r=8, p=1)\n",
      'etc/ssh/sshd_config': 'MACs umac-128@openssh.com,hmac-sha2-512-etm@openssh.com\nCiphers aes256-ctr,aes128-gcm@openssh.com\n',
    });
    const r = scan(dir, { packs: [CNSA_2_0], asOf: '2026-12-06' }).result;
    const got = Object.fromEntries(r.findings.map((f) => [`${f.location.path}:${f.location.line} ${f.algorithm}${f.params.hash ? ` ${f.params.hash}` : ''}${f.params.keySize ? ` ${f.params.keySize}` : ''}`, f.policy.map((p) => p.rule).join(' ')]));
    expect(got).toEqual({
      'a.py:5 SHA-256': 'CNSA-HASH',
      'a.py:6 SHA-384': '',
      'a.py:7 SHA3-512': 'CNSA-SHA3',
      'a.py:8 HMAC SHA-1': 'CNSA-HMAC-HASH',
      'a.py:9 HMAC SHA-512': '',
      'a.py:10 ChaCha20-Poly1305 256': 'CNSA-CIPHER',
      'a.py:11 AES 256': '',
      'a.py:12 HKDF SHA-256': 'CNSA-KDF-HASH',
      'a.py:13 HKDF SHA-384': '',
      'a.py:14 MD5': '',
      'a.py:15 scrypt': 'CNSA-KDF',
      'etc/ssh/sshd_config:1 UMAC': 'CNSA-MAC',
      'etc/ssh/sshd_config:1 HMAC SHA-512': '',
      'etc/ssh/sshd_config:2 AES 256': '',
      'etc/ssh/sshd_config:2 AES 128': 'CNSA-AES',
    });
  });
});

describe('NSA PP-26-4956 immediate actions', () => {
  const rules = () => {
    const dir = tempProject({
      'etc/sshd_config': 'KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp384,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512\nHostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp521,ssh-dss\n',
      'srv/main.go': 'package srv\nimport (\n  "crypto/rand"\n  "crypto/rsa"\n  "crypto/tls"\n)\nvar c = &tls.Config{MinVersion: tls.VersionTLS12}\nvar o = &tls.Config{MinVersion: tls.VersionTLS10}\nvar n = &tls.Config{MinVersion: tls.VersionTLS13}\nfunc k() { rsa.GenerateKey(rand.Reader, 2048); rsa.GenerateKey(rand.Reader, 3072) }\n',
      'srv/agg.py': 'from py_ecc.bls import G2Basic\nG2Basic.Sign(sk, m)\n',
    });
    const r = scan(dir, { packs: [NSA_IMMEDIATE], asOf: '2026-12-06' }).result;
    return r.findings.map((f) => [`${f.algorithm}${f.params.curve ? ` ${f.params.curve}` : ''}${f.params.keySize ? ` ${f.params.keySize}` : ''}${f.params.tlsMinVersion ? ` ${f.params.tlsMinVersion}` : ''}`, f.policy.filter((x) => x.level !== 'note').map((x) => x.rule).concat(f.policy.filter((x) => x.level === 'note').map((x) => `(${x.rule})`)).join(' ')]);
  };

  it('flags what action 1 names and leaves CNSA 1.0 interim algorithms as notes', () => {
    expect(Object.fromEntries(rules())).toEqual({
      'X25519MLKEM768': '(NSA-HYBRID-1024)',
      'X25519 Curve25519': 'NSA-X25519 (NSA-QV)',
      'ECDH P-384': '(NSA-QV)',
      'DH 2048': 'NSA-DH-GROUP (NSA-QV)',
      'DH 4096': '(NSA-QV)',
      Ed25519: 'NSA-EDDSA (NSA-QV)',
      'ECDSA P-256': 'NSA-CURVE (NSA-QV)',
      'ECDSA P-521': '(NSA-QV)',
      DSA: 'NSA-DSA (NSA-QV)',
      'BLS BLS12-381': 'NSA-PAIRING (NSA-QV)',
      'TLS TLSv1.2': '(NSA-TLS-1.3)',
      'TLS TLSv1': 'NSA-TLS-OLD (NSA-TLS-1.3)',
      'TLS TLSv1.3': '',
      'RSA 2048': 'NSA-RSA-3072 (NSA-QV)',
      'RSA 3072': '(NSA-QV)',
    });
  });

  it('does not judge a curve it could not resolve', () => {
    const r = scan(tempProject({ 'a.go': 'package a\nimport ("crypto/ecdsa"; "crypto/rand")\nfunc f(c elliptic.Curve) { ecdsa.GenerateKey(c, rand.Reader) }\n' }), { packs: [NSA_IMMEDIATE], asOf: '2026-12-06' }).result;
    expect(r.findings.flatMap((f) => f.policy.map((p) => p.rule))).not.toContain('NSA-CURVE');
  });
});

describe('packs and config', () => {
  it('built-in packs validate against the pack schema and cite a source', () => {
    for (const p of Object.values(BUILTIN_PACKS)) {
      expect(PolicyPackSchema.safeParse(p).success).toBe(true);
      expect(p.source.url).toMatch(/^https:\/\//);
    }
    expect(CNSA_2_0.source.verification).toBe('secondary');
    expect(NSA_IMMEDIATE.source.verification).toBe('primary');
  });

  it('rejects unknown config keys and suppressions without a reason', () => {
    const dir = tempProject({ 'pqcshift.yaml': 'polices: [x]\n', 'b.yaml': 'suppressions:\n  - id: PQS-1\n' });
    expect(() => loadConfig(`${dir}/pqcshift.yaml`)).toThrow(ConfigError);
    expect(() => loadConfig(`${dir}/b.yaml`)).toThrow(/reason/);
  });

  it('loads custom packs from YAML and rejects unknown pack ids', () => {
    const dir = tempProject({ 'p.yaml': 'id: acme\nversion: "1"\ntitle: Acme\ndescription: d\nscope: s\nsource: { title: internal, url: "https://example.com", verification: none, retrieved: "2026-12-01" }\nrules:\n  - { id: NO-RSA, title: No RSA, match: { algorithm: [RSA] }, level: error, message: m }\n' });
    expect(loadPacks(['pqcshift-baseline'], ['p.yaml'], dir).map((p) => p.id)).toEqual(['pqcshift-baseline', 'acme']);
    expect(() => loadPacks(['nope'], [], dir)).toThrow(/Unknown policy pack/);
  });
});
