import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { diff, judge, loadScan, verify, BaselineError } from '../src/baseline/compare';
import { scan } from '../src/core/scan';
import { BUILTIN_PACKS } from '../src/policy/packs';
import { NOW, tempProject } from './helpers';

const packs = Object.values(BUILTIN_PACKS).slice(0, 2);
const run = (files: Record<string, string>) => scan(tempProject(files), { packs, now: NOW }).result;
const JS = (body: string) => ({ 'src/a.ts': `import crypto from 'node:crypto';\nimport jwt from 'jsonwebtoken';\nimport { ml_kem768 } from '@noble/post-quantum/ml-kem';\nimport { ml_dsa65 } from '@noble/post-quantum/ml-dsa';\n${body}\n` });

describe('verify', () => {
  const before = run(JS(`export const s = jwt.sign(c, k, { algorithm: 'RS256' });\nexport const h = crypto.createHash('md5');\nexport const x = crypto.diffieHellman({ privateKey: crypto.generateKeyPairSync('x25519').privateKey, publicKey: p });`));

  it('verifies appropriate replacements and resolved usages', () => {
    const after = run(JS(`export const s = ml_dsa65.sign(m, k);\nexport const h = crypto.createHash('sha256');\nexport const x = ml_kem768.encapsulate(p);`));
    const v = verify(before, after);
    expect(v.targeted.map((t) => t.verdict).sort()).toEqual(expect.arrayContaining(['verified']));
    // jwt.sign(RS256) -> ml_dsa65.sign: another library in the same place doing the same job is judged, not just "resolved".
    expect(v.targeted.find((t) => t.before.startsWith('RSA'))!.verdict).toBe('verified');
    expect(v.targeted.every((t) => t.verdict === 'verified' || t.verdict === 'resolved')).toBe(true);
    expect(v.regressions).toEqual([]);
    expect(v.pass).toBe(true);
  });

  it('rejects a swap to another quantum-vulnerable algorithm', () => {
    const after = run(JS(`export const s = jwt.sign(c, k, { algorithm: 'ES256' });\nexport const h = crypto.createHash('sha256');\nexport const x = ml_kem768.encapsulate(p);`));
    const v = verify(before, after);
    expect(v.pass).toBe(false);
    expect(v.targeted.find((t) => t.before.startsWith('RSA'))!.verdict).toBe('still-vulnerable');
  });

  it('rejects a weaker replacement and flags new weak usage as a regression', () => {
    const after = run(JS(`export const s = ml_dsa65.sign(m, k);\nexport const h = crypto.createHash('md4');\nexport const x = ml_kem768.encapsulate(p);\nexport const y = crypto.createCipheriv('des-cbc', k, iv);`));
    const v = verify(before, after);
    expect(v.targeted.find((t) => t.before.startsWith('MD5'))!.verdict).toBe('weakened');
    expect(v.regressions.map((r) => r.algorithm)).toEqual([expect.stringMatching(/^DES/)]);
    expect(v.pass).toBe(false);
  });

  it('never accepts a KEM where a signature was', () => {
    const b = run({ 'a.py': 'from cryptography.hazmat.primitives.asymmetric import ed25519\nk = ed25519.Ed25519PrivateKey.generate()\n' });
    const a = run({ 'a.py': 'import oqs\nk = oqs.KeyEncapsulation("ML-KEM-768")\n' });
    const d = diff(b, a);
    expect(d.resolved).toHaveLength(1);
    const v = verify(b, a);
    expect(v.targeted[0].verdict).toBe('resolved');
    expect(v.regressions).toEqual([]);
  });

  it('judges a KEM replacing a signature, or a signature replacing key establishment, as inappropriate', () => {
    const sig = before.findings.find((f) => f.algorithm === 'RSA')!;
    const kx = before.findings.find((f) => f.purpose === 'key-establishment')!;
    const pq = run(JS(`export const a = ml_kem768.encapsulate(p);\nexport const b = ml_dsa65.sign(m, k);`)).findings;
    const kem = pq.find((f) => f.algorithm === 'ML-KEM')!;
    const dsa = pq.find((f) => f.algorithm === 'ML-DSA')!;
    expect(judge(sig, kem).verdict).toBe('inappropriate');
    expect(judge(kx, dsa).verdict).toBe('inappropriate');
    expect(judge(sig, dsa).verdict).toBe('verified');
    expect(judge(kx, kem).verdict).toBe('verified');
  });

  it('only checks the named targets when given', () => {
    const after = run(JS(`export const s = jwt.sign(c, k, { algorithm: 'RS256' });\nexport const h = crypto.createHash('sha256');\nexport const x = crypto.diffieHellman({ privateKey: crypto.generateKeyPairSync('x25519').privateKey, publicKey: p });`));
    const md5 = before.findings.find((f) => f.algorithm === 'MD5')!;
    expect(verify(before, after, [md5.id]).pass).toBe(true);
    expect(verify(before, after).pass).toBe(false);
    expect(verify(before, after, ['PQS-00000000']).targeted[0].reason).toMatch(/Not found/);
  });

  it('matches findings across line moves', () => {
    const moved = run(JS(`// a comment pushes everything down\n\nexport const s = jwt.sign(c, k, { algorithm: 'RS256' });\nexport const h = crypto.createHash('md5');\nexport const x = crypto.diffieHellman({ privateKey: crypto.generateKeyPairSync('x25519').privateKey, publicKey: p });`));
    const d = diff(before, moved);
    expect(d.unchanged).toHaveLength(before.findings.length);
    expect(d.introduced).toEqual([]);
  });
});

describe('loadScan', () => {
  it('rejects files that are not PQCShift scans', () => {
    const dir = tempProject({ 'x.json': '{"bomFormat":"CycloneDX"}', 'y.json': 'not json' });
    expect(() => loadScan(join(dir, 'x.json'))).toThrow(BaselineError);
    expect(() => loadScan(join(dir, 'y.json'))).toThrow(BaselineError);
    const ok = join(dir, 'ok.json');
    writeFileSync(ok, JSON.stringify(run({ 'a.js': '' })));
    expect(loadScan(ok).format).toBe('pqcshift/scan/v1');
  });
});
