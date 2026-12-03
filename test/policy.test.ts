import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/scan';
import { BUILTIN_PACKS, CNSA_2_0, NIST_IR_8547 } from '../src/policy/packs';
import { loadConfig, loadPacks, ConfigError } from '../src/policy/config';
import { worst } from '../src/policy/engine';
import { PolicyPackSchema } from '../src/policy/types';
import { tempProject } from './helpers';

const SRC = { 'src/a.ts': `import jwt from 'jsonwebtoken';\nimport { createHash, createCipheriv } from 'crypto';\nexport const t = jwt.sign({}, k, { algorithm: 'RS256' });\nexport const h = createHash('sha1');\nexport const c = createCipheriv('aes-128-gcm', k, iv);\n`, 'test/a.test.ts': `import { createHash } from 'crypto';\ncreateHash('md5');\n` };
const levels = (asOf: string, packs = [BUILTIN_PACKS['pqshift-baseline'], NIST_IR_8547]) => {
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
    const packs = [BUILTIN_PACKS['pqshift-baseline'], NIST_IR_8547];
    const live = scan(dir, { packs, asOf: '2027-01-01', suppressions: [{ algorithm: 'SHA-1', reason: 'legacy checksum', expires: '2027-06-30' }] });
    expect(live.result.findings.find((f) => f.algorithm === 'SHA-1')!.suppressed?.reason).toBe('legacy checksum');
    expect(live.result.summary.suppressed).toBe(1);
    const late = scan(dir, { packs, asOf: '2027-07-01', suppressions: [{ algorithm: 'SHA-1', reason: 'legacy checksum', expires: '2027-06-30' }] });
    expect(late.result.findings.find((f) => f.algorithm === 'SHA-1')!.suppressed).toBeUndefined();
    expect(late.expiredSuppressions).toHaveLength(1);
  });
});

describe('packs and config', () => {
  it('built-in packs validate against the pack schema and cite a source', () => {
    for (const p of Object.values(BUILTIN_PACKS)) {
      expect(PolicyPackSchema.safeParse(p).success).toBe(true);
      expect(p.source.url).toMatch(/^https:\/\//);
    }
    expect(CNSA_2_0.source.verification).toBe('secondary');
  });

  it('rejects unknown config keys and suppressions without a reason', () => {
    const dir = tempProject({ 'pqshift.yaml': 'polices: [x]\n', 'b.yaml': 'suppressions:\n  - id: PQS-1\n' });
    expect(() => loadConfig(`${dir}/pqshift.yaml`)).toThrow(ConfigError);
    expect(() => loadConfig(`${dir}/b.yaml`)).toThrow(/reason/);
  });

  it('loads custom packs from YAML and rejects unknown pack ids', () => {
    const dir = tempProject({ 'p.yaml': 'id: acme\nversion: "1"\ntitle: Acme\ndescription: d\nscope: s\nsource: { title: internal, url: "https://example.com", verification: none, retrieved: "2026-12-01" }\nrules:\n  - { id: NO-RSA, title: No RSA, match: { algorithm: [RSA] }, level: error, message: m }\n' });
    expect(loadPacks(['pqshift-baseline'], ['p.yaml'], dir).map((p) => p.id)).toEqual(['pqshift-baseline', 'acme']);
    expect(() => loadPacks(['nope'], [], dir)).toThrow(/Unknown policy pack/);
  });
});
