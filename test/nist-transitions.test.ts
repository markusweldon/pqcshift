import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { CryptoParams, Finding } from '../src/core/model';
import { scan } from '../src/core/scan';
import { BUILTIN_PACKS, DEFAULT_PACKS, NIST_TRANSITIONS } from '../src/policy/packs';
import { evaluate, worst } from '../src/policy/engine';
import { REGISTRY } from '../src/registry/algorithms';
import { FIXTURES, tempProject } from './helpers';

/** NIST's own data file (crypto-status.json), reduced to the algorithms this pack covers. */
interface Phase { status: 'acceptable' | 'deprecated' | 'disallowed' | 'legacy-use'; from?: string; until?: string }
interface Row { id: string; uses: string[]; parameters?: { curve?: string[]; modulus_bits?: { gte?: number; lt?: number }; p_bits?: { gte?: number; lt?: number }; domain_parameters?: string[] }; timeline: Phase[] }
const nist = JSON.parse(readFileSync(join(FIXTURES, 'nist-crypto-status.json'), 'utf8')) as { records: Row[] };

const ALGORITHM: Record<string, string> = { ecdsa: 'ECDSA', ecdh: 'ECDH', 'rsassa-pkcs1-v1_5': 'RSA', 'rsassa-pss': 'RSA', 'rsa-oaep': 'RSA', ffdh: 'DH', dsa: 'DSA', 'sha-1': 'SHA-1', 'sha-224': 'SHA-224' };
/** Curves the engine resolves; the binary curves are not detected. */
const CURVES = ['P-192', 'P-224', 'P-256', 'P-384', 'P-521'];
const statusOn = (t: Phase[], day: string) => t.find((p) => (!p.from || day >= p.from) && (!p.until || day <= p.until))!.status;

function finding(algorithm: string, params: CryptoParams, operation: string): Finding {
  const e = REGISTRY.get(algorithm)!;
  return { algorithm, params, operation, quantum: e.quantum, classical: e.classical(params).status, primitive: e.primitive, purpose: 'authentication', scope: 'production', ruleId: 'x' } as unknown as Finding;
}

function* cases() {
  for (const r of nist.records) {
    const p = r.parameters ?? {};
    if (p.domain_parameters?.includes('FIPS 186-type')) continue; // not visible in source; documented as not checked
    const reads = r.uses.every((u) => u === 'verify' || u === 'ke-recompute');
    if (r.id === 'eddsa') {
      yield { r, algorithm: p.curve![0] === 'edwards25519' ? 'Ed25519' : 'Ed448', params: {}, reads };
      continue;
    }
    const algorithm = ALGORITHM[r.id];
    if (!algorithm) continue;
    if (algorithm.startsWith('SHA') && !r.uses.includes('apply')) continue; // a digest call does not say it is for reading
    const bits = p.modulus_bits ?? p.p_bits;
    if (p.curve) for (const curve of p.curve.filter((c) => CURVES.includes(c))) yield { r, algorithm, params: { curve }, reads };
    else yield { r, algorithm, params: bits ? { keySize: bits.gte ?? bits.lt! - 1 } : {}, reads };
  }
}

describe('nist-transitions follows the data NIST publishes', () => {
  const all = [...cases()];
  const days = ['2026-12-31', '2027-12-31', '2028-01-01', '2028-12-31', '2029-01-01', '2030-12-31', '2031-01-01', '2032-12-31', '2033-01-01'];

  it('covers signatures, key establishment and hashes', () => {
    expect(all.length).toBeGreaterThan(30);
  });

  it('is an error exactly when NIST says disallowed, and a warning otherwise', () => {
    const wrong: string[] = [];
    for (const { r, algorithm, params, reads } of all) {
      for (const day of days) {
        const status = statusOn(r.timeline, day);
        const want = status === 'disallowed' ? 'error' : 'warning';
        const got = worst(evaluate(finding(algorithm, params, reads ? 'verify' : 'sign'), [NIST_TRANSITIONS], day, 'note'));
        if (got !== want) wrong.push(`${algorithm} ${JSON.stringify(params)} ${r.uses} on ${day}: NIST ${status}, pack ${got}`);
      }
    }
    expect(wrong).toEqual([]);
  });

  it('never passes a quantum-vulnerable algorithm, whatever is unresolved', () => {
    for (const e of REGISTRY.values()) {
      if (e.quantum !== 'vulnerable') continue;
      expect([e.id, worst(evaluate(finding(e.id, {}, 'sign'), [NIST_TRANSITIONS], '2026-12-31', 'note'))]).not.toEqual([e.id, 'pass']);
      expect([e.id, worst(evaluate(finding(e.id, {}, 'sign'), [NIST_TRANSITIONS], '2033-01-01', 'note'))]).toEqual([e.id, 'error']);
    }
  });

  it('leaves hybrids and post-quantum algorithms alone', () => {
    for (const id of ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'ML-KEM', 'ML-DSA', 'SLH-DSA']) {
      expect(evaluate(finding(id, {}, 'sign'), [NIST_TRANSITIONS], '2040-01-01', 'note')).toEqual([]);
    }
  });
});

describe('nist-transitions on real code', () => {
  const run = (asOf: string) => {
    const dir = tempProject({ 'a.ts': "import jwt from 'jsonwebtoken';\nexport const s = jwt.sign({}, k, { algorithm: 'ES256' });\nexport const v = jwt.verify(t, k, { algorithms: ['ES256'] });\nexport const r = jwt.sign({}, k, { algorithm: 'RS256' });\nexport const p = jwt.sign({}, k, { algorithm: 'ES384' });\n" });
    const r = scan(dir, { packs: DEFAULT_PACKS.map((id) => BUILTIN_PACKS[id]), asOf }).result;
    return Object.fromEntries(r.findings.map((f) => [f.location.line, worst(f.policy)]));
  };
  it('fails P-256 signing from 2028 while verifying stays a warning', () => {
    expect(run('2027-12-31')).toEqual({ 2: 'warning', 3: 'warning', 4: 'warning', 5: 'warning' });
    expect(run('2028-01-01')).toEqual({ 2: 'error', 3: 'warning', 4: 'warning', 5: 'warning' });
    expect(run('2033-01-01')).toEqual({ 2: 'error', 3: 'warning', 4: 'error', 5: 'error' });
  });

  it('fails pairing-based cryptography now, verifying included, and names no target without a purpose', () => {
    const dir = tempProject({ 'a.py': 'from py_ecc.bls import G2ProofOfPossession as bls\nfrom py_ecc.bn128 import pairing\nbls.Sign(sk, m)\nbls.Verify(pk, m, s)\npairing(p, q)\n' });
    const r = scan(dir, { packs: DEFAULT_PACKS.map((id) => BUILTIN_PACKS[id]), asOf: '2026-12-31' }).result;
    expect(r.findings.map((f) => [f.algorithm, f.params.curve, f.classical, worst(f.policy), f.migration.action])).toEqual([
      ['BLS', 'BLS12-381', 'weak', 'error', 'replace-now'], ['BLS', 'BLS12-381', 'weak', 'error', 'replace-now'], ['Pairing', 'BN254', 'weak', 'error', 'replace-now'],
    ]);
    expect(r.findings[0].migration.targets.join(' ')).toContain('ML-DSA');
    expect(r.findings[2].migration.targets).toEqual([]);
  });

  it('never suggests a deprecated curve as a fix', () => {
    const dir = tempProject({ 'a.py': 'from cryptography.hazmat.primitives.asymmetric import dsa, ec\ndsa.generate_private_key(key_size=2048)\nec.generate_private_key(ec.SECP192R1())\n' });
    const r = scan(dir, { packs: [NIST_TRANSITIONS], asOf: '2026-12-31' }).result;
    expect(r.findings).toHaveLength(2);
    for (const f of r.findings) expect(f.migration.targets.join(' ')).not.toMatch(/P-256|Ed25519/);
  });
});
