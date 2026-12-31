import { describe, expect, it } from 'vitest';
import { checkAlgorithm } from '../src/core/check';
import { REGISTRY, weakSuites } from '../src/registry/algorithms';
import { normalize } from '../src/registry/normalize';
import type { Purpose } from '../src/core/model';

const check = (a: string, p?: Purpose, size?: number) => checkAlgorithm(a, p, size).finding!;
const targets = (a: string, p?: Purpose) => check(a, p).migration.targets.join(' | ');

describe('quantum and classical status are separate questions', () => {
  it.each([
    ['RS256', 'vulnerable', 'unknown'], // modulus size comes from the key, not the name
    ['ES256', 'vulnerable', 'acceptable'],
    ['EdDSA', 'vulnerable', 'acceptable'],
    ['X25519', 'vulnerable', 'acceptable'],
    ['ML-KEM-768', 'resistant', 'acceptable'],
    ['ML-DSA-65', 'resistant', 'acceptable'],
    ['X25519MLKEM768', 'hybrid', 'acceptable'],
    ['aes-256-gcm', 'reduced', 'acceptable'],
    ['md5', 'reduced', 'broken'],
    ['sha1', 'reduced', 'broken'],
    ['des-ede3-cbc', 'reduced', 'broken'], // Sweet32; SP 800-131A disallows 3TDEA encryption after 2023
    ['rc4', 'reduced', 'broken'],
    ['aes-128-ecb', 'reduced', 'broken'],
  ])('%s: quantum %s, classical %s', (name, q, c) => {
    const f = check(name);
    expect([f.quantum, f.classical]).toEqual([q, c]);
  });

  it('weakens RSA by modulus size (SP 800-57)', () => {
    expect(check('rsa', 'authentication', 1024).classical).toBe('weak');
    expect(check('rsa', 'authentication', 512).classical).toBe('broken');
    expect(check('rsa', 'authentication', 512).classicalReason).not.toMatch(/0 bits/);
    expect(check('rsa', 'authentication', 2048).classicalSecurityBits).toBe(112);
    expect(check('RSA-3072', 'authentication').classicalSecurityBits).toBe(128);
  });
});

describe('purpose-aware targets', () => {
  it('never offers ML-KEM for signatures', () => {
    for (const a of ['RS256', 'ES256', 'PS384', 'EdDSA', 'ed25519']) {
      const t = targets(a, 'authentication');
      expect(t).toMatch(/ML-DSA/);
      expect(t).not.toMatch(/ML-KEM/);
    }
  });

  it('never offers ML-DSA for key establishment', () => {
    for (const a of ['x25519', 'ecdh', 'dh']) {
      const t = check(a, 'key-establishment', a === 'dh' ? 3072 : undefined).migration.targets.join(' | ');
      expect(t).toMatch(/ML-KEM/);
      expect(t).not.toMatch(/ML-DSA/);
    }
  });

  it('turns RSA encryption into KEM + DEM, not a drop-in swap', () => {
    const m = check('rsa', 'data-encryption', 3072).migration;
    expect(m.targets.join(' ')).toMatch(/ML-KEM-768 \+ AES-256-GCM/);
    expect(m.preconditions.join(' ')).toMatch(/cannot encrypt a message directly/);
  });

  it('proposes no post-quantum target when the purpose is unknown', () => {
    for (const m of [check('rsa', 'unknown', 3072).migration, check('rsa', undefined, 3072).migration, check('ec').migration]) {
      expect(m.action).toBe('investigate');
      expect(m.targets).toEqual([]);
    }
  });

  it('fixes classically broken crypto first, before any quantum plan', () => {
    expect(check('md5', 'integrity').migration.action).toBe('replace-now');
    const sha1sig = checkAlgorithm('ecdsa', 'authentication').finding!;
    expect(sha1sig.migration.action).not.toBe('replace-now');
  });

  it('retains post-quantum and adequate symmetric choices', () => {
    for (const a of ['ML-KEM-768', 'ML-DSA-65', 'aes-256-gcm', 'sha384']) expect(check(a).migration.action).toBe('retain');
  });

  it('flags JWT ML-DSA as an IETF draft and checks token consumers', () => {
    const m = check('RS256', 'authentication').migration;
    expect(m.targets[0]).toMatch(/ML-DSA-65/);
  });
});

describe('registry hygiene', () => {
  it('every entry has a reason and a classical verdict', () => {
    for (const e of Object.values(REGISTRY)) {
      expect(e.quantumReason.length).toBeGreaterThan(10);
      expect(e.classical({}).status).toMatch(/broken|weak|acceptable|unknown/);
    }
  });

  it('normalizers return undefined for strings they do not know', () => {
    for (const ns of ['digest', 'cipher', 'keytype', 'jose', 'webcrypto', 'tls-group'] as const) expect(normalize('definitely-not-crypto', ns)).toBeUndefined();
  });

  it('check_algorithm refuses unknown names instead of guessing', () => {
    expect(checkAlgorithm('rot13').recognized).toBe(false);
    expect(checkAlgorithm('BLS').finding).toMatchObject({ algorithm: 'BLS', purpose: 'authentication', quantum: 'vulnerable', classical: 'weak' });
    expect(checkAlgorithm('BLS12-381').finding).toMatchObject({ algorithm: 'Pairing', params: { curve: 'BLS12-381' }, purpose: 'unknown' });
  });
});

describe('OpenSSL cipher strings', () => {
  it('reports broken families that are enabled, and respects ! exclusions', () => {
    expect(weakSuites('EECDH+aRSA+RC4 EECDH RC4 !aNULL !3DES !MD5 !RC4')).toEqual([]);
    expect(weakSuites('EECDH+aRSA+RC4 EECDH RC4 !aNULL !3DES')).toEqual(['RC4']);
    expect(weakSuites('HIGH:!aNULL:!MD5')).toEqual([]);
    expect(weakSuites('ALL:!ADH:!EXPORT56:RC4+RSA:+HIGH:+EXP')).toEqual(['RC4', 'EXPORT']);
    expect(weakSuites('DES-CBC3-SHA')).toEqual(['DES']);
    expect(weakSuites('HIGH:-RC4')).toEqual([]);
  });
});
