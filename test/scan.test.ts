import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/scan';
import { BUILTIN_PACKS } from '../src/policy/packs';
import { detectPem } from '../src/detectors/pem/pem';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { NOW, PROJECT, tempProject } from './helpers';

const packs = Object.values(BUILTIN_PACKS).slice(0, 2);

describe('scanning the fixture project', () => {
  const { result: r } = scan(PROJECT, { packs, now: NOW });

  it('finds code, certificates and dependencies across languages', () => {
    const byFile = (p: string) => r.findings.filter((f) => f.location.path === p).map((f) => `${f.algorithm}:${f.purpose}`);
    expect(byFile('src/tokens.ts')).toEqual(['RSA:unknown', 'RSA:authentication', 'RSA:authentication', 'MD5:integrity']);
    expect(byFile('src/vault.py')).toEqual(['X25519:key-establishment', 'X25519:key-establishment', 'AES:data-encryption']);
    expect(byFile('certs/server.crt')).toEqual(['RSA:authentication']);
    expect(byFile('certs/legacy-sha1.crt')[0]).toBe('ECDSA:authentication');
    expect(r.libraries.map((l) => l.library.name).sort()).toEqual(['cryptography', 'jsonwebtoken', 'node-forge', 'pyjwt']);
  });

  it('marks test code and reports unsupported languages instead of dropping them', () => {
    expect(r.findings.find((f) => f.location.path === 'tests/tokens.test.ts')!.scope).toBe('test');
    expect(r.coverage.unsupported).toEqual({ go: 1 });
  });

  it('never records an absolute path', () => {
    const json = JSON.stringify(r);
    expect(json).not.toContain(PROJECT);
    expect(r.target).toBe('project');
  });

  it('is deterministic apart from timing', () => {
    const again = scan(PROJECT, { packs, now: NOW }).result;
    expect({ ...again, durationMs: 0 }).toEqual({ ...r, durationMs: 0 });
  });

  it('flags a SHA-1 certificate signature as weak today', () => {
    const f = r.findings.find((x) => x.location.path === 'certs/legacy-sha1.crt')!;
    expect([f.classical, f.params.hash, f.params.curve]).toEqual(['weak', 'SHA-1', 'P-384']);
  });
});

describe('PEM', () => {
  it('reports a committed private key without copying it', () => {
    const pem = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const [o] = detectPem('keys/dev.pem', pem);
    expect([o.ruleId, o.algorithm, o.params.curve]).toEqual(['pem.private-key', 'EC', 'P-256']);
    expect(JSON.stringify(o)).not.toContain(pem.split('\n')[1]);
    const r = scan(tempProject({ 'keys/dev.pem': pem }), { packs, now: NOW }).result;
    expect(r.summary.byPolicyLevel.error).toBe(1);
  });

  it('reads certificate signature algorithms', () => {
    const [o] = detectPem('a.crt', readFileSync(join(PROJECT, 'certs/server.crt'), 'utf8'));
    expect([o.algorithm, o.params.keySize, o.params.hash]).toEqual(['RSA', 2048, 'SHA-256']);
  });
});

describe('discovery', () => {
  it('skips node_modules, gitignored files and oversized files', () => {
    const big = `import { createHash } from 'crypto';\ncreateHash('md5');\n${'//'.repeat(600_000)}`;
    const dir = tempProject({ '.gitignore': 'secret/\n', 'node_modules/x/a.js': `require('crypto').createHash('md5')`, 'secret/a.js': `require('crypto').createHash('md5')`, 'big.js': big, 'ok.js': `require('crypto').createHash('md5')` });
    const r = scan(dir, { packs, now: NOW }).result;
    expect(r.findings.map((f) => f.location.path)).toEqual(['ok.js']);
    expect(r.coverage.skipped.map((s) => s.path)).toContain('big.js');
  });
});

describe('OpenSSH keys', () => {
  it('reads the key type from the public section only', async () => {
    const { opensshInfo } = await import('../src/detectors/pem/pem');
    const str = (b: Buffer) => Buffer.concat([Buffer.from([0, 0, 0, b.length].map((x, i) => (i < 3 ? 0 : x))), b]);
    const u32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
    const pub = (type: string, ...rest: Buffer[]) => Buffer.concat([str(Buffer.from(type)), ...rest.map(str)]);
    const key = (p: Buffer) => Buffer.concat([Buffer.from('openssh-key-v1\0'), str(Buffer.from('none')), str(Buffer.from('none')), str(Buffer.alloc(0)), u32(1), str(p), str(Buffer.from('PRIVATE-SECTION'))]);
    expect(opensshInfo(key(pub('ssh-ed25519', Buffer.alloc(32))))).toEqual({ alg: 'Ed25519', curve: undefined, bits: undefined });
    expect(opensshInfo(key(pub('ssh-rsa', Buffer.from([1, 0, 1]), Buffer.concat([Buffer.from([0]), Buffer.alloc(128, 0xff)]))))).toEqual({ alg: 'RSA', curve: undefined, bits: 1024 });
    expect(opensshInfo(key(pub('ecdsa-sha2-nistp384', Buffer.from('nistp384'))))).toMatchObject({ alg: 'ECDSA', curve: 'P-384' });
    expect(opensshInfo(Buffer.from('garbage'))).toEqual({});
    expect(opensshInfo(Buffer.from('openssh-key-v1\0\0\0\xff\xff'))).toEqual({});
  });
});

describe('in-memory scan (browser demo)', () => {
  it('finds, classifies and evaluates code without the file system', async () => {
    const { scanSnippets } = await import('../src/core/snippet');
    const r = scanSnippets(
      [
        { path: 'auth.ts', source: "import jwt from 'jsonwebtoken';\nexport const t = jwt.sign({ sub: 1 }, key, { algorithm: 'RS256' });\n" },
        { path: 'vault.py', source: 'import hashlib\nh = hashlib.md5(data).hexdigest()\n' },
        { path: 'main.go', source: 'package main\n' },
      ],
      { asOf: '2026-12-04' },
    );
    expect(r.findings.map((f) => `${f.algorithm} ${f.purpose} ${f.quantum}/${f.classical}`)).toEqual(['RSA authentication vulnerable/unknown', 'MD5 integrity reduced/broken']);
    expect(r.unsupported).toEqual(['main.go']);
    expect(r.findings[1].policy.some((p) => p.rule === 'BASE-BROKEN-HASH')).toBe(true);
  });
});
