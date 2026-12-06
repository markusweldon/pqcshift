/**
 * Annotated fixtures: every line that must produce a finding says so in a trailing comment,
 *   // pqs: <algorithm|?> <purpose> [param=value ...] [; <next finding on the same line>]
 * and every other line must produce none. So each fixture is both a positive and a negative test.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { detect, languageOf } from '../src/detectors/index';
import type { Observation } from '../src/core/model';
import { FIXTURES } from './helpers';

const DIR = join(FIXTURES, 'detect');

interface Expectation {
  algorithm?: string;
  purpose: string;
  params: Record<string, string>;
  text: string;
}

function expectations(source: string): Map<number, Expectation[]> {
  const out = new Map<number, Expectation[]>();
  source.split('\n').forEach((line, i) => {
    const m = /(?:\/\/|#)\s*pqs:\s*(.+)$/.exec(line);
    if (!m) return;
    out.set(
      i + 1,
      m[1].split(';').map((item) => {
        const [algorithm, purpose, ...kv] = item.trim().split(/\s+/);
        return { algorithm: algorithm === '?' ? undefined : algorithm, purpose, params: Object.fromEntries(kv.map((x) => x.split('='))), text: item.trim() };
      }),
    );
  });
  return out;
}

const matches = (o: Observation, e: Expectation) =>
  o.algorithm === e.algorithm && o.purpose === e.purpose && Object.entries(e.params).every(([k, v]) => String((o.params as Record<string, unknown>)[k]) === v);

describe.each(readdirSync(DIR))('%s', (file) => {
  const source = readFileSync(join(DIR, file), 'utf8');
  const out = detect({ path: file, source }, languageOf(file)!);
  const want = expectations(source);

  it('parses', () => expect(out.parseError).toBeUndefined());

  it('finds every annotated usage with the right algorithm, purpose and parameters', () => {
    const problems: string[] = [];
    for (const [line, es] of want) {
      const found = out.observations.filter((o) => o.location.line === line);
      const unused = [...found];
      for (const e of es) {
        const i = unused.findIndex((o) => matches(o, e));
        if (i < 0) problems.push(`line ${line}: expected ${e.text}; found ${found.map((o) => `${o.algorithm ?? '?'} ${o.purpose} ${JSON.stringify(o.params)}`).join(' | ') || 'nothing'}`);
        else unused.splice(i, 1);
      }
      for (const o of unused) problems.push(`line ${line}: unexpected extra ${o.ruleId} ${o.algorithm ?? '?'} ${o.purpose}`);
    }
    expect(problems).toEqual([]);
  });

  it('reports nothing on unannotated lines', () => {
    const extra = out.observations.filter((o) => !want.has(o.location.line)).map((o) => `line ${o.location.line}: ${o.ruleId} ${o.snippet}`);
    expect(extra).toEqual([]);
  });

  it('captures snippets without key material and with repository-relative paths', () => {
    for (const o of out.observations) {
      expect(o.location.path).toBe(file);
      expect(o.snippet.length).toBeLessThanOrEqual(160);
      expect(o.snippet).not.toMatch(/PRIVATE KEY/);
    }
  });
});

describe('front-end resolution', () => {
  const js = (source: string, path = 'x.ts') => detect({ path, source }, 'typescript').observations;

  it('follows aliases, concatenation, spreads and template literals', () => {
    const o = js(`import * as c from 'crypto';
const base = { modulusLength: 1024 };
const opts = { ...base, modulusLength: 4096 };
const kind = 'r' + 'sa';
c.generateKeyPairSync(kind, opts);
const bits = 128;
c.createCipheriv(\`aes-\${bits}-cbc\`, k, iv);`);
    expect(o.map((x) => [x.algorithm, x.params.keySize])).toEqual([['RSA', 4096], ['AES', 128]]);
  });

  it('does not report shadowed or locally defined names', () => {
    expect(js(`function f(createHash: (s: string) => void) { createHash('md5'); }\nconst crypto = { createHash: (s: string) => s }; crypto.createHash('md5');`)).toEqual([]);
  });

  it('reports values it cannot resolve as unresolved, never guessed', () => {
    const [o] = js(`import { createHash } from 'node:crypto'; export const h = (alg: string) => createHash(alg);`);
    expect(o.algorithm).toBeUndefined();
    expect(o.resolution).toBe('unresolved');
  });

  it('marks code inside describe/it blocks', () => {
    const [o] = js(`import { createHash } from 'crypto'; describe('x', () => { it('y', () => createHash('sha1')); });`, 'src/a.ts');
    expect(o.notes).toContain('Inside a test block.');
  });

  it('treats a Python name assigned twice as unknown', () => {
    const o = detect({ path: 'a.py', source: `import hashlib\nalg = "md5"\nalg = "sha256"\nhashlib.new(alg)\n` }, 'python').observations;
    expect(o).toHaveLength(1);
    expect(o[0].algorithm).toBeUndefined();
  });

  it('treats a Java field assigned after its declaration as unknown', () => {
    const o = detect({ path: 'A.java', source: `import java.security.MessageDigest;\nclass A { String alg = "MD5"; void f() { alg = "SHA-256"; MessageDigest.getInstance(alg); } }\n` }, 'java').observations;
    expect(o).toHaveLength(1);
    expect(o[0].algorithm).toBeUndefined();
  });

  it('does not resolve a Java class that was never imported', () => {
    expect(detect({ path: 'A.java', source: `class A { void f() { MessageDigest.getInstance("MD5"); } }\n` }, 'java').observations).toEqual([]);
  });

  it('follows Go aliases and drops the module major version', () => {
    const o = detect({ path: 'a.go', source: `package a\nimport (\n  h "crypto/md5"\n  j "github.com/golang-jwt/jwt/v4"\n)\nfunc f() { h.Sum(nil); j.New(j.SigningMethodES256) }\n` }, 'go').observations;
    expect(o.map((x) => [x.algorithm, x.api])).toEqual([['MD5', 'crypto/md5.Sum'], ['ECDSA', 'github.com/golang-jwt/jwt.New']]);
  });

  it('does not report a Go local that shadows an import', () => {
    expect(detect({ path: 'a.go', source: `package a\nimport "crypto/md5"\nfunc f(md5 hasher) { md5.Sum(nil) }\n` }, 'go').observations).toEqual([]);
  });

  it('survives syntax errors', () => {
    expect(() => detect({ path: 'A.java', source: 'class { void (( Cipher.getInstance(' }, 'java')).not.toThrow();
    expect(() => detect({ path: 'a.go', source: 'func ( { rsa.GenerateKey(' }, 'go')).not.toThrow();
    expect(detect({ path: 'a.ts', source: 'const = = (' }, 'typescript').parseError).toBeTruthy();
    expect(() => detect({ path: 'a.py', source: 'def (:\n  hashlib.md5(' }, 'python')).not.toThrow();
  });
});

describe('hybrid key exchange', () => {
  it('notes classical key agreement next to ML-KEM, without changing the finding', () => {
    const src = `from cryptography.hazmat.primitives.asymmetric import mlkem, x25519\nk = x25519.X25519PrivateKey.generate()\nm = mlkem.MLKEM768PrivateKey.generate()\n`;
    const [x, m] = detect({ path: 'kex.py', source: src }, 'python').observations;
    expect(x.algorithm).toBe('X25519');
    expect(x.notes.join(' ')).toMatch(/classical half of a hybrid/);
    expect(m.notes.join(' ')).not.toMatch(/hybrid/);
    const alone = detect({ path: 'kex.py', source: src.split('\n').slice(0, 2).join('\n') }, 'python').observations;
    expect(alone[0].notes.join(' ')).not.toMatch(/hybrid/);
  });
});

describe('web server configuration files', () => {
  it('recognizes nginx and Apache files by name and directory', async () => {
    const { isWebServerConfig } = await import('../src/detectors/webserver/webserver');
    expect(['etc/nginx/nginx.conf', 'deploy/site.conf', 'etc/nginx/sites-enabled/example.com', 'etc/apache2/sites-available/default-ssl', 'templates/nginx.conf.j2', 'httpd/conf.d/ssl.conf'].every(isWebServerConfig)).toBe(true);
    expect(['src/app.py', 'etc/ssh/sshd_config', 'README.md', 'nginx/readme.txt'].some(isWebServerConfig)).toBe(false);
  });
});
