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
    expect(byFile('main.go')).toEqual(['MD5:integrity']);
    expect(byFile('src/Session.java')).toEqual(['ECDH:key-establishment']);
    expect(byFile('certs/server.crt')).toEqual(['RSA:authentication']);
    expect(byFile('certs/legacy-sha1.crt')[0]).toBe('ECDSA:authentication');
    expect(r.libraries.map((l) => l.library.name).sort()).toEqual(['cryptography', 'golang.org/x/crypto', 'jsonwebtoken', 'node-forge', 'pyjwt']);
  });

  it('marks test code and reports unsupported languages instead of dropping them', () => {
    expect(r.findings.find((f) => f.location.path === 'tests/tokens.test.ts')!.scope).toBe('test');
    expect(r.coverage.unsupported).toEqual({ rust: 1 });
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
        { path: 'main.go', source: 'package main\nimport "crypto/sha1"\nfunc f() { sha1.Sum(nil) }\n' },
        { path: 'lib.rs', source: 'fn main() {}\n' },
      ],
      { asOf: '2026-12-04' },
    );
    expect(r.findings.map((f) => `${f.algorithm} ${f.purpose} ${f.quantum}/${f.classical}`)).toEqual(['RSA authentication vulnerable/unknown', 'SHA-1 integrity reduced/broken', 'MD5 integrity reduced/broken']);
    expect(r.unsupported).toEqual(['lib.rs']);
    expect(r.findings[1].policy.some((p) => p.rule === 'BASE-BROKEN-HASH')).toBe(true);
  });
});

describe('code scope from the path', () => {
  it('knows the test-file conventions of each language', async () => {
    const { scopeOf } = await import('../src/discovery/scope');
    expect(['a/b_test.go', 'src/test/java/x/A.java', 'src/main/java/x/CipherTest.java', 'x/CipherTests.java', 'x/CipherIT.java', 'x/TestCipher.java', 'app/test_x.py', 'a.spec.ts'].map(scopeOf)).toEqual(Array(8).fill('test'));
    expect(['main.go', 'src/main/java/x/Latest.java', 'x/Contest.java', 'x/Attestation.java', 'app/x.py'].map(scopeOf)).toEqual(Array(5).fill('production'));
    expect(['certbot-compatibility-test/nginx/a.conf', 'ci/certbot_integration_tests/x.conf', 'x/nginx-roundtrip-testdata/nginx.conf'].map(scopeOf)).toEqual(Array(3).fill('test'));
    expect(['ab-testing/app.py', 'src/latest/x.conf'].map(scopeOf)).toEqual(Array(2).fill('production'));
    expect(['tag/internal/tagtest/tagtest.go', 'net/httptest/server.go'].map(scopeOf)).toEqual(['test', 'test']);
    expect(['pkg/attest/attest.go', 'cmd/latest/main.go', 'contest/rules.go', 'src/sometest/Helper.java'].map(scopeOf)).toEqual(Array(4).fill('production'));
  });
});

describe('dependency manifests', () => {
  it('inventories Go modules and Maven artifacts from go.mod, pom.xml and Gradle files', async () => {
    const { detectManifest, isManifest } = await import('../src/detectors/manifest/manifest');
    const names = (path: string, source: string) => detectManifest(path, source).map((a) => `${a.library.ecosystem}:${a.library.name}@${a.library.version ?? 'any'}`);
    expect(['go.mod', 'pom.xml', 'app/build.gradle', 'build.gradle.kts'].every(isManifest)).toBe(true);
    expect(names('go.mod', 'module x\n\ngo 1.24\n\nrequire github.com/golang-jwt/jwt/v5 v5.2.1\nrequire (\n\tgolang.org/x/crypto v0.31.0 // indirect\n\tgithub.com/stretchr/testify v1.9.0\n)\n')).toEqual(['golang:github.com/golang-jwt/jwt@v5.2.1', 'golang:golang.org/x/crypto@v0.31.0']);
    expect(names('pom.xml', '<dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.80</version></dependency><dependency><groupId>com.auth0</groupId><artifactId>java-jwt</artifactId><version>${jwt.version}</version></dependency><dependency><groupId>junit</groupId><artifactId>junit</artifactId></dependency></dependencies>')).toEqual(['maven:org.bouncycastle/bcprov-jdk18on@1.80', 'maven:com.auth0/java-jwt@any']);
    expect(names('build.gradle.kts', 'dependencies {\n  implementation("io.jsonwebtoken:jjwt-api:0.12.6")\n  testImplementation("org.junit.jupiter:junit-jupiter:5.10.0")\n}\n')).toEqual(['maven:io.jsonwebtoken/jjwt-api@0.12.6']);
    const notes = (path: string, source: string) => detectManifest(path, source).map((a) => a.note);
    expect(notes('build.gradle', "dependencies {\n  implementation 'io.jsonwebtoken:jjwt-api:0.12.6'\n  testImplementation 'org.bouncycastle:bcprov-jdk18on:1.80'\n}\n").map((n) => n.endsWith('(testImplementation)'))).toEqual([false, true]);
    expect(notes('pom.xml', '<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><scope>test</scope></dependency>')[0]).toMatch(/\(test scope\)$/);
  });
});
