import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/program';
import { VERSION } from '../src/core/version';
import { PROJECT, memoryIo, tempProject } from './helpers';

const cli = async (cwd: string, ...argv: string[]) => {
  const io = memoryIo(cwd);
  const code = await runCli(argv, io);
  return { code, out: io.stdout(), err: io.stderr() };
};

const BAD = { 'src/a.ts': `import { createCipheriv } from 'crypto';\nexport const c = createCipheriv('des-cbc', k, iv);\n` };

describe('pqshift', () => {
  it('prints its version, matching package.json', async () => {
    const pkg = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf8'));
    expect(VERSION).toBe(pkg.version);
    expect((await cli(PROJECT, '--version')).out.trim()).toBe(VERSION);
  });

  it('scan: text report, exit 0 when nothing reaches the threshold', async () => {
    const r = await cli(PROJECT, 'scan');
    expect(r.code).toBe(0);
    expect(r.out).toContain('MIGRATE TO POST-QUANTUM');
    expect(r.out).toContain('Not analyzed  go 1');
    expect(r.out).not.toMatch(/\x1b\[/);
  });

  it('scan: exit 1 on a policy failure, exit 0 with --fail-on none', async () => {
    const dir = tempProject(BAD);
    const r = await cli(dir, 'scan');
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/1 finding at error level/);
    expect((await cli(dir, 'scan', '--fail-on', 'none')).code).toBe(0);
    expect((await cli(PROJECT, 'scan', '--fail-on', 'warning')).code).toBe(1);
  });

  it('scan: --as-of previews future deprecation', async () => {
    expect((await cli(PROJECT, 'scan', '--as-of', '2036-01-01')).code).toBe(1);
  });

  it('exit 2 on usage and configuration errors', async () => {
    expect((await cli(PROJECT, 'scan', 'nope')).code).toBe(2);
    expect((await cli(PROJECT, 'scan', '--policy', 'nope')).code).toBe(2);
    expect((await cli(PROJECT, 'scan', '--as-of', 'tomorrow')).code).toBe(2);
    expect((await cli(PROJECT, 'frobnicate')).code).toBe(2);
    const bad = tempProject({ 'pqshift.yaml': 'failOn: sometimes\n' });
    const r = await cli(bad, 'scan');
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/failOn/);
  });

  it('export: every format, to a file', async () => {
    const dir = tempProject(BAD);
    for (const f of ['json', 'cbom', 'sarif', 'markdown']) {
      const r = await cli(dir, 'export', '-f', f, '-o', `out/report.${f}`);
      expect(r.code).toBe(0);
      expect(existsSync(join(dir, 'out', `report.${f}`))).toBe(true);
    }
    expect(JSON.parse(readFileSync(join(dir, 'out/report.cbom'), 'utf8')).specVersion).toBe('1.7');
  });

  it('explain: by id, from a fresh scan or a saved one', async () => {
    const dir = tempProject(BAD);
    const json = JSON.parse((await cli(dir, 'scan', '-f', 'json')).out);
    const id = json.findings[0].id;
    const r = await cli(dir, 'explain', id);
    expect(r.code).toBe(0);
    expect(r.out).toContain('REPLACE-NOW');
    expect(r.out).toContain('AES-256-GCM');
    await cli(dir, 'baseline', 'create');
    expect((await cli(dir, 'explain', id.toLowerCase(), '.pqshift/baseline.json')).code).toBe(0);
    expect((await cli(dir, 'explain', 'PQS-ffffffff')).code).toBe(2);
  });

  it('baseline, change, verify', async () => {
    const dir = tempProject(BAD);
    expect((await cli(dir, 'baseline', 'create')).code).toBe(0);
    let v = await cli(dir, 'verify', '--baseline', '.pqshift/baseline.json');
    expect(v.code).toBe(1);
    expect(v.out).toContain('NOT VERIFIED');
    const { writeFileSync } = await import('node:fs');
    writeFileSync(join(dir, 'src/a.ts'), `import { createCipheriv } from 'crypto';\nexport const c = createCipheriv('aes-256-gcm', k, iv);\n`);
    v = await cli(dir, 'verify', '--baseline', '.pqshift/baseline.json');
    expect(v.out).toContain('VERIFIED');
    expect(v.code).toBe(0);
    const d = await cli(dir, 'diff', '.pqshift/baseline.json', '--json');
    expect(JSON.parse(d.out).changed).toHaveLength(1);
  });

  it('policy list, show and check', async () => {
    expect((await cli(PROJECT, 'policy', 'list')).out).toContain('nist-ir-8547 (default)');
    expect((await cli(PROJECT, 'policy', 'show', 'cnsa-2.0')).out).toContain('secondary');
    expect((await cli(tempProject(BAD), 'policy', 'check')).code).toBe(1);
  });

  it('init writes a config that loads, and refuses to overwrite', async () => {
    const dir = tempProject({});
    expect((await cli(dir, 'init')).code).toBe(0);
    expect((await cli(dir, 'scan')).code).toBe(0);
    expect((await cli(dir, 'init')).code).toBe(2);
  });

  it('inventory lists algorithms and dependencies', async () => {
    const r = await cli(PROJECT, 'inventory', '--json');
    const j = JSON.parse(r.out);
    expect(j.algorithms.length).toBeGreaterThan(5);
    expect(j.libraries.length).toBe(4);
  });
});
