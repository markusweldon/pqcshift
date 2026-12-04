import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { renderRules } from '../scripts/rules-doc';
import { HERE } from './helpers';

const ROOT = join(HERE, '..');

describe('generated docs', () => {
  it('docs/RULES.md matches the rule tables (run npm run docs:rules)', () => {
    expect(readFileSync(join(ROOT, 'docs/RULES.md'), 'utf8')).toBe(renderRules());
  });

  it('every SARIF rule is documented under its own anchor', () => {
    const md = readFileSync(join(ROOT, 'docs/RULES.md'), 'utf8');
    for (const id of ['broken-crypto', 'quantum-vulnerable-signature', 'committed-private-key']) expect(md).toContain(`### ${id}`);
  });
});

describe('browser-safe core', () => {
  it('imports no Node built-ins, directly or transitively', async () => {
    const { readFileSync: read } = await import('node:fs');
    const { dirname: dir, resolve: res } = await import('node:path');
    const root = res(HERE, '..', 'src');
    const seen = new Set<string>();
    const bad: string[] = [];
    const visit = (file: string) => {
      if (seen.has(file)) return;
      seen.add(file);
      const src = read(file, 'utf8');
      for (const m of src.matchAll(/(?:^|\n)\s*(?:import|export)\b[^'"]*?from\s+['"]([^'"]+)['"]/g)) {
        const spec = m[1];
        if (spec.startsWith('node:') || ['fs', 'path', 'crypto', 'os', 'child_process'].includes(spec)) bad.push(`${file.slice(root.length + 1)} imports ${spec}`);
        else if (spec.startsWith('.')) visit(res(dir(file), spec.endsWith('.ts') ? spec : `${spec}.ts`));
      }
    };
    for (const entry of ['detectors/code.ts', 'core/findings.ts', 'core/check.ts', 'core/snippet.ts', 'export/index.ts']) visit(res(root, entry));
    expect(bad).toEqual([]);
    expect(seen.size).toBeGreaterThan(10);
  });
});
