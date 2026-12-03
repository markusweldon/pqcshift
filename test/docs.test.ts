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
