/**
 * Regenerates examples/ from the fixture project, so the README links to real output:
 *
 *   npm run examples
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../src/core/scan';
import { render } from '../src/export/index';
import { scanText, PLAIN } from '../src/cli/text';
import { BUILTIN_PACKS, DEFAULT_PACKS } from '../src/policy/packs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const out = join(ROOT, 'examples');
mkdirSync(out, { recursive: true });
const r = scan(join(ROOT, 'test/fixtures/project'), { packs: DEFAULT_PACKS.map((id) => BUILTIN_PACKS[id]), now: () => new Date('2026-12-03T12:00:00Z') }).result;
r.durationMs = 0;
writeFileSync(join(out, 'scan.json'), render(r, 'json'));
writeFileSync(join(out, 'cbom.json'), render(r, 'cbom'));
writeFileSync(join(out, 'results.sarif'), render(r, 'sarif'));
writeFileSync(join(out, 'PQC-PLAN.md'), render(r, 'markdown'));
writeFileSync(join(out, 'scan.txt'), scanText(r, PLAIN, { failOn: 'error' }));
process.stdout.write(`Wrote examples/ from ${r.summary.total} findings.\n`);
