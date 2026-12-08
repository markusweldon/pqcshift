/**
 * Detection quality and speed, reproducibly:
 *
 *   npm run bench
 *
 * 1. Precision and recall over the annotated corpus in test/fixtures/detect: every expected finding
 *    is written next to the line that should produce it. This corpus was written by the PQCShift
 *    authors, so it measures regressions, not independent accuracy.
 * 2. Throughput on a synthetic tree of realistic files.
 *
 * Writes benchmarks/RESULTS.md.
 */
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { detect, languageOf } from '../src/detectors/index';
import { scan } from '../src/core/scan';
import { BUILTIN_PACKS } from '../src/policy/packs';
import { VERSION } from '../src/core/version';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const CORPUS = join(ROOT, 'test/fixtures/detect');

let tp = 0;
let fp = 0;
let fn = 0;
let exact = 0;
const perFile: string[] = [];
for (const file of readdirSync(CORPUS).sort()) {
  const source = readFileSync(join(CORPUS, file), 'utf8');
  const want = new Map<number, { algorithm?: string; purpose: string }[]>();
  source.split('\n').forEach((l, i) => {
    const m = /(?:\/\/|#)\s*pqs:\s*(.+)$/.exec(l);
    if (m) want.set(i + 1, m[1].split(';').map((x) => { const [a, p] = x.trim().split(/\s+/); return { algorithm: a === '?' ? undefined : a, purpose: p }; }));
  });
  const got = detect({ path: file, source }, languageOf(file)!).observations;
  let ftp = 0, ffp = 0, ffn = 0;
  for (const [line, es] of want) {
    const here = got.filter((o) => o.location.line === line);
    ftp += Math.min(here.length, es.length);
    ffn += Math.max(0, es.length - here.length);
    ffp += Math.max(0, here.length - es.length);
    const pool = [...here];
    for (const e of es) {
      const i = pool.findIndex((o) => o.algorithm === e.algorithm && o.purpose === e.purpose);
      if (i >= 0) { exact++; pool.splice(i, 1); }
    }
  }
  ffp += got.filter((o) => !want.has(o.location.line)).length;
  tp += ftp; fp += ffp; fn += ffn;
  perFile.push(`| ${file} | ${[...want.values()].flat().length} | ${ftp} | ${ffp} | ${ffn} |`);
}
const precision = tp / (tp + fp);
const recall = tp / (tp + fn);
const expected = tp + fn;

// Throughput: a synthetic tree of N copies of the corpus plus filler files without cryptography.
const dir = mkdtempSync(join(tmpdir(), 'pqcshift-bench-'));
const COPIES = 40;
const filler = 'export function add(a: number, b: number) {\n  return a + b;\n}\n'.repeat(200);
let bytes = 0;
for (let i = 0; i < COPIES; i++) {
  mkdirSync(join(dir, `pkg${i}`, 'src'), { recursive: true });
  for (const f of readdirSync(CORPUS)) {
    const s = readFileSync(join(CORPUS, f), 'utf8');
    writeFileSync(join(dir, `pkg${i}`, 'src', f), s);
    bytes += s.length;
  }
  for (let j = 0; j < 10; j++) { writeFileSync(join(dir, `pkg${i}`, 'src', `util${j}.ts`), filler); bytes += filler.length; }
}
const runs: number[] = [];
let files = 0;
let findings = 0;
for (let k = 0; k < 3; k++) {
  const t = performance.now();
  const r = scan(dir, { packs: Object.values(BUILTIN_PACKS) }).result;
  runs.push(performance.now() - t);
  files = r.coverage.filesScanned;
  findings = r.summary.total;
}
rmSync(dir, { recursive: true, force: true });
const ms = Math.min(...runs);

const pct = (x: number) => `${(x * 100).toFixed(1)}%`;
const md = `# Benchmark results

PQCShift ${VERSION} on Node ${process.version}, ${new Date().toISOString().slice(0, 10)}. Reproduce with \`npm run bench\`.

## Detection on the annotated corpus

The corpus (\`test/fixtures/detect\`) annotates every line that must produce a finding; every other line must produce none. It was written by the PQCShift authors to cover each rule, so these numbers catch regressions; they are **not** an independent accuracy measurement.

| | |
|---|---:|
| Expected findings | ${expected} |
| Precision (call sites) | ${pct(precision)} |
| Recall (call sites) | ${pct(recall)} |
| Algorithm and purpose exactly right | ${exact} of ${expected} (${pct(exact / expected)}) |

| File | Expected | Found | False positives | Missed |
|---|---:|---:|---:|---:|
${perFile.join('\n')}

## Throughput

${files.toLocaleString('en-US')} files, ${(bytes / 1024 / 1024).toFixed(1)} MiB, ${findings.toLocaleString('en-US')} findings: **${Math.round(ms)} ms** (best of 3), about ${Math.round(files / (ms / 1000)).toLocaleString('en-US')} files per second on one core.

## Real projects

Scans of public repositories are run by hand before each release and recorded in [docs/REAL-WORLD.md](../docs/REAL-WORLD.md).
`;
writeFileSync(join(ROOT, 'benchmarks/RESULTS.md'), md);
process.stdout.write(md);
