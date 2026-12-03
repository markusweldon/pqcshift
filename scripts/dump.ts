/** Debug helper: print raw detections for files. `npx tsx scripts/dump.ts <file>...` */
import { readFileSync } from 'node:fs';
import { detect, languageOf } from '../src/detectors/index';
for (const p of process.argv.slice(2)) {
  const out = detect({ path: p, source: readFileSync(p, 'utf8') }, languageOf(p)!);
  if (out.parseError) console.log('PARSE', out.parseError);
  for (const o of out.observations) console.log(o.location.line, o.ruleId, o.algorithm ?? '?', o.purpose, JSON.stringify(o.params), o.resolution);
}
