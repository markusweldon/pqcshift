/**
 * All detectors: source code (browser-safe, in ./code) plus PEM objects (needs node:crypto).
 */
import type { Language } from '../core/model';
import { detectPem } from './pem/pem';
import { detect as detectCode, type DetectorOutput, type FileInput } from './code';

export { DETECTORS, JS_INDEX, PY_INDEX, languageOf, type DetectorOutput, type FileInput } from './code';

export function detect(file: FileInput, language: Language): DetectorOutput {
  if (language === 'pem') return { observations: detectPem(file.path, file.source), imports: new Set() };
  return detectCode(file, language);
}
