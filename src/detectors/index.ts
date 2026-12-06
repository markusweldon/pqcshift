/**
 * All detectors: source code (browser-safe, in ./code), OpenSSH files (browser-safe) and PEM objects (needs node:crypto).
 */
import type { Language } from '../core/model';
import { detectPem } from './pem/pem';
import { detectSshKeys } from './ssh/ssh';
import { detect as detectCode, type DetectorOutput, type FileInput } from './code';

export { DETECTORS, JS_INDEX, PY_INDEX, languageOf, type DetectorOutput, type FileInput } from './code';

export function detect(file: FileInput, language: Language): DetectorOutput {
  // A `.pub` file is either PEM or a one-line OpenSSH public key.
  if (language === 'pem') return { observations: [...detectPem(file.path, file.source), ...(/\.pub$/i.test(file.path) ? detectSshKeys(file.path, file.source) : [])], imports: new Set() };
  return detectCode(file, language);
}
