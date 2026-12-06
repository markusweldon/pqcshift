/**
 * Source-code detectors (JS/TS, Python, Java and Go). Browser-safe: no Node.js built-ins, so the website
 * demo runs exactly this code. Turns CallSites into Observations through the shared rule tables.
 */
import type { Language, Observation } from '../core/model';
import { analyzeJs } from './js/frontend';
import { analyzePython } from './python/frontend';
import { analyzeJava } from './java/frontend';
import { analyzeGo } from './go/frontend';
import { JS_RULES, JOSE_FLUENT } from '../rules/js';
import { PY_ATTRIBUTES, PY_FACTORIES, PY_RULES, PY_WILDCARDS, pyAssignDraft } from '../rules/python';
import { JAVA_FOLLOW_UPS, JAVA_RULES, JAVA_WILDCARDS } from '../rules/java';
import { GO_ABSORB, GO_ATTRIBUTES, GO_FOLLOW_UPS, GO_RULES, goAssignDraft } from '../rules/go';
import type { Draft, Rule } from '../rules/helpers';
import type { CallSite } from './ir';
import { detectWebServer, isWebServerConfig } from './webserver/webserver';
import { detectSsh, isSshConfig, isSshKeyList } from './ssh/ssh';

export interface FileInput {
  path: string;
  source: string;
}

export interface DetectorOutput {
  observations: Observation[];
  imports: Set<string>;
  parseError?: string;
  /** In-file evidence that the code is test code (describe/it blocks, test_ functions). */
}

function index(rules: Rule[]): Map<string, Rule> {
  const m = new Map<string, Rule>();
  for (const r of rules) for (const a of r.apis) {
    if (m.has(a)) throw new Error(`Two rules claim ${a}: ${m.get(a)!.id} and ${r.id}`);
    m.set(a, r);
  }
  return m;
}

export const JS_INDEX = index(JS_RULES);
export const PY_INDEX = index(PY_RULES);
export const JAVA_INDEX = index(JAVA_RULES);
export const GO_INDEX = index(GO_RULES);

/** Every dotted prefix of a Java rule API: `javax.crypto.Cipher` for on-demand imports. */
const JAVA_CLASSES = new Set([...JAVA_INDEX.keys()].flatMap((a) => a.split('.').map((_, i, parts) => parts.slice(0, i + 1).join('.'))));

export const DETECTORS = [
  { id: 'javascript-typescript', version: 1, libraries: [...new Set(JS_RULES.map((r) => r.library.name))] },
  { id: 'python', version: 1, libraries: [...new Set(PY_RULES.map((r) => r.library.name))] },
  { id: 'java', version: 1, libraries: [...new Set(JAVA_RULES.map((r) => r.library.name))] },
  { id: 'go', version: 1, libraries: [...new Set(GO_RULES.map((r) => r.library.name))] },
  { id: 'pem', version: 1, libraries: ['X.509 certificates', 'PEM public and private keys (type and size only)'] },
  { id: 'ssh', version: 1, libraries: ['OpenSSH configuration (sshd_config, ssh_config)', 'OpenSSH public keys, authorized_keys and known_hosts (type and size only)'] },
  { id: 'webserver', version: 1, libraries: ['nginx TLS configuration', 'Apache httpd mod_ssl configuration'] },
];

export function languageOf(path: string): Language | undefined {
  const lower = path.toLowerCase();
  if (/\.(ts|tsx|mts|cts)$/.test(lower) && !lower.endsWith('.d.ts')) return 'typescript';
  if (/\.(js|jsx|mjs|cjs)$/.test(lower)) return 'javascript';
  if (/\.(py|pyw)$/.test(lower)) return 'python';
  if (lower.endsWith('.java')) return 'java';
  if (lower.endsWith('.go')) return 'go';
  if (isSshConfig(path) || isSshKeyList(path)) return 'ssh';
  if (isWebServerConfig(path)) return 'webserver';
  if (/\.(pem|crt|cer|key|pub)$/.test(lower)) return 'pem';
  return undefined;
}

function toObservations(path: string, language: Language, site: CallSite, rule: Rule, drafts: Draft[], inTest: boolean): Observation[] {
  return drafts.map((d) => ({
    ruleId: rule.id,
    ruleVersion: rule.version,
    location: { path, line: site.line, column: site.column, endLine: site.endLine, endColumn: site.endColumn },
    language,
    evidence: 'ast-call',
    snippet: site.snippet,
    api: site.api,
    library: rule.library,
    algorithmRaw: d.algorithmRaw,
    algorithm: d.algorithm,
    params: d.params,
    operation: d.operation,
    purpose: d.purpose,
    resolution: d.resolution,
    confidence: d.confidence,
    notes: inTest ? [...d.notes, 'Inside a test block.'] : d.notes,
  }));
}

/**
 * Drops an observation nested inside another of the same rule and algorithm, e.g.
 * `AESGCM(AESGCM.generate_key(...))`: one usage, not two.
 */
export function dropNested(obs: Observation[]): Observation[] {
  const within = (a: Observation['location'], b: Observation['location']) =>
    b.endLine !== undefined && b.endColumn !== undefined && a.endLine !== undefined && a.endColumn !== undefined &&
    (a.line > b.line || (a.line === b.line && a.column >= b.column)) &&
    (a.endLine < b.endLine || (a.endLine === b.endLine && a.endColumn <= b.endColumn)) &&
    !(a.line === b.line && a.column === b.column && a.endLine === b.endLine && a.endColumn === b.endColumn);
  return obs.filter((o) => !obs.some((p) => p !== o && p.ruleId === o.ruleId && p.algorithm === o.algorithm && within(o.location, p.location)));
}

const CLASSICAL_KX = new Set(['X25519', 'X448', 'ECDH', 'EC', 'DH']);
/**
 * Classical key agreement in a file that also uses ML-KEM is often the classical half of a hybrid
 * exchange (X25519 + ML-KEM-768). Said in a note so a person checks it; the advice is not changed on a
 * heuristic.
 */
export function noteHybrid(obs: Observation[]): Observation[] {
  if (!obs.some((o) => o.algorithm === 'ML-KEM')) return obs;
  return obs.map((o) => (o.algorithm && CLASSICAL_KX.has(o.algorithm) && (o.purpose === 'key-establishment' || o.purpose === 'unknown') ? { ...o, notes: [...o.notes, 'This file also uses ML-KEM: this may be the classical half of a hybrid key exchange, which is the recommended transition design. Check before migrating it.'] } : o));
}

export function detect(file: FileInput, language: Language): DetectorOutput {
  const out = detectRaw(file, language);
  return { ...out, observations: noteHybrid(dropNested(out.observations)) };
}

function detectRaw(file: FileInput, language: Language): DetectorOutput {
  if (language === 'ssh') return { observations: detectSsh(file.path, file.source), imports: new Set() };
  if (language === 'webserver') return { observations: detectWebServer(file.path, file.source), imports: new Set() };
  if (language === 'javascript' || language === 'typescript') {
    try {
      const r = analyzeJs(file.source, {
        typescript: language === 'typescript' || /\.(ts|tsx|mts|cts)$/.test(file.path),
        jsx: /\.(jsx|tsx)$/.test(file.path) || language === 'javascript',
        wanted: (api) => JS_INDEX.has(api),
        fluent: JOSE_FLUENT,
      });
      const observations = r.calls.flatMap((c) => {
        const rule = JS_INDEX.get(c.api)!;
        return toObservations(file.path, language, c, rule, rule.handle(c), c.inTestBlock);
      });
      return { observations, imports: r.imports };
    } catch (e) {
      // Retry without JSX: `<T>x` casts in .ts files and some .js files parse only one way.
      try {
        const r = analyzeJs(file.source, { typescript: language === 'typescript', jsx: false, wanted: (api) => JS_INDEX.has(api), fluent: JOSE_FLUENT });
        const observations = r.calls.flatMap((c) => {
          const rule = JS_INDEX.get(c.api)!;
          return toObservations(file.path, language, c, rule, rule.handle(c), c.inTestBlock);
        });
        return { observations, imports: r.imports };
      } catch {
        return { observations: [], imports: new Set(), parseError: e instanceof Error ? e.message.split('\n')[0] : String(e) };
      }
    }
  }
  if (language === 'python') {
    const r = analyzePython(file.source, { wanted: (api) => PY_INDEX.has(api), factories: PY_FACTORIES, wildcardMethods: PY_WILDCARDS, attributes: PY_ATTRIBUTES });
    const observations = r.calls.flatMap((c) => {
      const rule = PY_INDEX.get(c.api)!;
      return toObservations(file.path, language, c, rule, rule.handle(c), c.inTestBlock);
    });
    for (const a of r.assigns) {
      const d = pyAssignDraft(a.attribute, a.value);
      if (!d) continue;
      observations.push({
        ruleId: 'py.ssl.version-attr', ruleVersion: 1,
        location: { path: file.path, line: a.line, column: a.column, endLine: a.endLine, endColumn: a.endColumn },
        language, evidence: 'ast-config', snippet: a.snippet, api: `ssl.SSLContext.${a.attribute}`, library: { name: 'ssl', ecosystem: 'builtin' },
        ...d, notes: a.inTestBlock ? [...d.notes, 'Inside a test block.'] : d.notes,
      });
    }
    // Lezer recovers from syntax errors; report a file as a parse error only if nothing useful parsed.
    return { observations, imports: r.imports, parseError: r.errors > 0 && observations.length === 0 && r.imports.size === 0 ? `${r.errors} syntax error(s) recovered` : undefined };
  }
  if (language === 'java') {
    const r = analyzeJava(file.source, { wanted: (api) => JAVA_INDEX.has(api), knownClass: (api) => JAVA_CLASSES.has(api), wildcardMethods: JAVA_WILDCARDS, followUps: JAVA_FOLLOW_UPS });
    const observations = r.calls.flatMap((c) => {
      const rule = JAVA_INDEX.get(c.api)!;
      return toObservations(file.path, language, c, rule, rule.handle(c), c.inTestBlock);
    });
    return { observations, imports: r.imports, parseError: recovered(r.errors, observations.length, r.imports.size) };
  }
  if (language === 'go') {
    const r = analyzeGo(file.source, { wanted: (api) => GO_INDEX.has(api), followUps: GO_FOLLOW_UPS, absorb: GO_ABSORB, attributes: GO_ATTRIBUTES });
    const observations = r.calls.flatMap((c) => {
      const rule = GO_INDEX.get(c.api)!;
      return toObservations(file.path, language, c, rule, rule.handle(c), c.inTestBlock);
    });
    for (const a of r.assigns) {
      const d = goAssignDraft(a.attribute, a.value);
      if (!d) continue;
      observations.push({
        ruleId: 'go.tls.config-field', ruleVersion: 1,
        location: { path: file.path, line: a.line, column: a.column, endLine: a.endLine, endColumn: a.endColumn },
        language, evidence: 'ast-config', snippet: a.snippet, api: `crypto/tls.Config.${a.attribute}`, library: { name: 'crypto/tls', ecosystem: 'builtin' },
        ...d, notes: a.inTestBlock ? [...d.notes, 'Inside a test block.'] : d.notes,
      });
    }
    return { observations, imports: r.imports, parseError: recovered(r.errors, observations.length, r.imports.size) };
  }
  return { observations: [], imports: new Set() };
}

/** Lezer recovers from syntax errors; a file is a parse error only if nothing useful parsed. */
function recovered(errors: number, observations: number, imports: number): string | undefined {
  return errors > 0 && observations === 0 && imports === 0 ? `${errors} syntax error(s) recovered` : undefined;
}
