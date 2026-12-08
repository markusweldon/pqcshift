/**
 * pqcshift.yaml: policies, failure threshold, as-of date, exclusions, suppressions with expiry,
 * and optional business context. Everything is optional; unknown keys are rejected so typos fail
 * loudly instead of silently doing nothing.
 */
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { BUILTIN_PACKS, DEFAULT_PACKS } from './packs';
import { PolicyPackSchema, type PolicyPack } from './types';
import type { ScanContext } from '../core/model';

const isoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'expected YYYY-MM-DD');

export const SuppressionSchema = z
  .object({
    id: z.string().optional(),
    fingerprint: z.string().optional(),
    rule: z.string().optional(),
    path: z.string().optional(),
    algorithm: z.string().optional(),
    reason: z.string().min(3, 'a suppression needs a reason'),
    expires: isoDate.optional(),
  })
  .strict()
  .refine((s) => s.id || s.fingerprint || s.rule || s.path || s.algorithm, 'a suppression must select something (id, fingerprint, rule, path or algorithm)');

export const ConfigSchema = z
  .object({
    policies: z.array(z.string()).optional(),
    customPolicies: z.array(z.string()).optional(),
    failOn: z.enum(['error', 'warning', 'note', 'none']).optional(),
    asOf: isoDate.optional(),
    testCode: z.enum(['note', 'same', 'ignore']).optional(),
    exclude: z.array(z.string()).optional(),
    maxFileKiB: z.number().int().positive().max(64 * 1024).optional(),
    suppressions: z.array(SuppressionSchema).optional(),
    context: z
      .object({
        dataSensitivity: z.enum(['public', 'internal', 'confidential', 'restricted']).optional(),
        confidentialityLifetimeYears: z.number().min(0).max(100).optional(),
        exposure: z.enum(['internet', 'internal', 'offline']).optional(),
        migrationYears: z.number().min(0).max(50).optional(),
        scenarioCrqcYear: z.number().int().min(2025).max(2100).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export type Config = z.infer<typeof ConfigSchema>;
export type Suppression = z.infer<typeof SuppressionSchema>;

export const CONFIG_NAMES = ['pqcshift.yaml', 'pqcshift.yml', '.pqcshift.yaml', '.pqcshift.yml'];

export function findConfig(dir: string): string | undefined {
  for (const n of CONFIG_NAMES) {
    const p = join(dir, n);
    if (existsSync(p)) return p;
  }
  return undefined;
}

export class ConfigError extends Error {}

function zodMessage(e: z.ZodError): string {
  return e.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`).join('; ');
}

export function loadConfig(path: string | undefined): Config {
  if (!path) return {};
  let raw: unknown;
  try {
    raw = parseYaml(readFileSync(path, 'utf8'), { maxAliasCount: 50 }) ?? {};
  } catch (e) {
    throw new ConfigError(`${path}: ${e instanceof Error ? e.message : String(e)}`);
  }
  const r = ConfigSchema.safeParse(raw);
  if (!r.success) throw new ConfigError(`${path}: ${zodMessage(r.error)}`);
  return r.data;
}

export function loadPacks(ids: string[] | undefined, custom: string[] | undefined, baseDir: string): PolicyPack[] {
  const packs: PolicyPack[] = [];
  for (const id of ids ?? DEFAULT_PACKS) {
    const p = BUILTIN_PACKS[id];
    if (!p) throw new ConfigError(`Unknown policy pack "${id}". Built-in packs: ${Object.keys(BUILTIN_PACKS).join(', ')}.`);
    packs.push(p);
  }
  for (const file of custom ?? []) {
    const abs = confinedPack(baseDir, file);
    let raw: unknown;
    try {
      raw = parseYaml(readFileSync(abs, 'utf8'), { maxAliasCount: 50, prettyErrors: false });
    } catch (e) {
      // The message only: YAML errors can quote file content.
      throw new ConfigError(`${file}: not valid YAML (${e instanceof Error ? e.message.split('\n')[0].slice(0, 120) : 'parse error'})`);
    }
    const r = PolicyPackSchema.safeParse(raw);
    if (!r.success) throw new ConfigError(`${file}: ${zodMessage(r.error)}`);
    packs.push(r.data);
  }
  return packs;
}

/**
 * A custom pack must be a .yaml/.yml file inside the directory of the configuration that names it, so a
 * repository's pqcshift.yaml cannot make PQCShift read, and echo errors about, files elsewhere on the machine.
 */
function confinedPack(baseDir: string, file: string): string {
  if (!/\.ya?ml$/i.test(file)) throw new ConfigError(`${file}: a policy pack must be a .yaml or .yml file.`);
  let base: string;
  let real: string;
  try {
    base = realpathSync(baseDir);
    real = realpathSync(resolve(baseDir, file));
  } catch {
    throw new ConfigError(`${file}: policy pack not found.`);
  }
  if (real !== base && !real.startsWith(base + sep)) throw new ConfigError(`${file}: a policy pack must be inside ${baseDir}, the directory of the configuration that names it.`);
  if (statSync(real).size > 1024 * 1024) throw new ConfigError(`${file}: policy pack larger than 1 MiB.`);
  return real;
}

export function contextFrom(c: Config): ScanContext {
  return c.context ?? {};
}

export function configDir(path: string | undefined, fallback: string): string {
  return path ? dirname(path) : fallback;
}
