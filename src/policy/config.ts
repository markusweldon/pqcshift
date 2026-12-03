/**
 * pqshift.yaml: policies, failure threshold, as-of date, exclusions, suppressions with expiry,
 * and optional business context. Everything is optional; unknown keys are rejected so typos fail
 * loudly instead of silently doing nothing.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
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

export const CONFIG_NAMES = ['pqshift.yaml', 'pqshift.yml', '.pqshift.yaml', '.pqshift.yml'];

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
    const abs = resolve(baseDir, file);
    let raw: unknown;
    try {
      raw = parseYaml(readFileSync(abs, 'utf8'), { maxAliasCount: 50 });
    } catch (e) {
      throw new ConfigError(`${file}: ${e instanceof Error ? e.message : String(e)}`);
    }
    const r = PolicyPackSchema.safeParse(raw);
    if (!r.success) throw new ConfigError(`${file}: ${zodMessage(r.error)}`);
    packs.push(r.data);
  }
  return packs;
}

export function contextFrom(c: Config): ScanContext {
  return c.context ?? {};
}

export function configDir(path: string | undefined, fallback: string): string {
  return path ? dirname(path) : fallback;
}
