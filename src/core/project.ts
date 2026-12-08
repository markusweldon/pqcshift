/**
 * One place that turns a directory plus overrides into a scan: finds and validates pqcshift.yaml,
 * loads policy packs, and applies command-line or tool overrides. Shared by the CLI and MCP server
 * so both read configuration the same way.
 */
import { statSync } from 'node:fs';
import { resolve } from 'node:path';
import { configDir, contextFrom, findConfig, loadConfig, loadPacks, type Config } from '../policy/config';
import type { TestCodePolicy } from '../policy/engine';
import { scan, type ScanOutcome } from './scan';

export interface Overrides {
  config?: string;
  /** Replaces the configured packs. */
  policies?: string[];
  asOf?: string;
  testCode?: TestCodePolicy;
  exclude?: string[];
  maxFileKiB?: number;
}

export class UsageError extends Error {}

export interface Project {
  root: string;
  configPath?: string;
  config: Config;
  failOn: 'error' | 'warning' | 'note' | 'none';
}

export function openProject(target: string, o: Overrides = {}): Project {
  const root = resolve(target);
  let st;
  try {
    st = statSync(root);
  } catch {
    throw new UsageError(`${target}: no such directory.`);
  }
  if (!st.isDirectory()) throw new UsageError(`${target}: not a directory. PQCShift scans a directory (use "." for the current one).`);
  const configPath = o.config ? resolve(o.config) : findConfig(root);
  const config = loadConfig(configPath);
  if (o.asOf && !/^\d{4}-\d{2}-\d{2}$/.test(o.asOf)) throw new UsageError(`--as-of ${o.asOf}: expected YYYY-MM-DD.`);
  return { root, configPath, config, failOn: config.failOn ?? 'error' };
}

export function scanProject(p: Project, o: Overrides = {}): ScanOutcome {
  const c = p.config;
  const packs = loadPacks(o.policies?.length ? o.policies : c.policies, c.customPolicies, configDir(p.configPath, p.root));
  const kib = o.maxFileKiB ?? c.maxFileKiB;
  return scan(p.root, {
    packs,
    asOf: o.asOf ?? c.asOf,
    testCode: o.testCode ?? c.testCode,
    suppressions: c.suppressions ?? [],
    context: contextFrom(c),
    walk: { exclude: [...(c.exclude ?? []), ...(o.exclude ?? [])], ...(kib ? { maxFileBytes: kib * 1024 } : {}) },
  });
}
