/**
 * The command line. `runCli(argv, io)` is the whole program, so tests drive it without a process.
 * Exit codes: 0 success, 1 policy failure or verification failed, 2 usage or operational error.
 */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { Command, CommanderError, Option } from 'commander';
import { BaselineError, diff, loadScan, verify } from '../baseline/compare';
import type { Finding, PolicyLevel, ScanResult } from '../core/model';
import { openProject, scanProject, UsageError, type Overrides } from '../core/project';
import { VERSION } from '../core/version';
import { FORMATS, render, type Format } from '../export/index';
import { ConfigError, loadPacks } from '../policy/config';
import { LEVEL_RANK, worst } from '../policy/engine';
import { BUILTIN_PACKS, DEFAULT_PACKS } from '../policy/packs';
import { COLOR, PLAIN, diffText, explainText, inventoryText, scanText, useColor, verifyText, type Paint } from './text';

export interface Io {
  out(s: string): void;
  err(s: string): void;
  cwd: string;
  env: NodeJS.ProcessEnv;
  isTTY?: boolean;
  /** For `pqcshift mcp`: started by main.ts, never by tests through runCli. */
  serveMcp?(root: string): Promise<void>;
}

const FAIL_ON = ['error', 'warning', 'note', 'none'] as const;
type FailOn = (typeof FAIL_ON)[number];

interface ScanFlags {
  config?: string;
  policy?: string[];
  asOf?: string;
  testCode?: 'note' | 'same' | 'ignore';
  exclude?: string[];
  maxFileKib?: string;
  color?: boolean;
}

const INIT_TEMPLATE = `# PQCShift configuration. Every key is optional. Docs: https://github.com/markusweldon/pqcshift/blob/main/docs/POLICIES.md#configuration

# Policy packs, evaluated in order. Built-in: ${Object.keys(BUILTIN_PACKS).join(', ')}.
policies:
${DEFAULT_PACKS.map((p) => `  - ${p}`).join('\n')}

# Exit with code 1 when a finding reaches this level: error, warning, note or none.
failOn: error

# Evaluate phased policies as of this date instead of today, e.g. to preview 2028.
# asOf: "2028-01-01"

# Test, example and vendored code: "note" caps findings at note level, "same" treats them like
# production code, "ignore" leaves them out of policy evaluation.
testCode: note

# Extra paths to skip, gitignore syntax. node_modules, .git, dist, build and similar are skipped already.
exclude: []

# Accepted findings. Each needs a reason; add an expiry date so decisions get revisited.
suppressions: []
#  - id: PQS-1a2b3c4d
#    reason: "Legacy partner API; partner migrates in 2027"
#    expires: "2027-06-30"

# Optional context for the migration plan. Used only in the stated planning scenario, never as a prediction.
# context:
#   dataSensitivity: confidential
#   confidentialityLifetimeYears: 10
#   migrationYears: 4
#   scenarioCrqcYear: 2035
`;

function overrides(f: ScanFlags): Overrides {
  const kib = f.maxFileKib !== undefined ? Number(f.maxFileKib) : undefined;
  if (kib !== undefined && (!Number.isInteger(kib) || kib <= 0)) throw new UsageError(`--max-file-kib ${f.maxFileKib}: expected a positive whole number.`);
  return { config: f.config, policies: f.policy, asOf: f.asOf, testCode: f.testCode, exclude: f.exclude, maxFileKiB: kib };
}

function scanOptions(cmd: Command): Command {
  return cmd
    .option('-c, --config <file>', 'pqcshift.yaml to use (default: found in the scanned directory)')
    .option('-p, --policy <id...>', `policy packs, replacing the configured ones (${Object.keys(BUILTIN_PACKS).join(', ')})`)
    .option('--as-of <date>', 'evaluate phased policies as of this date (YYYY-MM-DD)')
    .addOption(new Option('--test-code <mode>', 'how to treat test, example and vendored code').choices(['note', 'same', 'ignore']))
    .option('--exclude <glob...>', 'extra paths to skip (gitignore syntax)')
    .option('--max-file-kib <n>', 'skip files larger than this (default 1024)')
    .option('--no-color', 'plain output');
}

function failing(r: ScanResult, failOn: FailOn): Finding[] {
  if (failOn === 'none') return [];
  return r.findings.filter((f) => !f.suppressed && LEVEL_RANK[worst(f.policy)] >= LEVEL_RANK[failOn as PolicyLevel]);
}

function findFinding(r: ScanResult, ref: string): Finding {
  const want = ref.trim();
  const hits = r.findings.filter((f) => f.id.toLowerCase() === want.toLowerCase() || (want.length >= 6 && f.fingerprint.startsWith(want.toLowerCase())));
  if (hits.length === 1) return hits[0];
  if (hits.length > 1) throw new UsageError(`${ref} matches ${hits.length} findings; use a longer fingerprint prefix.`);
  throw new UsageError(`${ref}: no such finding. Run \`pqcshift scan\` to list finding ids.`);
}

export async function runCli(argv: string[], io: Io): Promise<number> {
  let code = 0;
  const paint = (flags: { color?: boolean }): Paint => (flags.color !== false && useColor({ isTTY: io.isTTY }, io.env) ? COLOR : PLAIN);
  const at = (p: string) => resolve(io.cwd, p);
  const write = (output: string | undefined, text: string, what: string) => {
    if (!output || output === '-') return io.out(text);
    const abs = at(output);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, text);
    io.err(`Wrote ${what} to ${output}\n`);
  };
  const doScan = (path: string, flags: ScanFlags) => {
    const p = openProject(at(path), { config: flags.config ? at(flags.config) : undefined, asOf: flags.asOf });
    const outcome = scanProject(p, overrides(flags));
    for (const { id } of outcome.result.policies) {
      const next = BUILTIN_PACKS[id]?.supersededBy;
      if (next) io.err(`Policy pack ${id} uses superseded dates: use ${next} instead.\n`);
    }
    for (const s of outcome.expiredSuppressions) io.err(`Suppression expired on ${s.expires} and no longer applies: ${s.reason}\n`);
    return { project: p, result: outcome.result };
  };
  /** A scan JSON file, or a directory to scan now. */
  const scanOrFile = (ref: string, flags: ScanFlags): ScanResult => {
    const abs = at(ref);
    if (existsSync(abs) && !abs.endsWith('.json')) return doScan(ref, flags).result;
    return loadScan(abs);
  };

  const program = new Command('pqcshift')
    .description('Find every key that breaks on Q-Day, and prove you have fixed it.\nLocal-first cryptographic discovery and post-quantum migration for JavaScript, TypeScript, Python, Java and Go.')
    .version(VERSION, '-v, --version')
    .showHelpAfterError('(run with --help for usage)')
    .exitOverride()
    .configureOutput({ writeOut: (s) => io.out(s), writeErr: (s) => io.err(s) });

  scanOptions(
    program
      .command('scan')
      .description('find cryptography, classify it and evaluate policies')
      .argument('[path]', 'directory to scan', '.')
      .addOption(new Option('-f, --format <format>', 'output format').choices(['text', ...FORMATS]).default('text'))
      .option('-o, --output <file>', 'write to a file instead of stdout')
      .addOption(new Option('--fail-on <level>', 'exit 1 when a finding reaches this policy level (default: config, else error)').choices(FAIL_ON))
      .option('--verbose', 'show every migration target'),
  ).action((path: string, flags: ScanFlags & { format: 'text' | Format; output?: string; failOn?: FailOn; verbose?: boolean }) => {
    const { project, result } = doScan(path, flags);
    const failOn = flags.failOn ?? project.failOn;
    const text = flags.format === 'text' ? scanText(result, flags.output ? PLAIN : paint(flags), { failOn, verbose: flags.verbose }) : render(result, flags.format);
    write(flags.output, text, flags.format === 'text' ? 'the report' : `${flags.format.toUpperCase()}`);
    const bad = failing(result, failOn);
    if (bad.length) {
      io.err(`${bad.length} finding${bad.length === 1 ? '' : 's'} at ${failOn} level or above (--fail-on ${failOn}).\n`);
      code = 1;
    }
  });

  scanOptions(
    program
      .command('inventory')
      .description('list the algorithms, parameters and crypto libraries in use')
      .argument('[path]', 'directory to scan', '.')
      .option('--json', 'machine-readable output'),
  ).action((path: string, flags: ScanFlags & { json?: boolean }) => {
    const { result } = doScan(path, flags);
    if (flags.json) {
      const rows = result.findings.filter((f) => !f.suppressed).map((f) => ({ id: f.id, algorithm: f.algorithm ?? null, params: f.params, purpose: f.purpose, quantum: f.quantum, classical: f.classical, location: `${f.location.path}:${f.location.line}`, library: f.library.name }));
      io.out(JSON.stringify({ target: result.target, algorithms: rows, libraries: result.libraries, coverage: result.coverage }, null, 2) + '\n');
    } else io.out(inventoryText(result, paint(flags)));
  });

  scanOptions(
    program
      .command('explain')
      .description('show the evidence, classification and migration plan for one finding')
      .argument('<id>', 'finding id (PQS-xxxxxxxx) or fingerprint prefix')
      .argument('[path]', 'directory to scan, or a scan JSON file', '.')
      .option('--json', 'machine-readable output'),
  ).action((ref: string, path: string, flags: ScanFlags & { json?: boolean }) => {
    const f = findFinding(scanOrFile(path, flags), ref);
    io.out(flags.json ? JSON.stringify(f, null, 2) + '\n' : explainText(f, paint(flags)));
  });

  scanOptions(
    program
      .command('plan')
      .description('write the migration plan as Markdown')
      .argument('[path]', 'directory to scan, or a scan JSON file', '.')
      .option('-o, --output <file>', 'write to a file instead of stdout'),
  ).action((path: string, flags: ScanFlags & { output?: string }) => {
    write(flags.output, render(scanOrFile(path, flags), 'markdown'), 'the migration plan');
  });

  scanOptions(
    program
      .command('export')
      .description('export a scan as CycloneDX 1.7 CBOM, SARIF 2.1.0, JSON or Markdown')
      .argument('[path]', 'directory to scan, or a scan JSON file', '.')
      .addOption(new Option('-f, --format <format>', 'output format').choices([...FORMATS]).makeOptionMandatory())
      .option('-o, --output <file>', 'write to a file instead of stdout'),
  ).action((path: string, flags: ScanFlags & { format: Format; output?: string }) => {
    write(flags.output, render(scanOrFile(path, flags), flags.format), flags.format.toUpperCase());
  });

  const policy = program.command('policy').description('policy packs');
  policy
    .command('list')
    .description('list the built-in policy packs')
    .action(() => {
      for (const p of Object.values(BUILTIN_PACKS)) {
        io.out(`${p.id}${DEFAULT_PACKS.includes(p.id) ? ' (default)' : ''}  ${p.version}\n  ${p.title}\n  Scope: ${p.scope}\n  Source: ${p.source.title} (${p.source.verification} source)\n${p.supersededBy ? `  Superseded by: ${p.supersededBy}\n` : ''}\n`);
      }
    });
  policy
    .command('show')
    .description('show the rules of a built-in pack, or validate and show a custom pack file')
    .argument('<id|file>')
    .action((pid: string) => {
      const p = BUILTIN_PACKS[pid] ?? (/\.ya?ml$/i.test(pid) ? loadPacks([], [pid], io.cwd)[0] : undefined);
      if (!p) throw new UsageError(`Unknown policy pack "${pid}". Built-in: ${Object.keys(BUILTIN_PACKS).join(', ')}; or give a .yaml pack file.`);
      io.out(`${p.title} (${p.id}@${p.version})\n${p.description}\nScope: ${p.scope}\nSource: ${p.source.title}, ${p.source.url} (${p.source.verification}, retrieved ${p.source.retrieved})${p.source.notes ? `\n  ${p.source.notes}` : ''}\n\n`);
      for (const r of p.rules) {
        const lvl = r.phases ? `${r.phases.levels.before}${r.phases.deprecatedAfter ? `, ${r.phases.levels.deprecated} after ${r.phases.deprecatedAfter}` : ''}${r.phases.disallowedAfter ? `, ${r.phases.levels.disallowed} after ${r.phases.disallowedAfter}` : ''}` : r.level;
        io.out(`  ${r.id}  ${r.title}\n    level: ${lvl}\n    ${r.message}\n`);
      }
    });
  scanOptions(
    policy
      .command('check')
      .description('evaluate policies and exit 1 on failure (for CI)')
      .argument('[path]', 'directory to scan', '.')
      .addOption(new Option('--fail-on <level>', 'failure threshold (default: config, else error)').choices(FAIL_ON)),
  ).action((path: string, flags: ScanFlags & { failOn?: FailOn }) => {
    const { project, result } = doScan(path, flags);
    const failOn = flags.failOn ?? project.failOn;
    const bad = failing(result, failOn);
    const c = paint(flags);
    const s = result.summary.byPolicyLevel;
    io.out(`Policies ${result.policies.map((p) => `${p.id}@${p.version}`).join(', ')} as of ${result.asOf}: ${s.error} errors, ${s.warning} warnings, ${s.note} notes.\n`);
    for (const f of bad) io.out(`  ${c.blue(f.id)}  ${worst(f.policy)}  ${f.location.path}:${f.location.line}  ${f.policy.filter((p) => LEVEL_RANK[p.level] >= LEVEL_RANK[failOn as PolicyLevel]).map((p) => p.rule).join(', ')}\n`);
    io.out(bad.length ? `${c.red('Fail')}: ${bad.length} finding${bad.length === 1 ? '' : 's'} at ${failOn} or above.\n` : `${c.lime('Pass')}: nothing at ${failOn === 'none' ? 'any level (--fail-on none)' : `${failOn} or above`}.\n`);
    if (bad.length) code = 1;
  });

  const baseline = program.command('baseline').description('record the current state to verify a migration against');
  scanOptions(
    baseline
      .command('create')
      .description('scan and save the result as a baseline')
      .argument('[path]', 'directory to scan', '.')
      .option('-o, --output <file>', 'where to write it', '.pqcshift/baseline.json'),
  ).action((path: string, flags: ScanFlags & { output: string }) => {
    const { result } = doScan(path, flags);
    write(flags.output, render(result, 'json'), `a baseline of ${result.summary.total} findings`);
  });

  program
    .command('diff')
    .description('compare two scans: resolved, changed and introduced cryptography')
    .argument('<before>', 'scan JSON file')
    .argument('[after]', 'scan JSON file, or a directory to scan now', '.')
    .option('--json', 'machine-readable output')
    .option('--no-color', 'plain output')
    .action((before: string, after: string, flags: { json?: boolean; color?: boolean }) => {
      const d = diff(loadScan(at(before)), scanOrFile(after, {}));
      io.out(flags.json ? JSON.stringify(d, null, 2) + '\n' : diffText(d, paint(flags)));
    });

  scanOptions(
    program
      .command('verify')
      .description('verify a migration against a baseline; exit 1 unless every target is resolved or appropriately replaced with no regressions')
      .option('-b, --baseline <file>', 'scan JSON from before the change', '.pqcshift/baseline.json')
      .argument('[path]', 'directory to scan now, or a scan JSON file', '.')
      .option('-t, --target <id...>', 'only these findings (ids or fingerprint prefixes); default: every finding that needed action')
      .option('--json', 'machine-readable output'),
  ).action((path: string, flags: ScanFlags & { baseline: string; target?: string[]; json?: boolean }) => {
    if (!existsSync(at(flags.baseline))) throw new UsageError(`${flags.baseline}: no baseline. Record one before changing the code with \`pqcshift baseline create\`, or pass --baseline <scan.json>.`);
    const v = verify(loadScan(at(flags.baseline)), scanOrFile(path, flags), flags.target ?? []);
    io.out(flags.json ? JSON.stringify(v, null, 2) + '\n' : verifyText(v, paint(flags)));
    if (!v.pass) code = 1;
  });

  program
    .command('init')
    .description('write a commented pqcshift.yaml')
    .argument('[path]', 'directory', '.')
    .option('--force', 'overwrite an existing file')
    .action((path: string, flags: { force?: boolean }) => {
      const file = resolve(at(path), 'pqcshift.yaml');
      if (existsSync(file) && !flags.force) throw new UsageError(`${file} exists; use --force to overwrite.`);
      writeFileSync(file, INIT_TEMPLATE);
      io.err(`Wrote pqcshift.yaml\n`);
    });

  program
    .command('mcp')
    .description('run the read-only MCP server on stdio for AI coding agents')
    .option('--root <dir>', 'workspace the server may read (default: current directory)', '.')
    .action(async (flags: { root: string }) => {
      if (!io.serveMcp) throw new UsageError('The MCP server is not available in this build.');
      await io.serveMcp(at(flags.root));
    });

  try {
    await program.parseAsync(argv, { from: 'user' });
    return code;
  } catch (e) {
    if (e instanceof CommanderError) return e.exitCode === 0 ? 0 : 2;
    if (e instanceof UsageError || e instanceof ConfigError || e instanceof BaselineError) {
      io.err(`pqcshift: ${e.message}\n`);
      return 2;
    }
    io.err(`pqcshift: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`);
    return 2;
  }
}
