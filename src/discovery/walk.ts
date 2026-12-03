/**
 * Enumerates files to scan. The target is untrusted: symlinks are never followed, paths are
 * checked to stay inside the root, files are size-limited, and binaries are skipped. Every file
 * left out is counted or listed with a reason.
 */
import { lstatSync, openSync, readSync, closeSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import ignore, { type Ignore } from 'ignore';
import type { CodeScope, Language } from '../core/model';
import { languageOf } from '../detectors/index';
import { isManifest } from '../detectors/manifest/manifest';

export interface WalkOptions {
  maxFileBytes: number;
  maxFiles: number;
  exclude: string[];
  includeDefaultExcludes: boolean;
}

export const DEFAULT_WALK: WalkOptions = { maxFileBytes: 1024 * 1024, maxFiles: 50_000, exclude: [], includeDefaultExcludes: true };

export const DEFAULT_EXCLUDES = [
  '.git/', 'node_modules/', 'bower_components/', '.venv/', 'venv/', 'env/', '.env/', '__pycache__/', '.tox/', '.nox/', '.mypy_cache/', '.pytest_cache/', 'site-packages/',
  'dist/', 'build/', 'out/', 'coverage/', '.next/', '.nuxt/', '.svelte-kit/', '.turbo/', '.cache/', '*.min.js', '*.bundle.js', '*.map',
];

const UNSUPPORTED: Record<string, string> = {
  '.java': 'java', '.kt': 'kotlin', '.scala': 'scala', '.go': 'go', '.rs': 'rust', '.c': 'c', '.h': 'c', '.cc': 'cpp', '.cpp': 'cpp', '.cxx': 'cpp', '.hpp': 'cpp',
  '.cs': 'csharp', '.rb': 'ruby', '.php': 'php', '.swift': 'swift', '.m': 'objective-c', '.ex': 'elixir', '.exs': 'elixir', '.dart': 'dart', '.lua': 'lua',
};

export interface WalkedFile {
  path: string;
  absPath: string;
  language: Language | 'manifest';
  scope: CodeScope;
  bytes: number;
}

export interface WalkResult {
  files: WalkedFile[];
  unsupported: Record<string, number>;
  skipped: { path: string; reason: string }[];
}

export function scopeOf(path: string): CodeScope {
  const p = `/${path.toLowerCase()}`;
  if (/\/(vendor|vendored|third_party|third-party|external)\//.test(p)) return 'vendored';
  if (/\/(test|tests|__tests__|spec|specs|testing|test-d|fixtures?|testdata|__mocks__|e2e|benchmarks?)\//.test(p) || /\.(test|spec|test-d|bench)\.[a-z]+$/.test(p) || /\/(test_[^/]+|[^/]+_test)\.py$/.test(p) || p.endsWith('/conftest.py')) return 'test';
  if (/\/(examples?|samples?|demos?|docs?)\//.test(p)) return 'example';
  return 'production';
}

function isBinary(abs: string): boolean {
  const fd = openSync(abs, 'r');
  try {
    const buf = Buffer.alloc(8192);
    const n = readSync(fd, buf, 0, buf.length, 0);
    return buf.subarray(0, n).includes(0);
  } finally {
    closeSync(fd);
  }
}

export function walk(rootDir: string, opts: WalkOptions = DEFAULT_WALK): WalkResult {
  const root = realpathSync(rootDir);
  const files: WalkedFile[] = [];
  const unsupported: Record<string, number> = {};
  const skipped: { path: string; reason: string }[] = [];
  const base = ignore();
  if (opts.includeDefaultExcludes) base.add(DEFAULT_EXCLUDES);
  base.add(opts.exclude);
  let truncated = false;

  const visit = (dir: string, rules: { ig: Ignore; prefix: string }[]) => {
    if (truncated) return;
    const local = [...rules];
    try {
      const gi = readFileSync(join(dir, '.gitignore'), 'utf8');
      local.push({ ig: ignore().add(gi), prefix: relative(root, dir).split(sep).join('/') });
    } catch {
      /* no .gitignore here */
    }
    let entries: import('node:fs').Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      skipped.push({ path: relative(root, dir).split(sep).join('/') || '.', reason: `unreadable directory (${(e as NodeJS.ErrnoException).code ?? 'error'})` });
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      const abs = join(dir, ent.name);
      const rel = relative(root, abs).split(sep).join('/');
      if (rel.startsWith('..')) continue;
      const isDir = ent.isDirectory();
      const probe = isDir ? `${rel}/` : rel;
      if (base.ignores(probe)) continue;
      if (local.some(({ ig, prefix }) => {
        const r = prefix ? (probe.startsWith(`${prefix}/`) ? probe.slice(prefix.length + 1) : undefined) : probe;
        return r !== undefined && r !== '' && ig.ignores(r);
      })) continue;
      if (ent.isSymbolicLink()) {
        skipped.push({ path: rel, reason: 'symbolic link (not followed)' });
        continue;
      }
      if (isDir) {
        visit(abs, local);
        continue;
      }
      if (!ent.isFile()) continue;
      const lang = isManifest(rel) ? 'manifest' : languageOf(rel);
      if (!lang) {
        const ext = /\.[^./]+$/.exec(rel)?.[0]?.toLowerCase();
        if (ext && UNSUPPORTED[ext]) unsupported[UNSUPPORTED[ext]] = (unsupported[UNSUPPORTED[ext]] ?? 0) + 1;
        continue;
      }
      const st = lstatSync(abs);
      if (st.size > opts.maxFileBytes) {
        skipped.push({ path: rel, reason: `larger than ${Math.round(opts.maxFileBytes / 1024)} KiB` });
        continue;
      }
      if (lang !== 'manifest' && isBinary(abs)) {
        skipped.push({ path: rel, reason: 'binary content' });
        continue;
      }
      if (files.length >= opts.maxFiles) {
        skipped.push({ path: rel, reason: `file limit of ${opts.maxFiles} reached; remaining files not scanned` });
        truncated = true;
        return;
      }
      files.push({ path: rel, absPath: abs, language: lang, scope: scopeOf(rel), bytes: st.size });
    }
  };

  const st = lstatSync(root);
  if (st.isFile()) {
    const rel = rootDir.split(/[\\/]/).pop()!;
    const lang = isManifest(rel) ? 'manifest' : languageOf(rel);
    if (lang) files.push({ path: rel, absPath: root, language: lang, scope: scopeOf(rel), bytes: st.size });
    return { files, unsupported, skipped };
  }
  visit(root, []);
  return { files, unsupported, skipped };
}
