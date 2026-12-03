/**
 * Bundles the CLI and MCP server into one file with no runtime dependencies (Node built-ins only):
 *
 *   npm run build    dist/pqshift.mjs, the `bin` of the npm package
 *
 * Everything is bundled so `npx pqshift` installs nothing else: no transitive dependency is
 * fetched or executed at install or run time.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';

const here = fileURLToPath(new URL('.', import.meta.url));

/** Emits THIRD-PARTY-LICENSES.txt for exactly the packages that end up in the bundle. */
function thirdPartyLicenses(): Plugin {
  return {
    name: 'third-party-licenses',
    generateBundle(_, bundle) {
      const dirs = new Set<string>();
      for (const chunk of Object.values(bundle)) {
        if (chunk.type !== 'chunk') continue;
        for (const id of Object.keys(chunk.modules)) {
          const m = /^(.*[\\/]node_modules[\\/](?:@[^\\/]+[\\/])?[^\\/]+)/.exec(id.replace(/^\0/, ''));
          if (m) dirs.add(m[1]);
        }
      }
      const parts: string[] = ['Third-party software bundled in pqshift.mjs\n'];
      for (const dir of [...dirs].sort()) {
        const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { name: string; version: string; license?: string };
        const file = ['LICENSE', 'LICENSE.md', 'LICENSE.txt', 'LICENSE-MIT', 'license', 'LICENCE'].map((f) => join(dir, f)).find((f) => existsSync(f));
        if (!file) this.error(`No license file for bundled package ${pkg.name} (${dir.split(sep).slice(-2).join('/')})`);
        parts.push(`${'='.repeat(72)}\n${pkg.name}@${pkg.version} (${pkg.license ?? 'see below'})\n${'='.repeat(72)}\n\n${readFileSync(file, 'utf8').trim()}\n`);
      }
      this.emitFile({ type: 'asset', fileName: 'THIRD-PARTY-LICENSES.txt', source: parts.join('\n') });
    },
  };
}

export default defineConfig({
  plugins: [thirdPartyLicenses()],
  root: here,
  logLevel: 'warn',
  publicDir: false,
  build: {
    ssr: 'src/cli/main.ts',
    outDir: 'dist',
    emptyOutDir: true,
    target: 'node22',
    minify: false,
    rolldownOptions: {
      output: {
        entryFileNames: 'pqshift.mjs',
        banner: '#!/usr/bin/env node',
        codeSplitting: false,
      },
    },
  },
  ssr: { noExternal: true, target: 'node' },
});
