/**
 * Bundles the CLI and MCP server into one file with no runtime dependencies (Node built-ins only):
 *
 *   npm run build    dist/pqshift.mjs, the `bin` of the npm package
 *
 * Everything is bundled so `npx pqshift` installs nothing else: no transitive dependency is
 * fetched or executed at install or run time.
 */
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import { thirdPartyLicenses } from './scripts/licenses-plugin';

const here = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig({
  plugins: [thirdPartyLicenses('pqshift.mjs')],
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
