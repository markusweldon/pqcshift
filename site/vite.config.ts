import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import { thirdPartyLicenses } from '../scripts/licenses-plugin';

/** The version in package.json, stamped into the page at build time. Never hardcode it. */
const version = (JSON.parse(readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8')) as { version: string }).version;

const stampVersion = (): Plugin => ({
  name: 'pqshift-version',
  transformIndexHtml: (html) => html.replaceAll('%PQSHIFT_VERSION%', version),
});

export default defineConfig({
  root: fileURLToPath(new URL('.', import.meta.url)),
  publicDir: 'public',
  plugins: [stampVersion(), thirdPartyLicenses('the pqshift.vercel.app website')],
  build: { outDir: 'dist', emptyOutDir: true, target: 'es2022', chunkSizeWarningLimit: 2000 },
});
