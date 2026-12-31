// Render docs/assets/social-preview.svg to social-preview.png (GitHub's social preview must be PNG or JPG)
// and copy it to site/public/og.png.
// Usage: node docs/brand/png.mjs [svg out.png width height]
import { copyFileSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

// Playwright is not a project dependency; use whichever is installed (locally or globally).
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_PATH ?? 'playwright');

const [src = 'docs/assets/social-preview.svg', dest = 'docs/assets/social-preview.png', w = '1280', h = '640', scale = '1'] = process.argv.slice(2);
const svg = readFileSync(src, 'utf8');
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: Number(w), height: Number(h) }, deviceScaleFactor: Number(scale) });
await page.setContent(`<html><body style="margin:0;background:#0A0E16">${svg}</body></html>`);
await page.waitForTimeout(300);
await page.screenshot({ path: dest, clip: { x: 0, y: 0, width: Number(w), height: Number(h) } });
await browser.close();
// The website's link preview is the same image.
if (dest === 'docs/assets/social-preview.png') copyFileSync(dest, 'site/public/og.png');
