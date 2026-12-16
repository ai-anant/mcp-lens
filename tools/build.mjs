// Build the static site into dist/: bundle the app with esbuild, hash the
// asset names, inject them into index.html, and run the publish gates.

import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, rmSync, copyFileSync, existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const dist = resolve(root, 'dist');
const web = resolve(root, 'src/web');

rmSync(dist, { recursive: true, force: true });
mkdirSync(resolve(dist, 'assets'), { recursive: true });

// 1. bundle JS
const jsOut = resolve(dist, 'assets/app.bundle.js');
await build({
  entryPoints: [resolve(web, 'app.js')],
  bundle: true,
  format: 'esm',
  minify: true,
  target: ['es2020'],
  outfile: jsOut,
  logLevel: 'warning',
});
// 2. minify CSS
const cssOut = resolve(dist, 'assets/app.bundle.css');
await build({
  entryPoints: [resolve(web, 'styles.css')],
  bundle: true,
  minify: true,
  outfile: cssOut,
  logLevel: 'warning',
});

// 3. content-hash names
const hash = (p) => createHash('sha256').update(readFileSync(p)).digest('hex').slice(0, 10);
const jsName = `app.${hash(jsOut)}.js`;
const cssName = `app.${hash(cssOut)}.css`;
copyFileSync(jsOut, resolve(dist, 'assets', jsName));
copyFileSync(cssOut, resolve(dist, 'assets', cssName));
rmSync(jsOut);
rmSync(cssOut);

// 3b. CORS survey index (optional; only present after tools/cors-survey.py has run)
let corsName = '';
const corsSrc = resolve(web, 'cors-index.json');
if (existsSync(corsSrc)) {
  corsName = `cors.${hash(corsSrc)}.json`;
  copyFileSync(corsSrc, resolve(dist, 'assets', corsName));
}

// 4. html
let html = readFileSync(resolve(web, 'index.html'), 'utf8');
html = html.replace('__CSS__', `assets/${cssName}`).replace('__JS__', `assets/${jsName}`).replace('__CORS__', corsName ? `assets/${corsName}` : '');
writeFileSync(resolve(dist, 'index.html'), html);
copyFileSync(resolve(dist, 'index.html'), resolve(dist, '404.html'));
writeFileSync(resolve(dist, '.nojekyll'), '');

// 5. gates
const gate = [];
const rebuildHtml = () => readFileSync(resolve(dist, 'index.html'), 'utf8');
const out = rebuildHtml();

const plausibleCount = (out.match(/plausible\.io\/js\/pa-sjpKwHVg4d1VODUkOil7t\.js/g) || []).length;
if (plausibleCount !== 1) gate.push(`analytics snippet must appear exactly once, found ${plausibleCount}`);
if (/\{\{[A-Za-z_]+\}\}|__CSS__|__JS__|__CORS__/.test(out)) gate.push('unreplaced template placeholder in index.html');
if (corsName && !out.includes(`assets/${corsName}`)) gate.push('cors index asset not referenced in html');
if (/(?:src|href)=["']https?:\/\/(localhost|127\.0\.0\.1)/.test(out)) gate.push('asset or link points at localhost in published html');
if (!/id="search-form"/.test(out) || !/id="view-home"/.test(out)) gate.push('home search markup missing');
if (!/id="marketplaces-list"/.test(out)) gate.push('marketplaces list missing from html');
if (!/id="download-row"/.test(out)) gate.push('download row missing from html');
if (!/registry.modelcontextprotocol\.io/.test(out)) gate.push('official registry reference missing');
if (!existsSync(resolve(dist, '.nojekyll'))) gate.push('.nojekyll missing');

const js = readFileSync(resolve(dist, 'assets', jsName), 'utf8');
if (/sourceMappingURL=/.test(js)) gate.push('sourcemap reference in bundled js');
for (const needle of ['mcp-lens', 'plausible']) {
  // plausible lives in html only; this is just a sanity check that bundling did not drop the engine
}
if (!js.includes('tool-description-injection')) gate.push('bundled js does not contain the engine checks');

if (gate.length) {
  console.error('build gates failed:');
  for (const g of gate) console.error('  - ' + g);
  process.exit(1);
}

console.log('dist built:');
console.log(`  index.html, 404.html, .nojekyll`);
console.log(`  assets/${cssName} (${readFileSync(resolve(dist, 'assets', cssName)).length} bytes)`);
console.log(`  assets/${jsName} (${js.length} bytes)`);
if (corsName) console.log(`  assets/${corsName} (${readFileSync(resolve(dist, 'assets', corsName)).length} bytes)`);
console.log('gates passed: analytics=1, no placeholders, no localhost, engine present');
