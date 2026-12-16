// Compile src/engine/knowledge.json into an ES module the browser app and
// Node can both import without JSON import assertions, and run the knowledge
// base gates (unique ids, required fields, real-looking sources).

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const srcPath = resolve(root, 'src/engine/knowledge.json');
const outPath = resolve(root, 'src/engine/knowledge.js');

const kb = JSON.parse(readFileSync(srcPath, 'utf8'));
const errors = [];

const REQ = ['id', 'title', 'category', 'severity_default', 'what_it_is', 'attack_scenario', 'defense', 'remediation', 'source_urls'];
const seen = new Set();
const CATS = new Set((kb.categories || []).map((c) => c.id));
if (!Array.isArray(kb.entries) || kb.entries.length < 5) errors.push('entries must be an array with at least 5 entries');
for (const m of kb.marketplaces || []) {
  if (!m.id || !m.name || !m.url || !m.what_it_is) errors.push(`marketplace ${m.id || '?'}: needs id, name, url, what_it_is`);
  if (!/^https?:\/\//.test(m.url || '')) errors.push(`marketplace ${m.id}: bad url`);
}

for (const e of kb.entries || []) {
  for (const k of REQ) if (!(k in e) || e[k] === '' || e[k] === null) errors.push(`${e.id || '?'}: missing ${k}`);
  if (seen.has(e.id)) errors.push(`duplicate id: ${e.id}`);
  seen.add(e.id);
  if (CATS.size && !CATS.has(e.category)) errors.push(`${e.id}: category ${e.category} not declared in categories`);
  if (!Array.isArray(e.remediation) || !e.remediation.length) errors.push(`${e.id}: remediation must be a non-empty array`);
  if (!Array.isArray(e.source_urls) || !e.source_urls.length) errors.push(`${e.id}: needs at least one source_url`);
  for (const u of e.source_urls || []) if (!/^https?:\/\//.test(u)) errors.push(`${e.id}: bad source url ${u}`);
}

// Finding kb references in the engine must resolve to a knowledge entry.
const scanSrc = readFileSync(resolve(root, 'src/engine/scan.js'), 'utf8');
const referenced = new Set();
for (const m of scanSrc.matchAll(/'([a-z0-9-]+)',\s*\n\s*'high'|'([a-z0-9-]+)',\s*\n\s*'medium'|'([a-z0-9-]+)',\s*\n\s*'low'/g)) {
  // not reliable; instead match F(...) blocks' kb arrays below
}
const kbArrays = [...scanSrc.matchAll(/\[((?:\s*'[a-z0-9-]+',?\s*)+)\],\s*\n\s*'(?:high|medium|low)'/g)].map((m) => m[1]);
for (const arr of kbArrays) for (const m of arr.matchAll(/'([a-z0-9-]+)'/g)) referenced.add(m[1]);
// methods added through helper calls that pass variables cannot be parsed; the
// test suite asserts every finding carries kb refs, and a runtime gate below
// catches unresolved ones the parser missed.
// Check ids named in knowledge.json must exist as finding ids in scan.js.
const declaredChecks = new Set();
for (const e of kb.entries || []) for (const c of e.checks || []) declaredChecks.add(c);
const findingIds = new Set([...scanSrc.matchAll(/F\(\s*\n\s*'([a-z0-9-]+)'/g)].map((m) => m[1]));
const unknownChecks = [...declaredChecks].filter((c) => !findingIds.has(c));
if (unknownChecks.length) errors.push(`knowledge.json lists checks not defined in scan.js: ${unknownChecks.join(', ')}`);

const unresolved = [...referenced].filter((id) => !seen.has(id));
if (unresolved.length) errors.push(`scan.js references unknown kb ids: ${unresolved.join(', ')}`);

if (errors.length) {
  console.error('knowledge base gate failed:');
  for (const e of errors) console.error('  - ' + e);
  process.exit(1);
}

const banner = `// GENERATED from knowledge.json by tools/gen-kb.mjs. Edit the JSON, not this file.\n`;
writeFileSync(outPath, `${banner}export const KB = ${JSON.stringify(kb, null, 2)};\n`);
console.log(`knowledge.js written: ${kb.entries.length} entries, ${(kb.top10 && kb.top10.items ? kb.top10.items.length : 0)} top-10 items, ${referenced.size} referenced by scanner`);
