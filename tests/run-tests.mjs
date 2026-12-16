// End-to-end tests: run the scanner against local mock MCP servers and check
// that the expected findings fire (and do not fire on the hardened server).

import assert from 'node:assert/strict';
import { scan } from '../src/engine/scan.js';
import { reportToJson, reportToCsv, reportToXlsx, reportToPdf, reportToHtml, reportBaseName } from '../src/engine/report.js';
import { startMock } from './mock-server.mjs';

const mock = await startMock();
let passed = 0;
let failed = 0;
const failures = [];
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    failures.push({ name, message: e.message });
    console.log(`FAIL ${name}\n     ${e.message}`);
  }
}
const ids = (r) => r.findings.map((f) => f.id);

// 1. Vulnerable server, CLI mode
const vuln = await scan({ url: mock.vulnUrl, mode: 'cli' });

test('vulnerable: flags plain HTTP transport', () => assert.ok(ids(vuln).includes('tls-missing')));
test('vulnerable: flags unauthenticated endpoint as high', () => {
  const f = vuln.findings.find((x) => x.id === 'auth-none');
  assert.ok(f, 'auth-none missing');
  assert.equal(f.severity, 'high');
});
test('vulnerable: flags wildcard CORS', () => assert.ok(ids(vuln).includes('cors-wildcard')));
test('vulnerable: flags CORS credentials', () => assert.ok(ids(vuln).includes('cors-credentials')));
test('vulnerable: flags missing Origin validation', () => assert.ok(ids(vuln).includes('origin-validation-missing')));
test('vulnerable: flags weak session id', () => assert.ok(ids(vuln).includes('weak-session-id')));
test('vulnerable: flags unvalidated session id', () => assert.ok(ids(vuln).includes('session-not-validated')));
test('vulnerable: flags session not enforced', () => assert.ok(ids(vuln).includes('session-not-enforced')));
test('vulnerable: flags session header not exposed', () => assert.ok(ids(vuln).includes('session-header-not-exposed-cli')));
test('vulnerable: flags restrictive preflight headers', () => assert.ok(ids(vuln).includes('preflight-headers-restrictive')));
test('vulnerable: flags poisoned tool descriptions', () => assert.ok(ids(vuln).includes('tool-description-injection')));
test('vulnerable: flags tool shadowing', () => assert.ok(ids(vuln).includes('tool-shadowing')));
test('vulnerable: flags missing annotations and contradictions', () => {
  assert.ok(ids(vuln).includes('annotation-missing'));
  assert.ok(ids(vuln).includes('annotation-contradiction'));
});
test('vulnerable: flags dangerous tool surface', () => assert.ok(ids(vuln).includes('dangerous-tool-surface')));
test('vulnerable: flags server instructions injection', () => assert.ok(ids(vuln).includes('instructions-injection')));
test('vulnerable: flags prompt template injection', () => assert.ok(ids(vuln).includes('prompt-template-injection')));
test('vulnerable: flags file: resource URI', () => assert.ok(ids(vuln).includes('resource-uri-scheme')));
test('vulnerable: flags error detail leak', () => assert.ok(ids(vuln).includes('error-detail-leak')));
test('vulnerable: flags missing security headers and server banner', () => {
  assert.ok(ids(vuln).includes('http-security-headers'));
  assert.ok(ids(vuln).includes('server-banner'));
});
test('vulnerable: grade is F', () => assert.equal(vuln.grade, 'F'));
test('vulnerable: enumerates tools', () => assert.equal(vuln.inventory.tools.length, 6));
test('every finding carries remediation steps and kb refs', () => {
  for (const f of vuln.findings) {
    assert.ok(Array.isArray(f.remediation) && f.remediation.length > 0, `no remediation on ${f.id}`);
    assert.ok(Array.isArray(f.kb) && f.kb.length > 0, `no kb refs on ${f.id}`);
    assert.ok(f.summary && f.summary.length > 20, `thin summary on ${f.id}`);
  }
});

// 2. Hardened server without a token
const hardenedNoAuth = await scan({ url: mock.hardenedUrl, mode: 'cli' });
test('hardened: 401 reported as auth-required, not as an exposure', () => {
  assert.ok(ids(hardenedNoAuth).includes('auth-required'));
  assert.ok(!ids(hardenedNoAuth).includes('auth-none'));
  assert.equal(hardenedNoAuth.outcome, 'blocked');
  assert.equal(hardenedNoAuth.grade, null);
});
// A non-allowlisted Origin gets 403 without a WWW-Authenticate challenge.
const withForeignOrigin = (u, o) => fetch(u, { ...o, headers: { ...(o.headers || {}), Origin: 'https://ai-anant.github.io' } });
const originBlocked = await scan({ url: mock.hardenedUrl, mode: 'cli', fetchImpl: withForeignOrigin });
test('403 without challenge is access-denied and not scored', () => {
  assert.ok(ids(originBlocked).includes('access-denied'));
  assert.equal(originBlocked.outcome, 'blocked');
  assert.equal(originBlocked.grade, null);
  assert.equal(originBlocked.score, null);
});
test('hardened: finds protected resource metadata', () => {
  assert.ok(!ids(hardenedNoAuth).includes('prm-missing'));
  assert.ok(!ids(hardenedNoAuth).includes('prm-incomplete'));
});

// 3. Hardened server with a token
const hardened = await scan({ url: mock.hardenedUrl, mode: 'cli', authHeader: 'Bearer test-token' });
test('hardened: does not flag CORS or Origin problems', () => {
  for (const id of ['cors-wildcard', 'cors-origin-reflection', 'cors-credentials', 'origin-validation-missing', 'session-header-not-exposed-cli']) {
    assert.ok(!ids(hardened).includes(id), `${id} fired on hardened server`);
  }
});
test('hardened: does not flag session or tool problems', () => {
  for (const id of ['weak-session-id', 'session-not-validated', 'session-not-enforced', 'tool-description-injection', 'tool-shadowing', 'annotation-missing', 'annotation-contradiction', 'error-detail-leak', 'http-security-headers']) {
    assert.ok(!ids(hardened).includes(id), `${id} fired on hardened server`);
  }
});
test('hardened: only the localhost transport findings remain', () => {
  const remaining = ids(hardened).filter((id) => !['tls-missing', 'loopback-endpoint'].includes(id));
  assert.deepEqual(remaining, []);
  assert.ok(hardened.score >= 77, `expected a B or better, got ${hardened.score}`);
});
test('hardened: enumerates both tools with annotations', () => {
  assert.equal(hardened.inventory.tools.length, 2);
  assert.ok(hardened.inventory.tools.every((t) => t.annotations && t.annotations.readOnlyHint === true));
});

// 4. SSE transport parsing
const sse = await scan({ url: mock.sseUrl, mode: 'cli' });
test('sse: parses an event-stream initialize response', () => {
  assert.equal(sse.protocol.serverInfo?.name, 'mock-sse');
  assert.equal(sse.protocol.sessionIdLength, 22);
  assert.equal(sse.inventory.tools.length, 2);
});

// 4b. Modern (2026-07-28) stateless era
const modern = await scan({ url: mock.modernUrl, mode: 'cli', authHeader: 'Bearer test-token' });
test('modern: detects the stateless era and discovers the server', () => {
  assert.equal(modern.protocol.era, 'modern');
  assert.equal(modern.protocol.version, '2026-07-28');
  assert.equal(modern.protocol.serverInfo?.name, 'mock-modern');
  assert.equal(modern.inventory.tools.length, 2);
});
test('modern: no legacy session or origin findings on a clean server', () => {
  const remaining = ids(modern).filter((id) => !['tls-missing', 'loopback-endpoint'].includes(id));
  assert.deepEqual(remaining, []);
});

// 5. Browser-mode smoke test (Node fetch ignores CORS, but the code path runs)
const browserish = await scan({ url: mock.vulnUrl, mode: 'browser' });
test('browser mode: runs without CLI-only probes and lists notTested', () => {
  assert.ok(Array.isArray(browserish.notTested) && browserish.notTested.length >= 3);
  assert.ok(!ids(browserish).includes('origin-validation-missing'), 'origin probe must not run in browser mode');
  assert.ok(ids(browserish).includes('tool-description-injection'));
});

// 5b. Report exporters (used by the page's download buttons)
test('export: JSON round-trips and carries the grade and findings', () => {
  const parsed = JSON.parse(reportToJson(vuln));
  assert.equal(parsed.grade, vuln.grade);
  assert.equal(parsed.findings.length, vuln.findings.length);
});
test('export: CSV has a header and every finding id', () => {
  const csv = reportToCsv(vuln);
  assert.ok(csv.startsWith('\uFEFF"Severity","Finding id"'));
  for (const f of vuln.findings) assert.ok(csv.includes(`"${f.id}"`), f.id);
});
test('export: XLSX is a stored ZIP carrying the three sheets', () => {
  const bytes = reportToXlsx(vuln);
  assert.equal(String.fromCharCode(bytes[0], bytes[1]), 'PK');
  const text = new TextDecoder().decode(bytes);
  for (const needle of ['[Content_Types].xml', 'xl/workbook.xml', 'xl/worksheets/sheet1.xml', 'xl/worksheets/sheet3.xml', 'Summary', 'Findings', 'Tools']) {
    assert.ok(text.includes(needle), `missing ${needle}`);
  }
  assert.ok(text.includes('tool-description-injection'));
});
test('export: PDF has a header, trailer and the report text', () => {
  const bytes = reportToPdf(vuln);
  const text = new TextDecoder().decode(bytes);
  assert.ok(text.startsWith('%PDF-1.4'));
  assert.ok(text.trimEnd().endsWith('%%EOF'));
  assert.ok(text.includes('MCP Lens report'));
  assert.ok(text.includes('x'));
  assert.ok(/\/Type \/Page/.test(text));
});
test('export: HTML is a self-contained document', () => {
  const html = reportToHtml(vuln);
  assert.ok(html.startsWith('<!doctype html>'));
  assert.ok(html.includes('Tool description contains prompt-injection'));
  assert.ok(html.includes('Tool inventory'));
});
test('export: base name is filesystem safe', () => {
  const base = reportBaseName(vuln);
  assert.match(base, /^mcp-lens-127\.0\.0\.1-[0-9TZ-]+\.?[0-9]*Z?$/);
  assert.ok(!/[\\/:*?"<>|]/.test(base));
});

// 5c. Unreachable endpoint must not be graded
const dead = await scan({ url: 'http://127.0.0.1:9/mcp', mode: 'cli', timeoutMs: 2500 });
test('unreachable: no grade and no score, reachable flag false', () => {
  assert.equal(dead.reachable, false);
  assert.equal(dead.grade, null);
  assert.equal(dead.score, null);
  assert.ok(ids(dead).includes('unreachable'));
});
test('unreachable: exports still work and say not scored', () => {
  const json = JSON.parse(reportToJson(dead));
  assert.equal(json.grade, null);
  const pdfText = new TextDecoder().decode(reportToPdf(dead));
  assert.ok(pdfText.includes('Not scored: endpoint unreachable'));
  const xlsxText = new TextDecoder().decode(reportToXlsx(dead));
  assert.ok(xlsxText.includes('Not scored: endpoint unreachable'));
  const html = reportToHtml(dead);
  assert.ok(html.includes('Not scored: endpoint unreachable'));
  assert.ok(reportToCsv(dead).includes('unreachable'));
});

// 6. Bad input
await assert.rejects(() => scan({ url: 'not a url', mode: 'cli' }), /valid http/);

console.log(`\n${passed} passed, ${failed} failed`);
await mock.close();
if (failed) process.exit(1);
