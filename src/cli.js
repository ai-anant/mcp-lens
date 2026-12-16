#!/usr/bin/env node
// mcp-lens CLI: same engine as the browser page, plus the probes a browser
// cannot run (forged Origin, invalid session id, malformed bodies).

import { scan, summarizeText } from './engine/scan.js';

function usage() {
  console.log(`mcp-lens - security audit for MCP servers

Usage:
  mcp-lens <url> [options]

Options:
  --token <value>     Authorization header value, e.g. "Bearer eyJ..."
  --json              Print the full report as JSON
  --timeout <ms>      Per-request timeout (default 12000)
  --md <file>         Also write a markdown report to a file
  --no-color          Disable ANSI colour
  -h, --help          This help

Examples:
  mcp-lens https://mcp.example.com/mcp
  mcp-lens https://mcp.example.com/mcp --token "Bearer $TOKEN" --json
`);
}

const argv = process.argv.slice(2);
if (!argv.length || argv.includes('-h') || argv.includes('--help')) {
  usage();
  process.exit(argv.length ? 0 : 1);
}

const opts = { json: false, token: null, timeout: 12000, md: null, color: true };
let url = null;
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--json') opts.json = true;
  else if (a === '--token') opts.token = argv[++i];
  else if (a === '--timeout') opts.timeout = Number(argv[++i]) || 12000;
  else if (a === '--md') opts.md = argv[++i];
  else if (a === '--no-color') opts.color = false;
  else if (!a.startsWith('-') && !url) url = a;
  else {
    console.error(`Unknown argument: ${a}`);
    process.exit(2);
  }
}
if (!url) {
  usage();
  process.exit(1);
}

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  critical: '\x1b[1;97;41m', high: '\x1b[1;31m', medium: '\x1b[33m', low: '\x1b[36m', info: '\x1b[2m',
  green: '\x1b[32m',
};
const col = (k, s) => (opts.color && C[k] ? `${C[k]}${s}${C.reset}` : s);

const colourSev = (sev) => col(sev, ` ${sev.toUpperCase()} `);

let lastStep = '';
const report = await scan({
  url,
  mode: 'cli',
  timeoutMs: opts.timeout,
  authHeader: opts.token,
  onProgress: (ev) => {
    if (opts.json) return;
    if (ev.type === 'step' && ev.step !== lastStep) {
      lastStep = ev.step;
      console.error(`- ${ev.message}`);
    }
  },
});

if (opts.json) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log('');
  console.log(`${col('bold', 'MCP Lens')} ${col('dim', 'v' + report.version)} audit of ${report.url}`);
  const gradeLine = report.grade === null ? 'Not scored: endpoint unreachable' : `Grade ${report.grade} (${report.score}/100)`;
  console.log(`${col('bold', gradeLine)}   ${['critical', 'high', 'medium', 'low', 'info'].map((s) => `${s}: ${report.counts[s]}`).join('  ')}`);
  if (report.protocol.serverInfo) console.log(col('dim', `server: ${JSON.stringify(report.protocol.serverInfo)}  protocol: ${report.protocol.version || 'unknown'}  tools: ${report.inventory.tools.length}`));
  console.log('');
  for (const f of report.findings) {
    console.log(`${colourSev(f.severity)} ${col('bold', f.title)} ${col('dim', '[' + f.id + ']')}`);
    if (f.summary) console.log(`  ${f.summary}`);
    for (const e of f.evidence.slice(0, 5)) console.log(col('dim', `  evidence: ${e}`));
    for (const r of f.remediation) console.log(col('green', `  fix: ${r}`));
    console.log('');
  }
  if (report.notTested.length) {
    console.log(col('dim', 'Not tested: ' + report.notTested.join('; ')));
  }
  console.log(col('dim', 'Knowledge base entries referenced by findings: ' + [...new Set(report.findings.flatMap((f) => f.kb))].join(', ')));
}

if (opts.md) {
  const { writeFileSync } = await import('node:fs');
  const md = [];
  md.push(`# MCP Lens report: ${report.url}`, '');
  md.push(`- Grade: **${report.grade}** (${report.score}/100)`);
  md.push(`- Mode: ${report.mode}`);
  md.push(`- Date: ${report.finishedAt}`);
  md.push(`- Findings: critical ${report.counts.critical}, high ${report.counts.high}, medium ${report.counts.medium}, low ${report.counts.low}, info ${report.counts.info}`, '');
  for (const f of report.findings) {
    md.push(`## [${f.severity.toUpperCase()}] ${f.title}`, '', `\`${f.id}\``, '', f.summary, '', 'Evidence:', '```');
    md.push(...f.evidence, '```', '', 'Remediation:', '');
    for (const r of f.remediation) md.push(`- ${r}`);
    md.push('', `Knowledge base: ${f.kb.join(', ')}`, '');
  }
  if (report.notTested.length) md.push('## Not tested', '', ...report.notTested.map((n) => `- ${n}`));
  writeFileSync(opts.md, md.join('\n'));
  console.error(`Markdown report written to ${opts.md}`);
}
