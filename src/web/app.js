// MCP Lens browser app: a search-box front page over the Official MCP
// Registry, a scan runner, a report view with client-side exports, and the
// hidden knowledge-base views linked from the footer.

import { scan } from '../engine/scan.js';
import { KB } from '../engine/knowledge.js';
import { reportToJson, reportToCsv, reportToXlsx, reportToPdf, reportToHtml, reportBaseName } from '../engine/report.js';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const kbById = new Map(KB.entries.map((e) => [e.id, e]));
const CATEGORIES = KB.categories || [];
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const VIEWS = ['home', 'report', 'top10', 'attacks', 'defences', 'marketplaces', 'cli'];

let currentReport = null;
let scanning = false;

// ---------------------------------------------------------------- views ---
function showView(name) {
  const v = VIEWS.includes(name) ? name : 'home';
  for (const id of VIEWS) {
    const el = document.getElementById(`view-${id}`);
    if (el) el.hidden = id !== v;
  }
  $('#topbar').hidden = v === 'home';
  if (location.hash !== `#${v}`) history.replaceState(null, '', `#${v}`);
  window.scrollTo({ top: 0, behavior: 'auto' });
}

for (const btn of $$('[data-nav]')) {
  btn.addEventListener('click', (e) => {
    e.preventDefault();
    showView(btn.dataset.nav);
  });
}
window.addEventListener('hashchange', () => showView(location.hash.slice(1) || 'home'));

// --------------------------------------------------------------- search ---
const qInput = $('#q');
const statusEl = $('#home-status');
const resultsEl = $('#results');
const REGISTRY = 'https://registry.modelcontextprotocol.io/v0/servers';

searchFormBind();
function searchFormBind() {
  $('#search-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const val = qInput.value.trim();
    if (!val) return;
    if (/^https?:\/\//i.test(val)) {
      runAudit(val, $('#target-token').value.trim());
    } else {
      registrySearch(val);
    }
  });
  $('#url-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const url = $('#target-url').value.trim();
    if (url) runAudit(url, $('#target-token').value.trim());
  });
}

function remoteEndpoints(entry) {
  const remotes = (entry.server && entry.server.remotes) || [];
  return remotes
    .filter((r) => r && r.url && /^https:/.test(r.url))
    .map((r) => ({ url: r.url, type: r.type || 'streamable-http', headers: r.headers || [] }));
}

// ----------------------------------------------------------- cors badges ---
const CORS_LABEL = {
  wildcard: ['CORS wildcard', 'critical', 'Any website can read responses from this server (Access-Control-Allow-Origin: *). Nailed-on CORS issue.'],
  reflected: ['CORS reflects any origin', 'critical', 'Echoes whatever Origin is sent, which is equivalent to a wildcard. Nailed-on CORS issue.'],
  allowlist: ['CORS allowlist', 'good', 'Allows one specific origin and not another; browser access is restricted by policy.'],
  'open-origin': ['CORS echoes origin', 'critical', 'Echoes the probe origin; the second-origin probe failed so reflection could not be confirmed, but an origin-echoing server is open to any site until proven otherwise.'],
  denied: ['origin rejected', 'good', 'Invalid Origin answered with 403. Correct posture for third-party browser origins.'],
  none: ['no CORS headers', '', 'No CORS headers for a third-party origin; browser clients are blocked and the server is not browser-auditable.'],
  unreachable: ['unreachable at survey', '', 'Did not answer the survey probe (DNS, TLS or timeout from the survey host).'],
};

let corsIndex = null;
let corsLoadTried = false;
async function loadCorsIndex() {
  if (corsLoadTried) return;
  corsLoadTried = true;
  const meta = document.getElementById('cors-meta');
  const src = meta && meta.dataset.src;
  if (!src) return;
  try {
    const res = await fetch(src);
    if (!res.ok) return;
    corsIndex = await res.json();
  } catch {
    corsIndex = null;
  }
}

function corsBadges(url) {
  if (!corsIndex || !corsIndex.data) return { html: '', issue: false };
  const rec = corsIndex.data[url];
  if (!rec) return { html: '', issue: false };
  const [label, cls, title] = CORS_LABEL[rec.cors] || [rec.cors, '', ''];
  const flags = rec.flags || [];
  let html = `<span class="chip ${cls} cors-badge" title="${esc(title)}"><span class="dot"></span>${esc(label)}</span>`;
  if (flags.includes('credentials')) html += `<span class="chip critical cors-badge" title="Access-Control-Allow-Credentials: true alongside an open origin policy"><span class="dot"></span>credentials allowed</span>`;
  if (flags.includes('auth-or-refusal')) html += `<span class="chip cors-badge" title="Answered ${esc(rec.status)} to an unauthenticated initialize">${rec.status === 401 ? 'needs token' : 'refused (403)'}</span>`;
  return { html, issue: rec.cors === 'wildcard' || rec.cors === 'reflected' };
}

async function registrySearch(query) {
  const btn = $('#search-btn');
  btn.disabled = true;
  statusEl.textContent = `Searching the Official MCP Registry for "${query}"…`;
  resultsEl.innerHTML = '';
  await loadCorsIndex();
  try {
    const res = await fetch(`${REGISTRY}?search=${encodeURIComponent(query)}&limit=20&version=latest`, { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error(`Registry returned HTTP ${res.status}`);
    const data = await res.json();
    renderRegistryResults(data.servers || [], query, data.metadata || {});
  } catch (err) {
    resultsEl.innerHTML = `<div class="error-box">Registry search failed: ${esc(err.message)}. The registry may be down or blocked; paste the server URL directly under "Audit a URL directly".</div>`;
    statusEl.textContent = '';
  } finally {
    btn.disabled = false;
  }
}

function renderRegistryResults(items, query, meta) {
  if (!items.length) {
    statusEl.textContent = '';
    resultsEl.innerHTML = `<div class="empty-state"><h3>No registry entries for "${esc(query)}"</h3><p>The Official MCP Registry had no match. Try another term or paste a URL to audit.</p></div>`;
    return;
  }
  const scannable = items.filter((it) => remoteEndpoints(it).length).length;
  let issueCount = 0;
  const eps = new Set();
  for (const it of items) for (const r of remoteEndpoints(it)) eps.add(r.url);
  if (corsIndex && corsIndex.data) for (const u of eps) { const r = corsIndex.data[u]; if (r && (r.cors === 'wildcard' || r.cors === 'reflected')) issueCount++; }
  const surveyDate = corsIndex && corsIndex.generated_at ? corsIndex.generated_at.slice(0, 10) : '';
  const corsNote = corsIndex
    ? ` CORS issues (wildcard or origin reflection): ${issueCount} of ${eps.size} listed endpoint${eps.size === 1 ? '' : 's'} (registry CORS survey ${surveyDate}; endpoints outside the sample carry no badge).`
    : '';
  statusEl.textContent = `${items.length} entr${items.length === 1 ? 'y' : 'ies'} in the Official MCP Registry, ${scannable} with a hosted endpoint${meta.nextCursor ? '. More exist; refine the search to narrow' : ''}.${corsNote}`;
  resultsEl.innerHTML = items
    .map((it) => {
      const srv = it.server || {};
      const metaO = (it._meta && it._meta['io.modelcontextprotocol.registry/official']) || {};
      const remotes = remoteEndpoints(it);
      const repo = srv.repository && srv.repository.url;
      const pkgs = (srv.packages || []).map((p) => `${p.registryType || '?'}:${p.identifier || p.name || ''}`).join(', ');
      const endpoint = remotes[0];
      const extra = remotes.slice(1);
      const cb = endpoint ? corsBadges(endpoint.url) : { html: '', issue: false };
      return `<article class="res${cb.issue ? ' res-issue' : ''}">
  <div class="res-main">
    <h3>${esc(srv.name || 'unnamed')} <span>v${esc(srv.version || '?')}${metaO.status && metaO.status !== 'active' ? ' · ' + esc(metaO.status) : ''}</span></h3>
    <p>${esc(srv.description || 'No description in the registry entry.')}</p>
    <p class="res-meta">${endpoint
      ? `<code>${esc(endpoint.url)}</code> <span class="chip">${esc(endpoint.type)}</span>${endpoint.headers.some((x) => x.isSecret) ? ' <span class="chip">needs key</span>' : ''} ${cb.html}`
      : pkgs
        ? `No hosted endpoint. Distributed as ${esc(pkgs)} (local install).`
        : 'No hosted endpoint and no package details.'}${repo ? ` <a href="${esc(repo)}" target="_blank" rel="noreferrer noopener">repository</a>` : ''}</p>
    ${extra.length ? `<p class="res-meta">Other endpoints: ${extra.map((r) => `<code>${esc(r.url)}</code>`).join(' ')}</p>` : ''}
  </div>
  <div class="res-act">
    ${endpoint ? `<button type="button" class="run-btn" data-url="${esc(endpoint.url)}">Audit</button>` : '<span class="chip">no endpoint</span>'}
  </div>
</article>`;
    })
    .join('');
  for (const btn of $$('.run-btn', resultsEl)) {
    btn.addEventListener('click', () => runAudit(btn.dataset.url, ''));
  }
}

// ----------------------------------------------------------------- scan ---
const progressEl = $('#report-progress');
const reportEl = $('#report');
const dlRow = $('#download-row');

async function runAudit(url, tokenRaw) {
  if (scanning) return;
  scanning = true;
  let token = (tokenRaw || '').trim();
  if (token && !/^\w+\s+\S/.test(token)) token = `Bearer ${token}`;
  currentReport = null;
  reportEl.innerHTML = '';
  dlRow.hidden = true;
  dlRow.innerHTML = '';
  const setProgress = (text) => {
    progressEl.hidden = false;
    progressEl.className = 'report-progress scanning';
    progressEl.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>${esc(text)}</span>`;
  };
  setProgress(`Scanning ${url}…`);
  $('#report-heading').textContent = `Auditing ${url}`;
  showView('report');
  try {
    const report = await scan({
      url,
      mode: 'browser',
      authHeader: token || null,
      onProgress: (ev) => {
        if (ev.type === 'step') setProgress(`Scanning ${url}: ${ev.message.toLowerCase()}…`);
      },
    });
    currentReport = report;
    progressEl.className = 'report-progress';
    progressEl.textContent = '';
    progressEl.hidden = true;
    $('#report-heading').textContent = 'Audit report';
    renderReport(report);
    renderDownloads(report);
  } catch (err) {
    progressEl.className = 'report-progress';
    progressEl.textContent = '';
    progressEl.hidden = true;
    $('#report-heading').textContent = 'Audit report';
    reportEl.innerHTML = `<div class="error-box">${esc(err && err.message ? err.message : String(err))}</div>`;
  } finally {
    scanning = false;
  }
}

// --------------------------------------------------------------- report ---
function sevChip(sev) {
  return `<span class="chip ${esc(sev)}"><span class="dot"></span>${esc(sev)}</span>`;
}

function renderReport(report) {
  const counts = report.counts;
  const parts = [];
  if (report.reachable === false || report.grade === null) {
    parts.push(`<div class="summary">`);
    parts.push(`<div class="summary-top">`);
    parts.push(`<div class="grade"><span class="grade-letter" style="color:var(--info)">?</span><span class="grade-score">not scored</span></div>`);
    parts.push(`<div class="sev-counts"><span class="chip">Scan did not complete</span></div>`);
    parts.push(`</div>`);
    const explanation = report.outcome === 'blocked'
      ? 'The server refused the request (HTTP 401 or 403). For a 403 without an auth challenge, Origin validation probably rejected this page, which is the correct posture for a server that does not want arbitrary browser origins. Nothing was inspected, so no grade is given. Use the CLI with a token or from a trusted network position for these.'
      : 'The endpoint could not be reached from this browser, so there is no security judgement to give. The most common causes are a wrong URL, a plain-HTTP target blocked as mixed content on this HTTPS page, DNS failure, or a certificate the browser rejects. No grade is shown because an unreachable server is not a clean server.';
    parts.push(`<p style="margin:12px 0 0;color:var(--muted)">${esc(explanation)}</p>`);
    parts.push(`<dl><dt>endpoint</dt><dd>${esc(report.url)}</dd><dt>attempted</dt><dd>${esc(report.finishedAt.replace('T', ' ').slice(0, 19))} UTC · ${esc(report.mode)} mode</dd></dl>`);
    parts.push(`</div>`);
    parts.push(`<div class="findings">`);
    for (const f of report.findings) {
      parts.push(`<div class="finding sev-${esc(f.severity)}"><div class="f-body" style="border-top:0;padding-top:12px"><p style="margin:0 0 4px"><strong>${esc(f.title)}</strong> <span class="f-id">${esc(f.id)}</span></p><p style="margin:0">${esc(f.summary)}</p>${f.evidence.length ? `<pre style="margin-top:8px">${esc(f.evidence.join('\n'))}</pre>` : ''}</div></div>`);
    }
    parts.push(`</div>`);
    reportEl.innerHTML = parts.join('\n');
    return;
  }
  parts.push(`<div class="summary grade-${esc(report.grade)}">`);
  parts.push(`<div class="summary-top">`);
  parts.push(`<div class="grade"><span class="grade-letter">${esc(report.grade)}</span><span class="grade-score">${esc(report.score)}/100</span></div>`);
  parts.push(`<div class="sev-counts">${SEV_ORDER.map((s) => `<span class="chip ${s}"><span class="dot"></span>${s} ${esc(counts[s] || 0)}</span>`).join('')}</div>`);
  parts.push(`</div>`);
  parts.push(`<dl>`);
  parts.push(`<dt>endpoint</dt><dd>${esc(report.url)}</dd>`);
  parts.push(`<dt>scanned</dt><dd>${esc(report.finishedAt.replace('T', ' ').slice(0, 19))} UTC · ${esc(report.mode)} mode</dd>`);
  if (report.protocol.serverInfo) parts.push(`<dt>server</dt><dd>${esc(JSON.stringify(report.protocol.serverInfo))}</dd>`);
  if (report.protocol.version) parts.push(`<dt>protocol</dt><dd>${esc(report.protocol.version)}${report.protocol.era ? ` (${esc(report.protocol.era)})` : ''}</dd>`);
  parts.push(`<dt>session issued</dt><dd>${report.protocol.sessionIssued ? `yes (${esc(report.protocol.sessionIdLength)} chars)` : 'no'}</dd>`);
  parts.push(`<dt>inventory</dt><dd>${report.inventory.tools.length} tools · ${report.inventory.resources.length} resources · ${report.inventory.prompts.length} prompts</dd>`);
  parts.push(`</dl>`);
  parts.push(`</div>`);

  if (report.findings.length === 0) {
    parts.push(`<div class="empty-state"><h3>No findings from the checks that ran</h3><p>That is a good result for the browser-visible surface, but the CLI-only checks (Origin validation, CORS headers, session probes, malformed input) were not run. A server that passed here can still fail those.</p></div>`);
  }

  parts.push(`<div class="findings">`);
  for (const f of report.findings) {
    const kbButtons = f.kb
      .map((id) => kbById.get(id))
      .filter(Boolean)
      .map((e) => `<button type="button" data-kb="${esc(e.id)}">${esc(e.title)}</button>`)
      .join('');
    parts.push(`<details class="finding sev-${esc(f.severity)}">
  <summary>
    ${sevChip(f.severity)}
    <span class="f-title">${esc(f.title)}</span>
    <span class="f-id">${esc(f.id)}</span>
    <span class="chev" aria-hidden="true">›</span>
  </summary>
  <div class="f-body">
    <p>${esc(f.summary)}</p>
    ${f.evidence.length ? `<div class="f-sec"><h4>Evidence</h4><pre>${esc(f.evidence.join('\n'))}</pre></div>` : ''}
    ${f.remediation.length ? `<div class="f-sec"><h4>Remediation</h4><ul>${f.remediation.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></div>` : ''}
    ${kbButtons ? `<div class="f-sec"><h4>Attack and defence context</h4><div class="f-kb">${kbButtons}</div></div>` : ''}
  </div>
</details>`);
  }
  parts.push(`</div>`);

  if (report.inventory.tools.length) {
    parts.push(`<details class="finding" style="margin-top:20px;border-left-color:var(--line)"><summary><span class="f-title">Tool inventory (${report.inventory.tools.length})</span><span class="chev" aria-hidden="true">›</span></summary>
<div class="f-body"><div class="table-scroll"><table class="tools-table">
<thead><tr><th>Name</th><th>Description</th><th>Annotations</th></tr></thead><tbody>
${report.inventory.tools
  .map(
    (t) => `<tr><td class="name">${esc(t.name)}</td><td>${esc(t.description || '')}</td><td>${t.annotations ? esc(JSON.stringify(t.annotations)) : '<span style="color:var(--faint)">none</span>'}</td></tr>`,
  )
  .join('')}
</tbody></table></div></div></details>`);
  }

  if (report.notTested.length) {
    parts.push(`<div class="scope-box" style="margin-top:20px"><h2>Not tested in browser mode</h2><ul style="margin:0;padding-left:18px">${report.notTested.map((n) => `<li>${esc(n)}</li>`).join('')}</ul></div>`);
  }

  reportEl.innerHTML = parts.join('\n');
  for (const btn of $$('[data-kb]', reportEl)) {
    btn.addEventListener('click', () => {
      showView('attacks');
      openKnowledgeEntry(btn.dataset.kb);
    });
  }
  for (const d of $$('details.finding', reportEl)) {
    if (d.classList.contains('sev-critical') || d.classList.contains('sev-high')) d.open = true;
  }
}

// ------------------------------------------------------------ downloads ---
function download(filename, data, mime) {
  const blob = new Blob([data], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

const EXPORTS = {
  json: { label: 'JSON', ext: 'json', mime: 'application/json', make: (r) => reportToJson(r) },
  xlsx: { label: 'Excel', ext: 'xlsx', mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', make: (r) => reportToXlsx(r) },
  pdf: { label: 'PDF', ext: 'pdf', mime: 'application/pdf', make: (r) => reportToPdf(r) },
  csv: { label: 'CSV', ext: 'csv', mime: 'text/csv;charset=utf-8', make: (r) => reportToCsv(r) },
  html: { label: 'HTML', ext: 'html', mime: 'text/html;charset=utf-8', make: (r) => reportToHtml(r) },
};

function renderDownloads(report) {
  dlRow.hidden = false;
  dlRow.innerHTML = `<span class="dl-label">Download report</span>` + Object.entries(EXPORTS).map(([k, e]) => `<button type="button" class="dl-btn" data-dl="${k}">${esc(e.label)}</button>`).join('');
  for (const btn of $$('[data-dl]', dlRow)) {
    btn.addEventListener('click', () => {
      if (!currentReport) return;
      const exp = EXPORTS[btn.dataset.dl];
      const base = reportBaseName(currentReport);
      try {
        download(`${base}.${exp.ext}`, exp.make(currentReport), exp.mime);
      } catch (err) {
        alert(`Export failed: ${err.message}`);
      }
    });
  }
}

// ------------------------------------------------------------- knowledge ---
function openKnowledgeEntry(id) {
  const el = document.getElementById(`kb-${id}`);
  if (el) {
    el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    el.style.borderColor = 'var(--accent)';
    setTimeout(() => (el.style.borderColor = ''), 1800);
  }
}

function kbCard(e, { defenceMode = false } = {}) {
  const severity = e.severity_default ? sevChip(e.severity_default) : '';
  const sources = (e.source_urls || [])
    .map((u) => `<a href="${esc(u)}" rel="noreferrer noopener" target="_blank">${esc(prettySource(u))}</a>`)
    .join('');
  const checks = (e.checks || []).length ? `<div class="kb-label">Scanner checks</div><p><code>${esc(e.checks.join('</code>, <code>'))}</code></p>` : '';
  const refs = [...(e.owasp || []).map((o) => `<span class="chip">${esc(o)}</span>`), ...(e.mcpstg || []).map((o) => `<span class="chip">${esc(o)}</span>`)].join(' ');
  if (defenceMode) {
    return `<article class="kb-entry" id="def-${esc(e.id)}">
  <div class="kb-entry-head"><h3>${esc(e.title)}</h3>${severity}<span class="kb-slug">${esc(e.id)}</span></div>
  <div class="kb-label">Failure it prevents</div><p>${esc(e.what_it_is)}</p>
  <div class="kb-label">Defence</div><p>${esc(e.defense)}</p>
  <div class="kb-label">Remediation steps</div><ul>${e.remediation.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
  ${checks}
  ${refs ? `<div class="kb-label">Maps to</div><p>${refs}</p>` : ''}
  <div class="sources">${sources}</div>
</article>`;
  }
  return `<article class="kb-entry" id="kb-${esc(e.id)}">
  <div class="kb-entry-head"><h3>${esc(e.title)}</h3>${severity}<span class="kb-slug">${esc(e.id)}</span></div>
  <div class="kb-label">What it is</div><p>${esc(e.what_it_is)}</p>
  <div class="kb-label">How the attack works</div><p>${esc(e.attack_scenario)}</p>
  <div class="kb-label">Defensive control</div><p>${esc(e.defense)}</p>
  <div class="kb-label">Remediation</div><ul>${e.remediation.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
  ${e.machine_signal ? `<div class="kb-label">External signal</div><p>${esc(e.machine_signal)}</p>` : ''}
  ${checks}
  ${refs ? `<div class="kb-label">Maps to</div><p>${refs}</p>` : ''}
  <div class="sources">${sources}</div>
</article>`;
}

function prettySource(u) {
  try {
    const x = new URL(u);
    const path = x.pathname.replace(/\/$/, '');
    return x.hostname.replace(/^www\./, '') + (path.length > 1 ? path : '');
  } catch {
    return u;
  }
}

function renderKnowledge() {
  const groups = new Map();
  for (const e of KB.entries) {
    const cat = e.category || 'other';
    if (!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(e);
  }
  const labelFor = (cat) => {
    const found = CATEGORIES.find((c) => c.id === cat);
    return found ? found.label : cat;
  };

  const nav = $('#attacks-nav');
  nav.innerHTML = `<h2>Categories</h2>` + [...groups.keys()].map((cat) => `<a href="#cat-${esc(cat)}" data-cat="${esc(cat)}">${esc(labelFor(cat))} <span style="color:var(--faint)">${groups.get(cat).length}</span></a>`).join('');

  $('#attacks-list').innerHTML = [...groups.entries()]
    .map(
      ([cat, entries]) => `<section id="cat-${esc(cat)}" style="scroll-margin-top:80px">
  <h2 style="font-size:18px;margin:26px 0 10px;font-weight:620">${esc(labelFor(cat))}</h2>
  ${entries.map((e) => kbCard(e)).join('\n')}
</section>`,
    )
    .join('');

  $('#defences-list').innerHTML = [...groups.entries()]
    .map(
      ([cat, entries]) => `<section>
  <h2 style="font-size:18px;margin:26px 0 10px;font-weight:620">${esc(labelFor(cat))}</h2>
  ${entries.map((e) => kbCard(e, { defenceMode: true })).join('\n')}
</section>`,
    )
    .join('');

  for (const a of $$('a[data-cat]', nav)) {
    a.addEventListener('click', (e) => {
      e.preventDefault();
      const target = document.getElementById(`cat-${a.dataset.cat}`);
      if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      for (const x of $$('a[data-cat]', nav)) x.classList.remove('active');
      a.classList.add('active');
    });
  }
}

function renderTop10() {
  const t = KB.top10;
  if (!t) return;
  $('#top10-intro').innerHTML = `${esc(t.name)} from the OWASP Foundation, ${esc(t.note)} <a href="${esc(t.source)}" target="_blank" rel="noreferrer noopener">owasp.org</a> · <a href="${esc(t.repo)}" target="_blank" rel="noreferrer noopener">repository</a>. The scanner's checks are mapped to these items and to the 81 test cases in the OWASP MCP Security Testing Guide (MCPSTG).`;
  $('#top10-list').innerHTML = t.items
    .map((item) => {
      const related = (item.entry_ids || [])
        .map((id) => kbById.get(id))
        .filter(Boolean)
        .map((e) => `<button type="button" data-kb="${esc(e.id)}">${esc(e.title)}</button>`)
        .join('');
      return `<li class="top10-item">
  <div class="top10-rank">${esc(item.rank.replace('MCP', ''))}</div>
  <div>
    <h3>${esc(item.rank)}: ${esc(item.title)}</h3>
    <p>${esc(item.summary)}</p>
    <div class="f-kb" style="margin-top:10px">${related}</div>
  </div>
</li>`;
    })
    .join('');
  for (const btn of $$('#top10-list [data-kb]')) {
    btn.addEventListener('click', () => {
      showView('attacks');
      openKnowledgeEntry(btn.dataset.kb);
    });
  }
  $('#docs-list').innerHTML = (KB.docs || [])
    .map(
      (d) => `<article class="finding" style="border-left-color:var(--line)">
  <div class="f-body" style="border-top:0;padding-top:14px">
    <h3 style="margin:0 0 2px;font-size:15.5px">${esc(d.title)}</h3>
    <p style="margin:0 0 8px;font-family:var(--mono);font-size:11.5px;color:var(--faint)">${esc(d.publisher)}</p>
    <p style="margin:0">${esc(d.note)}</p>
    <div class="sources" style="margin-top:8px"><a href="${esc(d.url)}" target="_blank" rel="noreferrer noopener">${esc(d.url)}</a>${d.repo ? ` · <a href="${esc(d.repo)}" target="_blank" rel="noreferrer noopener">repository</a>` : ''}</div>
  </div>
</article>`,
    )
    .join('');
}

function renderMarketplaces() {
  const list = $('#marketplaces-list');
  if (!list || !KB.marketplaces) return;
  list.innerHTML = KB.marketplaces
    .map((m) => `<article class="finding" style="border-left-color:var(--line)">
  <div class="f-body" style="border-top:0;padding-top:14px">
    <div class="kb-entry-head"><h3 style="margin:0;font-size:15.5px"><a href="${esc(m.url)}" target="_blank" rel="noreferrer noopener">${esc(m.name)}</a></h3><span class="chip ${m.search === 'live' ? 'good' : ''}">${m.search === 'live' ? 'searchable here' : 'open site'}</span></div>
    <p style="margin:6px 0 0">${esc(m.what_it_is)}</p>
    <p style="margin:6px 0 0;color:var(--faint);font-size:12.5px">${esc(m.note || '')}</p>
  </div>
</article>`)
    .join('');
}

renderKnowledge();
renderTop10();
renderMarketplaces();
showView(location.hash.slice(1) || 'home');
