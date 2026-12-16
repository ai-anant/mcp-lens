// Browser UI for MCP Lens. Imports the same scan engine the CLI uses and the
// compiled knowledge base, then renders report and catalogue views.

import { scan } from '../engine/scan.js';
import { KB } from '../engine/knowledge.js';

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

const STEP_ORDER = ['url', 'initialize', 'session', 'tools', 'resources', 'probe', 'analyze', 'score'];
const STEP_LABEL = {
  url: 'Checking the URL',
  initialize: 'Starting the MCP handshake',
  session: 'Checking session handling',
  tools: 'Listing tools',
  resources: 'Listing resources and prompts',
  probe: 'Running header and error probes',
  analyze: 'Analysing descriptions and annotations',
  score: 'Scoring the findings',
};

// ------------------------------------------------------------------ tabs ---
function showTab(tab) {
  const valid = ['scan', 'discover', 'top10', 'attacks', 'defences', 'cli'];
  const t = valid.includes(tab) ? tab : 'scan';
  for (const btn of $$('nav.tabs button')) {
    if (btn.dataset.tab === t) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  }
  for (const v of valid) {
    const el = document.getElementById(`view-${v}`);
    if (el) el.hidden = v !== t;
  }
  if (location.hash !== `#${t}`) history.replaceState(null, '', `#${t}`);
  window.scrollTo({ top: 0, behavior: 'auto' });
}

for (const btn of $$('nav.tabs button')) {
  btn.addEventListener('click', () => showTab(btn.dataset.tab));
}
for (const link of $$('[data-goto]')) {
  link.addEventListener('click', (e) => {
    e.preventDefault();
    showTab(link.dataset.goto);
  });
}
window.addEventListener('hashchange', () => showTab(location.hash.slice(1)));

// ---------------------------------------------------------------- scanning ---
const form = $('#scan-form');
const urlInput = $('#target-url');
const tokenInput = $('#target-token');
const runBtn = $('#run-btn');
const progressEl = $('#progress');
const stepsEl = $('#steps');
const reportEl = $('#report');
const emptyState = $('#empty-state');
let running = false;

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

function renderSteps(events) {
  const steps = [];
  const done = new Set();
  for (const ev of events) {
    if (ev.type === 'step') {
      if (!steps.find((s) => s.step === ev.step)) steps.push({ step: ev.step, message: ev.message });
    } else if (ev.type === 'finding') {
      done.add('finding');
    }
  }
  stepsEl.innerHTML = steps
    .map((s, i) => {
      const isDone = i < steps.length - 1 || done.has('finding') || running === false;
      return `<li class="${isDone ? 'done' : ''}">${esc(s.message)}</li>`;
    })
    .join('');
  const idx = steps.length ? STEP_ORDER.indexOf(steps[steps.length - 1].step) : 0;
  progressEl.value = Math.min(95, Math.max(12, (idx + 1) * 11));
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (running) return;
  const url = urlInput.value.trim();
  if (!url) {
    urlInput.focus();
    return;
  }
  let token = tokenInput.value.trim();
  if (token && !/^Bearer\s+/i.test(token) && !/^\w+\s+\S/.test(token)) token = `Bearer ${token}`;
  running = true;
  runBtn.disabled = true;
  runBtn.textContent = 'Auditing…';
  reportEl.innerHTML = '';
  emptyState.hidden = true;
  stepsEl.innerHTML = '';
  progressEl.hidden = false;
  progressEl.value = 8;
  showTab('scan');
  const events = [];
  try {
    const report = await scan({
      url,
      mode: 'browser',
      authHeader: token || null,
      onProgress: (ev) => {
        events.push(ev);
        renderSteps(events);
      },
    });
    renderReport(report);
    progressEl.value = 100;
  } catch (err) {
    reportEl.innerHTML = `<div class="error-box">${esc(err && err.message ? err.message : String(err))}</div>`;
    progressEl.value = 0;
  } finally {
    running = false;
    runBtn.disabled = false;
    runBtn.textContent = 'Run audit';
    progressEl.hidden = true;
  }
});

// ---------------------------------------------------------------- report ---
function sevChip(sev) {
  return `<span class="chip ${esc(sev)}"><span class="dot"></span>${esc(sev)}</span>`;
}

function renderReport(report) {
  const counts = report.counts;
  const parts = [];
  parts.push(`<div class="summary grade-${esc(report.grade)}">`);
  parts.push(`<div class="summary-top">`);
  parts.push(`<div class="grade"><span class="grade-letter">${esc(report.grade)}</span><span class="grade-score">${esc(report.score)}/100</span></div>`);
  parts.push(`<div class="sev-counts">${SEV_ORDER.map((s) => `<span class="chip ${s}"><span class="dot"></span>${s} ${esc(counts[s] || 0)}</span>`).join('')}</div>`);
  parts.push(`</div>`);
  parts.push(`<dl>`);
  parts.push(`<dt>endpoint</dt><dd>${esc(report.url)}</dd>`);
  parts.push(`<dt>scanned</dt><dd>${esc(report.finishedAt.replace('T', ' ').slice(0, 19))} UTC · ${esc(report.mode)} mode</dd>`);
  if (report.protocol.serverInfo) parts.push(`<dt>server</dt><dd>${esc(JSON.stringify(report.protocol.serverInfo))}</dd>`);
  if (report.protocol.version) parts.push(`<dt>protocol</dt><dd>${esc(report.protocol.version)}</dd>`);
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

  // wire knowledge links
  for (const btn of $$('[data-kb]', reportEl)) {
    btn.addEventListener('click', () => {
      showTab('attacks');
      openKnowledgeEntry(btn.dataset.kb);
    });
  }
  // open the high severity findings by default in a short list
  for (const d of $$('details.finding', reportEl)) {
    if (d.classList.contains('sev-critical') || d.classList.contains('sev-high')) d.open = true;
  }
}

// -------------------------------------------------------------- knowledge ---
function openKnowledgeEntry(id) {
  const el = document.getElementById(`kb-${id}`);
  if (el) {
    el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    el.style.transition = 'border-color 0.2s';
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
  const refs = [
    ...(e.owasp || []).map((o) => `<span class="chip">${esc(o)}</span>`),
    ...(e.mcpstg || []).map((o) => `<span class="chip">${esc(o)}</span>`),
  ].join(' ');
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
  // Category navigation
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
  nav.innerHTML =
    `<h2>Categories</h2>` +
    [...groups.keys()]
      .map((cat) => `<a href="#cat-${esc(cat)}" data-cat="${esc(cat)}">${esc(labelFor(cat))} <span style="color:var(--faint)">${groups.get(cat).length}</span></a>`)
      .join('');

  const attacksList = $('#attacks-list');
  attacksList.innerHTML = [...groups.entries()]
    .map(
      ([cat, entries]) => `<section id="cat-${esc(cat)}" style="scroll-margin-top:80px">
  <h2 style="font-size:18px;margin:26px 0 10px;font-weight:620">${esc(labelFor(cat))}</h2>
  ${entries.map((e) => kbCard(e)).join('\n')}
</section>`,
    )
    .join('');

  // defences grouped by category, condensed order
  const defences = $('#defences-list');
  defences.innerHTML = [...groups.entries()]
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
      showTab('attacks');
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

// -------------------------------------------------------------- registry ---
const REGISTRY = 'https://registry.modelcontextprotocol.io/v0/servers';

function remoteEndpoints(entry) {
  const remotes = (entry.server && entry.server.remotes) || [];
  return remotes
    .filter((r) => r && r.url && /^https:/.test(r.url))
    .map((r) => ({ url: r.url, type: r.type || 'streamable-http', headers: r.headers || [] }));
}

function renderRegistryResults(items, query, opts = {}) {
  const box = $('#discover-results');
  const parts = [];
  if (!items.length) {
    parts.push(`<div class="empty-state"><h3>No registry entries for "${esc(query)}"</h3><p>The Official MCP Registry had no match. Try another term, or search one of the marketplaces below.</p></div>`);
  }
  for (const it of items) {
    const srv = it.server || {};
    const meta = (it._meta && it._meta['io.modelcontextprotocol.registry/official']) || {};
    const remotes = remoteEndpoints(it);
    const repo = srv.repository && srv.repository.url;
    const pkgs = (srv.packages || []).map((p) => `${p.registryType || '?'}:${p.identifier || p.name || ''}`).join(', ');
    parts.push(`<article class="finding" style="border-left-color:var(--line)">
  <div class="f-body" style="border-top:0;padding-top:14px">
    <div class="kb-entry-head"><h3 style="margin:0;font-size:15.5px">${esc(srv.name || 'unnamed')}</h3><span class="kb-slug">v${esc(srv.version || '?')}${meta.isLatest === false ? ' · older version' : ''}${meta.status ? ' · ' + esc(meta.status) : ''}</span></div>
    <p style="margin:6px 0 0">${esc(srv.description || 'No description in the registry entry.')}</p>
    <div class="kb-label">Hosted endpoints</div>
    ${remotes.length
      ? remotes.map((r) => `<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:4px 0"><code style="font-size:12px">${esc(r.url)}</code><span class="chip">${esc(r.type)}</span>${r.headers.some((x) => x.isSecret) ? '<span class="chip">needs key</span>' : ''}<button type="button" class="scan-endpoint" data-url="${esc(r.url)}">Scan this endpoint</button></div>`).join('')
      : `<p style="margin:0;color:var(--faint)">No hosted endpoint in the entry. ${pkgs ? `Distributed as ${esc(pkgs)} (local install, no URL to scan).` : 'No package info either.'}</p>`}
    ${repo ? `<div class="sources" style="margin-top:8px"><a href="${esc(repo)}" target="_blank" rel="noreferrer noopener">repository</a></div>` : ''}
  </div>
</article>`);
  }
  box.innerHTML = parts.join('\n');
  for (const btn of $$('.scan-endpoint', box)) {
    btn.addEventListener('click', () => {
      const url = btn.dataset.url;
      urlInput.value = url;
      showTab('scan');
      form.requestSubmit();
    });
  }
}

async function searchRegistry(query) {
  const btn = $('#discover-btn');
  const prog = $('#discover-progress');
  const status = $('#discover-status');
  btn.disabled = true;
  prog.hidden = false;
  prog.value = 20;
  status.textContent = `Searching the Official MCP Registry for "${query}"…`;
  $('#discover-results').innerHTML = '';
  try {
    const res = await fetch(`${REGISTRY}?search=${encodeURIComponent(query)}&limit=20`, { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error(`Registry returned HTTP ${res.status}`);
    prog.value = 70;
    const data = await res.json();
    const items = data.servers || [];
    renderRegistryResults(items, query);
    const scannable = items.filter((it) => remoteEndpoints(it).length).length;
    status.textContent = `${items.length} entr${items.length === 1 ? 'y' : 'ies'} in the registry, ${scannable} with a hosted endpoint. ${data.metadata && data.metadata.nextCursor ? 'More results exist; refine the search to narrow.' : ''}`;
    if (!items.length) status.textContent = `Nothing found for "${query}" in the Official MCP Registry.`;
  } catch (err) {
    $('#discover-results').innerHTML = `<div class="error-box">Registry search failed: ${esc(err.message)}. The registry may be down or blocked; use the marketplace links below.</div>`;
    status.textContent = '';
  } finally {
    btn.disabled = false;
    prog.hidden = true;
  }
}

$('#discover-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const q = $('#discover-q').value.trim();
  if (q) searchRegistry(q);
});

function renderMarketplaces() {
  const list = $('#marketplaces-list');
  if (!KB.marketplaces || !KB.marketplaces.length) return;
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
renderTop10();
showTab(location.hash.slice(1) || 'scan');
