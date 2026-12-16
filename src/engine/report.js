// Report exporters shared by the browser page and the tests.
// Everything is generated client side: JSON, CSV, HTML, a real .xlsx
// (SpreadsheetML in a stored ZIP) and a minimal multi-page PDF.

const enc = new TextEncoder();

function notScoredLabel(report) {
  return report.outcome === 'blocked' ? 'Not scored: access blocked' : 'Not scored: endpoint unreachable';
}

function utcStamp(report) {
  const d = report.finishedAt ? new Date(report.finishedAt) : new Date();
  return d.toISOString().replace(/[:.]/g, '-').slice(0, 19) + 'Z';
}

export function reportBaseName(report) {
  let host = 'server';
  try {
    host = new URL(report.url).hostname.replace(/[^a-z0-9.-]/gi, '_');
  } catch {
    /* keep default */
  }
  return `mcp-lens-${host}-${utcStamp(report)}`;
}

// ------------------------------------------------------------------ JSON ---
export function reportToJson(report) {
  return JSON.stringify(report, null, 2);
}

// ------------------------------------------------------------------- CSV ---
function csvCell(v) {
  const s = Array.isArray(v) ? v.join(' | ') : v === null || v === undefined ? '' : String(v);
  return `"${s.replace(/"/g, '""')}"`;
}

export function reportToCsv(report) {
  const rows = [];
  rows.push(['Severity', 'Finding id', 'Title', 'Category', 'Confidence', 'Summary', 'Evidence', 'Remediation', 'Knowledge base'].map(csvCell).join(','));
  for (const f of report.findings) {
    rows.push(
      [f.severity, f.id, f.title, f.category, f.confidence, f.summary, f.evidence.join(' | '), f.remediation.join(' | '), f.kb.join(' | ')]
        .map(csvCell)
        .join(','),
    );
  }
  return '\uFEFF' + rows.join('\r\n') + '\r\n';
}

// ------------------------------------------------------------------- ZIP ---
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function u16(n) {
  return [n & 0xff, (n >> 8) & 0xff];
}
function u32(n) {
  return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
}

/** Build a stored (uncompressed) ZIP from [{name, data: Uint8Array}] */
export function buildZip(files) {
  const chunks = [];
  const central = [];
  let offset = 0;
  const d = new Date();
  const dosTime = (((d.getHours() & 0x1f) << 11) | ((d.getMinutes() & 0x3f) << 5) | ((d.getSeconds() / 2) & 0x1f)) & 0xffff;
  const dosDate = ((((d.getFullYear() - 1980) & 0x7f) << 9) | (((d.getMonth() + 1) & 0x0f) << 5) | (d.getDate() & 0x1f)) & 0xffff;

  for (const f of files) {
    const name = enc.encode(f.name);
    const data = f.data;
    const crc = crc32(data);
    const local = [...u32(0x04034b50), ...u16(20), ...u16(0), ...u16(0), ...u16(dosTime), ...u16(dosDate), ...u32(crc), ...u32(data.length), ...u32(data.length), ...u16(name.length), ...u16(0)];
    chunks.push(new Uint8Array(local), name, data);
    central.push({ name, crc, size: data.length, offset });
    offset += local.length + name.length + data.length;
  }

  const cdParts = [];
  let cdSize = 0;
  for (const c of central) {
    const h = [
      ...u32(0x02014b50),
      ...u16(20),
      ...u16(20),
      ...u16(0),
      ...u16(0),
      ...u16(dosTime),
      ...u16(dosDate),
      ...u32(c.crc),
      ...u32(c.size),
      ...u32(c.size),
      ...u16(c.name.length),
      ...u16(0),
      ...u16(0),
      ...u16(0),
      ...u16(0),
      ...u32(0),
      ...u32(c.offset),
    ];
    const hb = new Uint8Array(h);
    cdParts.push(hb, c.name);
    cdSize += hb.length + c.name.length;
  }
  const eocd = new Uint8Array([...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(central.length), ...u16(central.length), ...u32(cdSize), ...u32(offset), ...u16(0)]);

  const total = chunks.reduce((n, c) => n + c.length, 0) + cdSize + eocd.length;
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of chunks) {
    out.set(c, p);
    p += c.length;
  }
  for (const c of cdParts) {
    out.set(c, p);
    p += c.length;
  }
  out.set(eocd, p);
  return out;
}

// ------------------------------------------------------------------ XLSX ---
function xmlEsc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '');
}

function colName(i) {
  let s = '';
  i += 1;
  while (i > 0) {
    const r = (i - 1) % 26;
    s = String.fromCharCode(65 + r) + s;
    i = Math.floor((i - 1) / 26);
  }
  return s;
}

function sheetXml(rows) {
  const xml = rows
    .map((row, ri) => {
      const cells = row
        .map((val, ci) => {
          const ref = `${colName(ci)}${ri + 1}`;
          const text = xmlEsc(val === null || val === undefined ? '' : String(val));
          return `<c r="${ref}" t="inlineStr"><is><t xml:space="preserve">${text}</t></is></c>`;
        })
        .join('');
      return `<row r="${ri + 1}">${cells}</row>`;
    })
    .join('');
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>${xml}</sheetData></worksheet>`;
}

export function reportToXlsx(report) {
  const summary = [
    ['Field', 'Value'],
    ['URL', report.url],
    ['Grade', report.grade === null ? notScoredLabel(report) : report.grade],
    ['Score', report.score === null ? '' : String(report.score)],
    ['Mode', report.mode],
    ['Scanned at', report.finishedAt],
    ['Protocol era', report.protocol.era || ''],
    ['Protocol version', report.protocol.version || ''],
    ['Server info', report.protocol.serverInfo ? JSON.stringify(report.protocol.serverInfo) : ''],
    ['Session issued', report.protocol.sessionIssued ? 'yes' : 'no'],
    ['Critical', String(report.counts.critical || 0)],
    ['High', String(report.counts.high || 0)],
    ['Medium', String(report.counts.medium || 0)],
    ['Low', String(report.counts.low || 0)],
    ['Info', String(report.counts.info || 0)],
  ];
  const findings = [['Severity', 'Finding id', 'Title', 'Category', 'Confidence', 'Summary', 'Evidence', 'Remediation', 'Knowledge base']];
  for (const f of report.findings) {
    findings.push([f.severity, f.id, f.title, f.category, f.confidence, f.summary, f.evidence.join('\n'), f.remediation.join('\n'), f.kb.join(', ')]);
  }
  const tools = [['Tool', 'Description', 'Annotations']];
  for (const t of report.inventory.tools) {
    tools.push([t.name, t.description || '', t.annotations ? JSON.stringify(t.annotations) : 'none']);
  }
  const sheets = [
    { name: 'Summary', rows: summary },
    { name: 'Findings', rows: findings },
    { name: 'Tools', rows: tools },
  ];

  const files = [];
  const now = new Date();
  files.push({
    name: 'docProps/core.xml',
    data: enc.encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>MCP Lens report</dc:title><dcterms:created xsi:type="dcterms:W3CDTF">${now.toISOString()}</dcterms:created></cp:coreProperties>`,
    ),
  });
  files.push({
    name: '[Content_Types].xml',
    data: enc.encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>${sheets.map((s, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('')}<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>`,
    ),
  });
  files.push({
    name: '_rels/.rels',
    data: enc.encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>`,
    ),
  });
  files.push({
    name: 'xl/workbook.xml',
    data: enc.encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>${sheets.map((s, i) => `<sheet name="${xmlEsc(s.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('')}</sheets></workbook>`,
    ),
  });
  files.push({
    name: 'xl/_rels/workbook.xml.rels',
    data: enc.encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${sheets.map((s, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('')}<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`,
    ),
  });
  files.push({
    name: 'xl/styles.xml',
    data: enc.encode(
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs><cellXfs count="1"><xf xfId="0"/></cellXfs></styleSheet>`,
    ),
  });
  sheets.forEach((s, i) => files.push({ name: `xl/worksheets/sheet${i + 1}.xml`, data: enc.encode(sheetXml(s.rows)) }));
  return buildZip(files);
}

// ------------------------------------------------------------------- PDF ---
function pdfEsc(s) {
  return String(s ?? '')
    .replace(/[^\x20-\x7e\n]/g, '?')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapLine(text, width) {
  const out = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    let line = '';
    for (const word of raw.split(/\s+/)) {
      if (!word) continue;
      if ((line + ' ' + word).trim().length <= width) {
        line = (line ? line + ' ' : '') + word;
      } else {
        if (line) out.push(line);
        let w = word;
        while (w.length > width) {
          out.push(w.slice(0, width));
          w = w.slice(width);
        }
        line = w;
      }
    }
    out.push(line);
  }
  return out;
}

export function reportToPdf(report) {
  const PAGE_W = 595;
  const PAGE_H = 842;
  const M = 48;
  const LH = 13.2;
  const size = 9.5;
  const lines = [];
  const push = (text, opts = {}) => {
    const w = opts.width || Math.floor((PAGE_W - 2 * M) / (size * 0.5));
    for (const l of wrapLine(text, w)) lines.push({ text: l, size: opts.size || size, bold: Boolean(opts.bold), gap: opts.gap || 0 });
  };

  push('MCP Lens report', { size: 20, bold: true, gap: 6 });
  push(report.url, { size: 11, gap: 4 });
  push(report.grade === null ? `${notScoredLabel(report)}   critical ${report.counts.critical || 0}  high ${report.counts.high || 0}  medium ${report.counts.medium || 0}  low ${report.counts.low || 0}  info ${report.counts.info || 0}` : `Grade ${report.grade} (${report.score}/100)   critical ${report.counts.critical || 0}  high ${report.counts.high || 0}  medium ${report.counts.medium || 0}  low ${report.counts.low || 0}  info ${report.counts.info || 0}`, { bold: true, gap: 2 });
  if (report.protocol.serverInfo) push(`Server: ${JSON.stringify(report.protocol.serverInfo)}   Protocol: ${report.protocol.version || 'unknown'} (${report.protocol.era || 'legacy'})`);
  push(`Mode: ${report.mode}   Scanned: ${report.finishedAt}   Tools: ${report.inventory.tools.length}`, { gap: 8 });

  for (const f of report.findings) {
    push(`[${f.severity.toUpperCase()}] ${f.title} (${f.id})`, { size: 11, bold: true, gap: 2 });
    push(f.summary);
    if (f.evidence.length) {
      push('Evidence:', { bold: true });
      f.evidence.slice(0, 5).forEach((e) => push('  ' + e.replace(/\s+/g, ' ').slice(0, 400)));
    }
    if (f.remediation.length) {
      push('Remediation:', { bold: true });
      f.remediation.forEach((r) => push('  - ' + r));
    }
    if (f.kb.length) push('Knowledge base: ' + f.kb.join(', '));
    push('', { gap: 6 });
  }
  if (report.inventory.tools.length) {
    push('Tool inventory', { size: 12, bold: true, gap: 3 });
    for (const t of report.inventory.tools) push(`${t.name}: ${(t.description || '').replace(/\s+/g, ' ').slice(0, 300)}`);
    push('', { gap: 4 });
  }
  if (report.notTested.length) {
    push('Not tested (browser mode)', { size: 11, bold: true, gap: 2 });
    report.notTested.forEach((n) => push('  - ' + n));
  }

  // paginate
  const pages = [];
  let cur = [];
  let y = PAGE_H - M;
  for (const item of lines) {
    const h = item.size + item.gap;
    if (y - h < M) {
      pages.push(cur);
      cur = [];
      y = PAGE_H - M;
    }
    y -= h;
    cur.push({ ...item, x: M, y });
  }
  if (cur.length || !pages.length) pages.push(cur);

  const objects = [];
  const addObj = (body) => {
    objects.push(body);
    return objects.length;
  };
  // reserve ids: 1 catalog, 2 pages, 3 font regular, 4 font bold; then pages
  addObj(null); // 1 catalog placeholder
  addObj(null); // 2 pages placeholder
  addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  const pageIds = [];
  for (const page of pages) {
    let stream = '';
    for (const l of page) {
      stream += `BT /F${l.bold ? 2 : 1} ${l.size.toFixed(1)} Tf ${l.x} ${l.y.toFixed(1)} Td (${pdfEsc(l.text)}) Tj ET\n`;
    }
    const contentId = addObj(`<< /Length ${enc.encode(stream).length} >>\nstream\n${stream}endstream`);
    const pageId = addObj(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentId} 0 R >>`);
    pageIds.push(pageId);
  }
  objects[0] = '<< /Type /Catalog /Pages 2 0 R >>';
  objects[1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>`;

  let pdf = '%PDF-1.4\n';
  const offsets = [];
  objects.forEach((body, i) => {
    offsets.push(enc.encode(pdf).length);
    pdf += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xrefStart = enc.encode(pdf).length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) pdf += `${String(off).padStart(10, '0')} 00000 n \n`;
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`;
  return enc.encode(pdf);
}

// ------------------------------------------------------------------ HTML ---
function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function reportToHtml(report) {
  const rows = report.findings
    .map(
      (f) => `<section class="f sev-${escHtml(f.severity)}">
<h3><span class="sev">${escHtml(f.severity)}</span> ${escHtml(f.title)} <code>${escHtml(f.id)}</code></h3>
<p>${escHtml(f.summary)}</p>
${f.evidence.length ? `<h4>Evidence</h4><pre>${escHtml(f.evidence.join('\n'))}</pre>` : ''}
${f.remediation.length ? `<h4>Remediation</h4><ul>${f.remediation.map((r) => `<li>${escHtml(r)}</li>`).join('')}</ul>` : ''}
<p class="kb">Knowledge base: ${escHtml(f.kb.join(', '))}</p>
</section>`,
    )
    .join('\n');
  const tools = report.inventory.tools
    .map((t) => `<tr><td><code>${escHtml(t.name)}</code></td><td>${escHtml(t.description || '')}</td><td>${escHtml(t.annotations ? JSON.stringify(t.annotations) : 'none')}</td></tr>`)
    .join('');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP Lens report: ${escHtml(report.url)}</title>
<style>body{font:15px/1.55 system-ui,sans-serif;max-width:900px;margin:30px auto;padding:0 18px;color:#111}h1{font-size:24px;margin:0 0 4px}code,pre{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}pre{background:#f4f5f7;padding:10px;overflow:auto;border-radius:6px}.meta{color:#555;margin:0 0 16px}.f{border:1px solid #ddd;border-left:4px solid #999;border-radius:6px;padding:12px 16px;margin:12px 0}.sev-high,.sev-critical{border-left-color:#c0392b}.sev-medium{border-left-color:#c98a00}.sev-low{border-left-color:#2f6fa8}.sev{display:inline-block;text-transform:uppercase;font-size:11px;letter-spacing:.05em;border:1px solid #bbb;border-radius:99px;padding:1px 8px;margin-right:6px}.kb{color:#666;font-size:12.5px}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f4f5f7}</style></head>
<body><h1>MCP Lens report</h1><p class="meta">${escHtml(report.url)} · ${report.grade === null ? escHtml(notScoredLabel(report)) : `Grade <b>${escHtml(report.grade)}</b> (${escHtml(report.score)}/100)`} · critical ${report.counts.critical || 0} high ${report.counts.high || 0} medium ${report.counts.medium || 0} low ${report.counts.low || 0} info ${report.counts.info || 0} · scanned ${escHtml(report.finishedAt)} (${escHtml(report.mode)} mode)</p>
${rows}
<h2>Tool inventory (${report.inventory.tools.length})</h2>
<table><thead><tr><th>Name</th><th>Description</th><th>Annotations</th></tr></thead><tbody>${tools}</tbody></table>
${report.notTested.length ? `<h2>Not tested</h2><ul>${report.notTested.map((n) => `<li>${escHtml(n)}</li>`).join('')}</ul>` : ''}
<p class="meta">Generated by MCP Lens, https://ai-anant.github.io/mcp-lens/</p></body></html>`;
}
