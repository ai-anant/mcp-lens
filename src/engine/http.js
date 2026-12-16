// Minimal JSON-RPC 2.0 over Streamable HTTP client.
// Works with any fetch implementation (browser fetch or Node's fetch).

export function sseMessages(text) {
  const out = [];
  // SSE events are separated by a blank line; each event may have several "data:" lines.
  const events = text.split(/\r?\n\r?\n/);
  for (const ev of events) {
    const dataLines = ev
      .split(/\r?\n/)
      .filter((l) => l.startsWith('data:'))
      .map((l) => l.slice(5).trimStart());
    if (!dataLines.length) continue;
    const payload = dataLines.join('\n');
    try {
      out.push(JSON.parse(payload));
    } catch {
      /* ignore non-JSON keepalive events */
    }
  }
  return out;
}

function pickResponse(parsed, id) {
  const list = Array.isArray(parsed) ? parsed : [parsed];
  return (
    list.find((m) => m && typeof m === 'object' && m.id === id) ||
    list.find((m) => m && typeof m === 'object' && ('result' in m || 'error' in m)) ||
    null
  );
}

export function parseRpcBody(contentType, text, id) {
  const ct = (contentType || '').toLowerCase();
  if (ct.includes('text/event-stream')) {
    const msgs = sseMessages(text);
    const match = msgs.find((m) => m && m.id === id);
    return { message: match || msgs[Math.min(1, msgs.length - 1)] || null, messages: msgs, kind: 'sse' };
  }
  try {
    const parsed = JSON.parse(text);
    return { message: pickResponse(parsed, id), messages: Array.isArray(parsed) ? parsed : [parsed], kind: 'json' };
  } catch {
    return { message: null, messages: [], kind: 'unparsed' };
  }
}

export function collectHeaders(res) {
  const headers = {};
  try {
    res.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
  } catch {
    /* some fetch impls lack forEach */
  }
  return headers;
}

/**
 * Send one JSON-RPC request or notification.
 * Returns { ok, status, headers, contentType, text, message, error, networkError }
 */
export async function rpc(url, opts) {
  let {
    method,
    params,
    id,
    sessionId,
    protocolVersion,
    extraHeaders,
    fetchImpl = fetch,
    timeoutMs = 12000,
    rawBody,
    modern = false,
    name,
  } = opts;

  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  };
  if (modern) {
    // 2026-07-28 stateless protocol: version and client capabilities travel in
    // _meta on every request, plus the Mcp-Method / Mcp-Name metadata headers.
    headers['MCP-Protocol-Version'] = MODERN_VERSION;
    if (method) headers['Mcp-Method'] = method;
    if (name) headers['Mcp-Name'] = name;
    params = {
      ...(params || {}),
      _meta: {
        ...((params && params._meta) || {}),
        'io.modelcontextprotocol/protocolVersion': MODERN_VERSION,
        'io.modelcontextprotocol/clientInfo': CLIENT_INFO,
        'io.modelcontextprotocol/clientCapabilities': {},
      },
    };
  } else {
    if (sessionId) headers['Mcp-Session-Id'] = sessionId;
    if (protocolVersion) headers['MCP-Protocol-Version'] = protocolVersion;
  }
  if (extraHeaders) Object.assign(headers, extraHeaders);

  const payload =
    rawBody !== undefined
      ? rawBody
      : JSON.stringify({
          jsonrpc: '2.0',
          ...(id !== undefined ? { id } : {}),
          method,
          ...(params !== undefined ? { params } : {}),
        });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers,
      body: payload,
      signal: controller.signal,
      redirect: 'follow',
      mode: 'cors',
      credentials: 'omit',
    });
    const text = await res.text();
    const contentType = res.headers.get('content-type') || '';
    let parsed = { message: null, messages: [], kind: 'none' };
    if (id !== undefined) parsed = parseRpcBody(contentType, text, id);
    else if (contentType.includes('json')) {
      try {
        parsed = { message: JSON.parse(text), messages: [JSON.parse(text)], kind: 'json' };
      } catch {
        /* notification responses are often empty */
      }
    }
    return {
      ok: res.ok,
      status: res.status,
      headers: collectHeaders(res),
      contentType,
      text,
      message: parsed.message,
      messages: parsed.messages,
      parseKind: parsed.kind,
      error: null,
      networkError: null,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      headers: {},
      contentType: '',
      text: '',
      message: null,
      messages: [],
      error: null,
      networkError: {
        name: err && err.name,
        message: err && err.message ? String(err.message) : String(err),
      },
    };
  } finally {
    clearTimeout(timer);
  }
}

export const PROTOCOL_VERSION = '2025-06-18';

export const MODERN_VERSION = '2026-07-28';

export const CLIENT_INFO = { name: 'mcp-lens', version: '0.1.0' };

export function initializeParams(protocolVersion = PROTOCOL_VERSION) {
  return {
    protocolVersion,
    capabilities: {},
    clientInfo: CLIENT_INFO,
  };
}
