// Core scan engine shared by the browser UI and the Node CLI.
// Everything here works with a plain fetch implementation so the same checks
// run in both environments. Checks that need to forge headers (Origin, invalid
// session ids, malformed bodies) are only run in CLI mode, because browsers
// do not let a page set those headers.

import { rpc, initializeParams, PROTOCOL_VERSION, MODERN_VERSION } from './http.js';
import { scanText, classifyTool, normalizeToolName, DESTRUCTIVE_WORDS } from './analysis.js';

const SEVERITY_WEIGHT = { critical: 40, high: 20, medium: 8, low: 3, info: 0 };
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const KNOWN_VERSIONS = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25', '2026-07-28', '2026-07-28'];

export const MODES = ['browser', 'cli'];

function sevRank(s) {
  return SEVERITY_ORDER[s] ?? 9;
}

function fmtHeaders(h) {
  return Object.entries(h || {})
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
}

function look(status, headers) {
  const h = headers || {};
  const out = { status, headers: h };
  const pick = ['access-control-allow-origin', 'access-control-allow-credentials', 'access-control-allow-methods', 'access-control-allow-headers', 'access-control-expose-headers', 'mcp-session-id', 'www-authenticate', 'content-type', 'server', 'strict-transport-security', 'x-content-type-options', 'x-powered-by'];
  return JSON.stringify(Object.fromEntries(pick.filter((k) => k in h).map((k) => [k, h[k]])));
}

function parseAuthChallenge(header) {
  const out = { scheme: null, params: {} };
  if (!header) return out;
  const m = String(header).match(/^(\w+)\s*(.*)$/);
  if (m) {
    out.scheme = m[1];
    const params = m[2] || '';
    const re = /([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^\s,]+))/g;
    let mm;
    while ((mm = re.exec(params))) out.params[mm[1]] = mm[2] !== undefined ? mm[2] : mm[3];
  }
  return out;
}

function leakHits(text) {
  const s = String(text || '');
  const pats = [
    ['stack frame', /\bat\s+[\w$.<>]+\s*\(/],
    ['python traceback', /Traceback \(most recent call last\)/],
    ['internal file path', /(?:\/home\/|\/app\/|\/srv\/|\/var\/|\/usr\/src\/|C:\\\\|node_modules\/)/],
    ['source line reference', /\.(?:js|mjs|cjs|py|ts|go):\d+/],
    ['framework name', /\b(Express|FastAPI|Flask|Django|Starlette|Koa|Hono|Actix|Gin)\b/],
  ];
  const hits = [];
  for (const [label, re] of pats) {
    const m = s.match(re);
    if (m) hits.push(`${label}: ${m[0].slice(0, 120)}`);
  }
  return hits;
}

function schemaText(schema) {
  const parts = [];
  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    if (typeof node.description === 'string') parts.push(node.description);
    if (typeof node.title === 'string') parts.push(node.title);
    if (node.properties) for (const v of Object.values(node.properties)) walk(v);
    if (node.items) walk(node.items);
    if (node.anyOf) for (const v of node.anyOf) walk(v);
    if (node.oneOf) for (const v of node.oneOf) walk(v);
  };
  walk(schema);
  return parts.join('\n');
}

export async function scan(opts) {
  const {
    url,
    mode = 'browser',
    fetchImpl = fetch,
    onProgress = () => {},
    timeoutMs = 12000,
    authHeader = null,
  } = opts || {};

  const startedAt = new Date().toISOString();
  let target;
  try {
    target = new URL(url);
  } catch {
    throw new Error('Enter a valid http(s) URL for the MCP endpoint');
  }
  if (!/^https?:$/.test(target.protocol)) throw new Error('Only http and https URLs are supported');

  const findings = [];
  const add = (f) => {
    findings.push({
      id: f.id,
      title: f.title,
      severity: f.severity,
      category: f.category || 'general',
      summary: f.summary || '',
      evidence: f.evidence || [],
      remediation: f.remediation || [],
      kb: f.kb || [],
      confidence: f.confidence || 'high',
      mode,
    });
    onProgress({ type: 'finding', id: f.id, title: f.title, severity: f.severity });
  };
  const progress = (step, message) => onProgress({ type: 'step', step, message });

  const state = {
    sessionId: null,
    sessionRequired: null,
    serverInfo: null,
    instructions: null,
    protocolVersion: null,
    tools: [],
    resources: [],
    prompts: [],
    authNone: false,
    reachable: false,
    outcome: 'scanned',
    httpStatus: 0,
    headers: {},
  };
  const extra = authHeader ? { Authorization: authHeader } : null;

  const F = (id, title, severity, category, summary, evidence, remediation, kb, confidence) =>
    add({ id, title, severity, category, summary, evidence, remediation, kb, confidence });

  // ---------------------------------------------------------------- URL ----
  progress('url', `Auditing ${target.origin}${target.pathname}`);
  if (target.protocol === 'http:') {
    F(
      'tls-missing',
      'MCP endpoint is served over plain HTTP',
      'high',
      'transport',
      'Traffic to the MCP endpoint is unencrypted. Credentials, tool arguments and tool results all travel in cleartext, and a browser page served over HTTPS cannot connect to this endpoint at all because of mixed-content blocking.',
      [`endpoint: ${url}`],
      [
        'Terminate TLS in front of the MCP server (reverse proxy or managed ingress) and redirect all HTTP requests to HTTPS.',
        'If the endpoint is localhost-only, keep it bound to the loopback interface and reach it through a local bridge rather than exposing plain HTTP beyond the host.',
        'Set Strict-Transport-Security on the HTTPS listener once TLS is in place.',
      ],
      ['tls-transport'],
      'high',
    );
  }
  if (target.username || target.password) {
    F(
      'credentials-in-url',
      'Credentials embedded in the URL',
      'medium',
      'transport',
      'The URL contains userinfo. These credentials leak into browser history, proxy logs, and Referer headers, and are visible to anyone who sees the URL.',
      [`url: ${target.origin}${target.pathname}`],
      ['Remove credentials from the URL and send them in an Authorization header instead.', 'Rotate the exposed credential if it has been shared.'],
      ['tls-transport', 'mcp-auth'],
      'high',
    );
  }
  if (/^(localhost|127\.|0\.0\.0\.0|\[::1\])/.test(target.hostname)) {
    F(
      'loopback-endpoint',
      'Endpoint targets a loopback address',
      'info',
      'transport',
      'The target is a loopback address. From a hosted scanner this will be unreachable; a locally running server may be reachable from the user browser via localhost and is a common DNS-rebinding and local-access target.',
      [`host: ${target.hostname}`],
      ['Bind local MCP servers to 127.0.0.1 and validate Host and Origin headers so a web page or DNS rebinding cannot reach them.'],
      ['origin-validation'],
      'high',
    );
  }

  // ---------------------------------------------------------- initialize ---
  progress('initialize', 'Sending JSON-RPC initialize');
  const init = await rpc(url, {
    method: 'initialize',
    params: initializeParams(),
    id: 1,
    fetchImpl,
    timeoutMs,
    extraHeaders: extra,
  });
  state.httpStatus = init.status;
  state.headers = init.headers;
  if (!init.networkError) state.reachable = true;

  if (init.networkError) {
    if (mode === 'browser') {
      // Distinguish "blocked by CORS" from "unreachable".
      let reachable = false;
      try {
        await fetchImpl(url, { method: 'GET', mode: 'no-cors', credentials: 'omit', redirect: 'follow' });
        reachable = true;
      } catch {
        reachable = false;
      }
      if (reachable) {
        F(
          'cors-blocked',
          'Browser access blocked by CORS',
          'info',
          'transport',
          'The server is reachable, but the cross-origin request failed before the browser could read the response. That is either CORS headers missing/restrictive or a network policy. This does not mean the server is safe: non-browser clients ignore CORS. Run the CLI for header, Origin and session checks.',
          [`fetch error: ${JSON.stringify(init.networkError)}`, 'no-cors GET resolved, so the host is reachable'],
          ['If browser clients are supposed to use this server, expose the MCP headers in CORS and allow the client origin (see the CORS guidance in the knowledge section).'],
          ['cors-configuration'],
          'medium',
        );
      } else {
        F(
          'unreachable',
          'Endpoint did not respond',
          'info',
          'transport',
          'The request failed at the network layer. The host may be down, the path wrong, TLS invalid, or the address may be private to the auditor machine. From a browser page a plain-HTTP target is blocked outright as mixed content.',
          [`fetch error: ${JSON.stringify(init.networkError)}`, `url: ${url}`],
          ['Check the URL, TLS certificate and reachability from a machine that has network access to the server.'],
          ['tls-transport'],
          'low',
        );
      }
      state.outcome = 'error';
      return finish({ url, mode, startedAt, findings, state, progress });
    }
    F(
      'unreachable',
      'Endpoint did not respond',
      'info',
      'transport',
      'The request failed at the network layer. The host may be down, the path wrong, or the TLS certificate may be invalid.',
      [`fetch error: ${JSON.stringify(init.networkError)}`, `url: ${url}`],
      ['Check the URL, TLS certificate and reachability from the machine that will run the audit.'],
      ['tls-transport'],
      'high',
    );
    return finish({ url, mode, startedAt, findings, state, progress });
  }

  // Era detection. Legacy revisions (<= 2025-11-25) start with initialize.
  // The 2026-07-28 revision is stateless: there is no initialize, and servers
  // MUST implement server/discover, with version and capabilities in _meta.
  let modern = null;
  const legacyOk = init.status === 200 && init.message && init.message.result && !init.message.error;
  if (!legacyOk && init.status !== 401 && init.status !== 403) {
    progress('initialize', 'No legacy initialize. Trying the 2026-07-28 stateless discovery');
    const disc = await rpc(url, { method: 'server/discover', id: 1, modern: true, fetchImpl, timeoutMs, extraHeaders: extra });
    if (!disc.networkError && disc.status === 200 && disc.message && disc.message.result && Array.isArray(disc.message.result.supportedVersions)) {
      modern = disc;
      state.era = 'modern';
      state.protocolVersion = MODERN_VERSION;
      const dr = disc.message.result;
      state.serverInfo = (dr._meta && dr._meta['io.modelcontextprotocol/serverInfo']) || dr.serverInfo || null;
      state.instructions = typeof dr.instructions === 'string' ? dr.instructions : null;
      state.httpStatus = disc.status;
      state.headers = disc.headers;
    }
  }

  if (init.status === 401 || init.status === 403) {
    state.outcome = 'blocked';
    const challenge = parseAuthChallenge(init.headers['www-authenticate']);
    state.authChallenge = challenge;
    const isOriginRefusal = init.status === 403 && !init.headers['www-authenticate'];
    if (isOriginRefusal) {
      F(
        'access-denied',
        'Server refused the request (HTTP 403)',
        'info',
        'origin',
        'The server answered 403 without an authentication challenge. In a browser this usually means Origin validation rejected this page (the server allows only its own client origins), or a WAF blocked the cross-origin request. A 403 here is the correct posture for a server that does not want arbitrary browser origins; it also means this page cannot audit it. No grade is given because nothing was inspected.',
        [`status: ${init.status}`, `origin sent by the browser: the page origin`, `www-authenticate: (absent)`, `headers: ${fmtHeaders(init.headers)}`],
        ['Use the CLI from a trusted network position; it sends a controlled Origin and can read the response headers.', 'If this server is meant to serve browser clients, check its Origin allowlist; otherwise leave it closed.'],
        ['origin-validation'],
        'medium',
      );
    } else {
      F(
        'auth-required',
        'Endpoint requires authentication',
        'info',
        'auth',
        'The server refused an unauthenticated initialize. That is the expected posture for a server that holds private data.',
        [`status: ${init.status}`, `www-authenticate: ${init.headers['www-authenticate'] || '(missing)'}`],
        ['To enumerate tools behind auth, supply a bearer token in the auditor (CLI --token) and re-run.'],
        ['mcp-auth'],
        'high',
      );
    }
    if (!init.headers['www-authenticate']) {
      F(
        'auth-challenge-missing',
        '401 response has no WWW-Authenticate challenge',
        'low',
        'auth',
        'An authentication challenge without WWW-Authenticate leaves clients with no machine-readable way to discover how to authenticate, and no way to locate the OAuth protected resource metadata.',
        [`status: ${init.status}`, `headers:\n${fmtHeaders(init.headers)}`],
        ['Return a WWW-Authenticate: Bearer header with a resource_metadata parameter pointing at the RFC 9728 metadata document.'],
        ['mcp-auth'],
        'high',
      );
    }
    let prmUrl = challenge.params.resource_metadata || null;
    if (!prmUrl) {
      prmUrl = `${target.origin}/.well-known/oauth-protected-resource`;
      if (target.pathname && target.pathname !== '/') {
        prmUrl += target.pathname.replace(/\/$/, '');
      }
    }
    try {
      const prmRes = await fetchImpl(prmUrl, { method: 'GET', headers: { Accept: 'application/json' }, credentials: 'omit', redirect: 'follow' });
      if (prmRes.ok) {
        const prm = await prmRes.json();
        state.prm = { url: prmUrl, data: prm };
        const problems = [];
        if (!prm.resource) problems.push('resource');
        if (!Array.isArray(prm.authorization_servers) || !prm.authorization_servers.length) problems.push('authorization_servers');
        if (prm.resource && prm.resource.replace(/\/$/, '') !== (target.origin + target.pathname.replace(/\/$/, ''))) {
          problems.push('resource does not match the endpoint URL');
        }
        try {
          const prmOrigin = new URL(prmUrl).origin;
          if (prmOrigin !== target.origin) {
            F(
              'prm-cross-origin',
              'Protected resource metadata is hosted on a different origin',
              'low',
              'auth',
              'The resource metadata document comes from an origin other than the MCP endpoint. That is allowed by the specification, but the client now trusts a second origin with authority over where to authenticate. Verify the host before following it.',
              [`endpoint origin: ${target.origin}`, `metadata origin: ${prmOrigin}`, `metadata url: ${prmUrl}`],
              ['Prefer serving the metadata from the MCP server origin. If it must live elsewhere, confirm the host is the intended authorization service and note it in client configuration.'],
              ['mcp-auth'],
              'high',
            );
          }
        } catch {
          /* bad URL already handled by fetch failure */
        }
        const asList = Array.isArray(prm.authorization_servers) ? prm.authorization_servers : [];
        const insecureAs = asList.filter((u) => {
          try {
            const x = new URL(u);
            const local = /^(localhost|127\.|\[::1\])/.test(x.hostname);
            return x.protocol === 'http:' && !local;
          } catch {
            return true;
          }
        });
        const privateAs = asList.filter((u) => {
          try {
            const h = new URL(u).hostname;
            return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.)/.test(h);
          } catch {
            return false;
          }
        });
        if (insecureAs.length || privateAs.length) {
          F(
            'prm-untrusted-as',
            'Authorization server metadata points to an insecure or private destination',
            'medium',
            'auth',
            'The protected resource metadata names an authorization server over plain http or on a private address. A client that follows the metadata without checking the scheme and address can be directed at a plaintext or internal endpoint. This is the discovery path abused in MCPSTG-GW-04 and in CVE-2025-6514.',
            [`authorization_servers: ${JSON.stringify(asList)}`, `insecure: ${insecureAs.join(', ') || 'none'}`, `private address: ${privateAs.join(', ') || 'none'}`],
            ['List authorization servers over https on a public, intended host; keep plain http for loopback development only.', 'Clients must allowlist http/https and block private, loopback and link-local destinations before fetching metadata, including after redirects.'],
            ['mcp-auth'],
            'medium',
          );
        }

        if (problems.length) {
          F(
            'prm-incomplete',
            'OAuth protected resource metadata is incomplete',
            'medium',
            'auth',
            'The protected resource metadata document (RFC 9728) is missing fields or declares a resource that does not match the endpoint. Clients relying on it will not know which authorization server to use or which audience a token is meant for.',
            [`metadata url: ${prmUrl}`, `fields: ${JSON.stringify(prm)}`, `problems: ${problems.join('; ')}`],
            ['Publish a complete protected resource metadata document: resource (exact server URL), authorization_servers, and bearer_methods_supported.', 'Make resource match the endpoint origin and path so tokens are audience-bound.'],
            ['mcp-auth', 'token-passthrough'],
            'high',
          );
        }
      } else if (mode === 'cli') {
        F(
          'prm-missing',
          'Protected resource metadata is not published',
          'medium',
          'auth',
          'The server requires a bearer token but the RFC 9728 metadata document was not found at the well-known URL or at the URL advertised in WWW-Authenticate.',
          [`metadata url: ${prmUrl}`, `status: ${prmRes.status}`],
          ['Publish /.well-known/oauth-protected-resource (per RFC 9728) and point at it from the WWW-Authenticate resource_metadata parameter.'],
          ['mcp-auth'],
          'medium',
        );
      }
    } catch (e) {
      if (mode === 'cli') {
        F(
          'prm-fetch-failed',
          'Could not fetch protected resource metadata',
          'low',
          'auth',
          'The metadata fetch failed. The document may be missing or blocked by the host.',
          [`metadata url: ${prmUrl}`, `error: ${e && e.message}`],
          ['Publish the RFC 9728 metadata document and make it readable without credentials.'],
          ['mcp-auth'],
          'low',
        );
      }
    }
    return finish({ url, mode, startedAt, findings, state, progress });
  }

  if (!modern && init.status !== 200) {
    if (init.status === 404 || init.status === 405) {
      F(
        'endpoint-not-mcp',
        'Endpoint did not answer the MCP initialize call',
        'info',
        'protocol',
        'The endpoint answered, but with an HTTP status that suggests it is not a Streamable HTTP MCP endpoint, or the path is wrong.',
        [`status: ${init.status}`, `content-type: ${init.headers['content-type'] || '(none)'}`, `body: ${init.text.slice(0, 300)}`],
        ['Confirm the MCP endpoint path, usually /mcp or /sse for legacy HTTP+SSE servers.'],
        ['mcp-protocol'],
        'high',
      );
    } else {
      F(
        'initialize-failed',
        `Initialize returned HTTP ${init.status}`,
        'medium',
        'protocol',
        'The server rejected the MCP initialize handshake. The body may explain why, but the fact that a well-formed initialize fails is itself worth checking.',
        [`status: ${init.status}`, `body: ${init.text.slice(0, 300)}`],
        ['Check that the endpoint implements Streamable HTTP (POST JSON-RPC with Accept: application/json, text/event-stream).'],
        ['mcp-protocol'],
        'medium',
      );
    }
    return finish({ url, mode, startedAt, findings, state, progress });
  }

  // Parse initialize result
  if (!modern && (!init.message || !('result' in init.message || 'error' in init.message))) {
    F(
      'initialize-unparseable',
      'Initialize response was not a JSON-RPC message',
      'medium',
      'protocol',
      'The server returned HTTP 200 but the body could not be parsed as a JSON-RPC response. This often means an HTML login page, a proxy error page, or a non-MCP service.',
      [`status: ${init.status}`, `content-type: ${init.headers['content-type'] || '(none)'}`, `body: ${init.text.slice(0, 300)}`],
      ['Return a JSON-RPC 2.0 response to initialize, with Content-Type application/json or text/event-stream.'],
      ['mcp-protocol'],
      'high',
    );
    state.outcome = 'error';
    return finish({ url, mode, startedAt, findings, state, progress });
  }
  if (!modern && init.message && init.message.error) {
    F(
      'initialize-error',
      `Initialize returned a JSON-RPC error (${init.message.error.code})`,
      'medium',
      'protocol',
      'The server answered with a JSON-RPC error to the initialize method.',
      [`error: ${JSON.stringify(init.message.error).slice(0, 400)}`],
      ['Check the error message for the missing capability or parameter, and align the server with the Streamable HTTP transport spec.'],
      ['mcp-protocol'],
      'high',
    );
    state.outcome = 'error';
    return finish({ url, mode, startedAt, findings, state, progress });
  }

  state.authNone = true;
  if (modern) {
    state.modern = true;
    if (state.serverInfo) {
      // already set from DiscoverResult
    }
  } else {
    state.era = 'legacy';
    const ir = init.message.result || {};
    state.protocolVersion = ir.protocolVersion || null;
    state.serverInfo = ir.serverInfo || null;
    state.instructions = typeof ir.instructions === 'string' ? ir.instructions : null;
  }
  const sid = modern ? null : init.headers['mcp-session-id'] || null;

  progress('session', modern ? 'Stateless era (2026-07-28): no protocol session to check' : 'Checking session handling');
  // ------------------------------------------------------------- session ---
  state.sessionId = sid;

  if (mode === 'browser' && !sid) {
    // Either stateless server, or the header exists but is not exposed.
    // The follow-up tools/list call settles it if it fails with 400 session error.
  }
  // Common request options: modern era ignores session and uses _meta headers.
  const base = () => ({
    fetchImpl,
    timeoutMs,
    extraHeaders: extra,
    modern: Boolean(modern),
    sessionId: modern ? undefined : sid || undefined,
    protocolVersion: modern ? MODERN_VERSION : state.protocolVersion || PROTOCOL_VERSION,
  });

  if (!modern) {
    await rpc(url, { method: 'notifications/initialized', ...base() });
  }

  progress('tools', 'Listing tools');
  const toolsRes = await rpc(url, { method: 'tools/list', params: {}, id: 2, ...base() });

  if (toolsRes.networkError) {
    if (mode === 'browser') {
      F(
        'cors-preflight-blocked',
        'Browser blocked after initialize: CORS preflight does not allow the MCP headers',
        'high',
        'cors',
        'Initialize succeeded, then the request that carries MCP-Protocol-Version (and, on stateful servers, Mcp-Session-Id) failed before reaching the server. The browser sends a CORS preflight for these headers and the server did not allow them, so every follow-up call is blocked. Static browser clients and browser-based MCP tooling cannot complete the handshake against this server. This is a real deployment bug for any browser client, and it also hid the tool list from this audit.',
        [`initialize: HTTP ${init.status}`, `tools/list error: ${JSON.stringify(toolsRes.networkError)}`, 'Preflight must allow MCP-Protocol-Version and Mcp-Session-Id in Access-Control-Allow-Headers and expose Mcp-Session-Id in Access-Control-Expose-Headers.'],
        [
          'Add Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version and Last-Event-ID to Access-Control-Allow-Headers on the preflight response and for allowed origins only.',
          'Add Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate.',
          'Re-run the scan from a browser after the change: the CLI cannot see this failure because curl and Node fetch do not enforce CORS.',
        ],
        ['cors-configuration', 'browser-session-handling'],
        'high',
      );
    } else {
      F('tools-list-network', 'tools/list request failed at the network layer', 'info', 'protocol', 'The follow-up request failed. Some servers close the connection after initialize.', [`error: ${JSON.stringify(toolsRes.networkError)}`], ['Check the server transport implementation for keep-alive and CORS handling.'], ['mcp-protocol'], 'medium');
    }
  } else if ((toolsRes.status === 400 || toolsRes.status === 404) && !toolsRes.message?.result) {
    const body = (toolsRes.text || '').toLowerCase();
    if (mode === 'browser' && /session/.test(body) && !sid) {
      F(
        'session-header-not-exposed',
        'Stateful server does not expose Mcp-Session-Id to browser JavaScript',
        'high',
        'cors',
        'The server requires a session id that it sends in a response header, but the header is not readable from a cross-origin page. The initialize call appears to work and every subsequent request fails. In browsers this shows up as a missing session id error even though the header is visible in DevTools.',
        [`initialize returned HTTP 200`, `tools/list status: ${toolsRes.status}`, `body: ${toolsRes.text.slice(0, 200)}`],
        ['Add Mcp-Session-Id to Access-Control-Expose-Headers on every MCP response.', 'Or move to a stateless transport, which is the direction the protocol has taken in newer revisions.'],
        ['cors-configuration'],
        'high',
      );
    } else {
      F(
        'tools-list-rejected',
        `tools/list rejected (HTTP ${toolsRes.status})`,
        'medium',
        'protocol',
        'The server accepted initialize but rejected tools/list. This can be a protocol state error, a session problem or an authorization check.',
        [`status: ${toolsRes.status}`, `body: ${(toolsRes.text || '').slice(0, 300)}`],
        ['Check session handling and that notifications/initialized was accepted before tools/list.'],
        ['mcp-protocol'],
        'medium',
      );
    }
  }
  if (toolsRes.message && toolsRes.message.result && Array.isArray(toolsRes.message.result.tools)) {
    state.tools = toolsRes.message.result.tools;
  }
  if (toolsRes.message && toolsRes.message.error) {
    state.toolsError = toolsRes.message.error;
  }

  progress('resources', 'Listing resources and prompts');
  const [resRes, promptsRes] = await Promise.all([
    rpc(url, { method: 'resources/list', params: {}, id: 3, ...base() }),
    rpc(url, { method: 'prompts/list', params: {}, id: 4, ...base() }),
  ]);
  if (resRes.message?.result?.resources) state.resources = resRes.message.result.resources;
  if (promptsRes.message?.result?.prompts) state.prompts = promptsRes.message.result.prompts;
  if (mode === 'browser' && /session/i.test(resRes.text || '') && !sid && toolsRes.status === 400) {
    // already reported via tools/list
  }

  // --------------------------------------------------- session assertions ---
  if (sid) {
    if (sid.length < 16) {
      F(
        'weak-session-id',
        'Short or low-entropy Mcp-Session-Id',
        'medium',
        'session',
        'Session identifiers must be unguessable. A short or predictable id lets another client resume or hijack the session.',
        [`mcp-session-id: ${sid}`, `length: ${sid.length}`],
        ['Generate session ids with at least 128 bits of entropy from a CSPRNG (for example UUIDv4 or 32 random bytes base64url).', 'Bind the session to the authenticated principal and reject ids that do not match.'],
        ['session-hijacking'],
        'medium',
      );
    }
    // Stateless-style session acceptance test: tools/list without any session
    const noSession = await rpc(url, { method: 'tools/list', params: {}, id: 21, fetchImpl, timeoutMs, extraHeaders: extra, protocolVersion: state.protocolVersion || PROTOCOL_VERSION });
    const served = noSession.message && Array.isArray(noSession.message.result?.tools);
    if (served) {
      F(
        'session-not-enforced',
        'Server issues a session id but serves requests without one',
        'medium',
        'session',
        'The server handed out an Mcp-Session-Id and then answered tools/list for a request that carried no session header at all. The spec requires stateful servers to reject requests without a valid session (400 Bad Request). If one client can act without a session, session binding to the authenticated user is probably not enforced either.',
        [`session issued: ${sid}`, 'tools/list without Mcp-Session-Id: HTTP ' + noSession.status + ' with tools'],
        ['Return 400 when a stateful request omits a valid Mcp-Session-Id.', 'If the server is meant to be stateless, do not issue session ids at all.'],
        ['session-hijacking'],
        'medium',
      );
    } else if (mode === 'cli' && noSession.status && noSession.status !== 400 && noSession.status !== 404 && noSession.status !== 401 && noSession.status !== 403) {
      // not a finding, just unusual
    }
  }

  if (state.protocolVersion && !KNOWN_VERSIONS.includes(state.protocolVersion)) {
    F(
      'protocol-version-unknown',
      `Server negotiated an unrecognised protocol version (${state.protocolVersion})`,
      'low',
      'protocol',
      'The version returned in initialize is not in the known MCP revision list. Check whether the server is implementing a draft or a custom variant.',
      [`protocolVersion: ${state.protocolVersion}`],
      ['Have the server echo a published revision of the MCP specification (for example 2025-06-18, 2025-11-25 or 2026-07-28).'],
      ['mcp-protocol'],
      'high',
    );
  }
  if (state.protocolVersion && state.protocolVersion < '2025-06-18') {
    F(
      'protocol-version-old',
      `Server is running an old MCP revision (${state.protocolVersion})`,
      'low',
      'protocol',
      'Older revisions predate the OAuth authorization model and the Streamable HTTP hardening guidance; the client and server may fall back to legacy HTTP+SSE.',
      [`protocolVersion: ${state.protocolVersion}`],
      ['Upgrade to a recent revision of the Streamable HTTP transport and the authorization framework.'],
      ['mcp-protocol'],
      'medium',
    );
  }

  // Browser: session header readable means CORS expose worked
  if (mode === 'browser' && sid) {
    state.sessionHeaderReadable = true;
  }

  // ---------------------------------------------------------- CLI probes ---
  if (mode === 'cli') {
    progress('probe', 'Probing Origin validation and CORS headers');
    const origin = 'https://mcp-lens-probe.example';
    const originProbe = await rpc(url, {
      method: modern ? 'server/discover' : 'initialize',
      params: modern ? {} : initializeParams(),
      id: 101,
      modern: Boolean(modern),
      fetchImpl,
      timeoutMs,
      extraHeaders: { Origin: origin, ...(authHeader ? { Authorization: authHeader } : {}) },
    });
    const oh = originProbe.headers || {};
    const acao = oh['access-control-allow-origin'];
    const acac = (oh['access-control-allow-credentials'] || '').toLowerCase();

    if (!originProbe.networkError) {
      if (originProbe.status === 200 || originProbe.status === 401) {
        F(
          'origin-validation-missing',
          'Server does not reject an invalid Origin header',
          'high',
          'cors',
          'A request carrying an arbitrary Origin from another site was processed instead of being rejected with 403. The MCP specification requires servers to validate Origin (for DNS-rebinding protection). A page on any domain can now talk to this server; if the server also lacks authentication, any website the victim visits can drive its tools.',
          [`sent Origin: ${origin}`, `response status: ${originProbe.status}`, `response headers: ${look(originProbe.status, oh)}`],
          ['Validate the Origin header on every request; allow only the origins of intended clients and return 403 otherwise.', 'For local servers, reject all browser Origins and require a non-browser client or an explicit allowlist.'],
          ['origin-validation', 'cors-configuration'],
          'high',
        );
      } else if (originProbe.status === 403) {
        // good: rejected
      }
    }

    if (acao === '*') {
      F(
        'cors-wildcard',
        'CORS allows any origin (*)',
        'high',
        'cors',
        'Access-Control-Allow-Origin is a wildcard. Any web page a user visits can read responses from this MCP server.',
        [`Origin: ${origin}`, `access-control-allow-origin: ${acao}`, `status: ${originProbe.status}`],
        ['Replace the wildcard with an explicit allowlist of client origins.', 'Do not rely on CORS as access control: add authentication and Origin validation.'],
        ['cors-configuration'],
        'high',
      );
    } else if (acao === origin) {
      F(
        'cors-origin-reflection',
        'CORS reflects any Origin header',
        'high',
        'cors',
        'The server echoed back whatever Origin was sent. That is equivalent to a wildcard: any site can make cross-origin reads.',
        [`Origin: ${origin}`, `access-control-allow-origin: ${acao}`, `status: ${originProbe.status}`],
        ['Validate Origin against an explicit allowlist before echoing it.', 'Add authentication and Origin validation rather than relying on CORS.'],
        ['cors-configuration'],
        'high',
      );
    }
    if (acac === 'true' && (acao === '*' || acao === origin)) {
      F(
        'cors-credentials',
        'CORS allows credentials from arbitrary origins',
        'critical',
        'cors',
        'The server sets Access-Control-Allow-Credentials: true together with a wildcard or reflected origin. Any website can send credentialed cross-origin requests and read the responses.',
        [`access-control-allow-origin: ${acao}`, `access-control-allow-credentials: ${acac}`],
        ['Remove the wildcard and reflect only allowlisted origins, or drop the credentials flag if cookies are not needed.'],
        ['cors-configuration'],
        'high',
      );
    }
    const probeServed = !originProbe.networkError && (originProbe.status === 200 || originProbe.status === 401);
    if (probeServed && (sid || oh['access-control-expose-headers'])) {
      const expose = (oh['access-control-expose-headers'] || '').toLowerCase();
      if (sid && !expose.split(/\s*,\s*/).includes('mcp-session-id')) {
        F(
          'session-header-not-exposed-cli',
          'Mcp-Session-Id is not in Access-Control-Expose-Headers',
          'high',
          'cors',
          'The stateful server sends Mcp-Session-Id but does not expose it in CORS, so browser JavaScript cannot read it and every follow-up request fails without a session.',
          [`expose-headers: ${oh['access-control-expose-headers'] || '(none)'}`],
          ['Add Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate.', 'Or switch to the stateless model introduced in the latest spec revision.'],
          ['cors-configuration'],
          'high',
        );
      }
    }

    // Preflight
    try {
      const pre = await fetchImpl(url, {
        method: 'OPTIONS',
        headers: { Origin: origin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type,authorization,mcp-session-id,mcp-protocol-version,accept' },
        credentials: 'omit',
      });
      state.preflight = { status: pre.status, headers: {} };
      pre.headers.forEach((v, k) => (state.preflight.headers[k.toLowerCase()] = v));
      const ph = state.preflight.headers;
      if (pre.status === 200 || pre.status === 204) {
        const allowed = (ph['access-control-allow-headers'] || '').toLowerCase();
        if (ph['access-control-allow-origin'] && !allowed.includes('mcp-session-id')) {
          F(
            'preflight-headers-restrictive',
            'CORS preflight does not allow the MCP session header',
            'medium',
            'cors',
            'The preflight response allows the origin but not Mcp-Session-Id in Access-Control-Allow-Headers, so browsers cannot send the session header.',
            [`access-control-allow-headers: ${ph['access-control-allow-headers'] || '(none)'}`],
            ['Add Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID and Authorization to Access-Control-Allow-Headers.'],
            ['cors-configuration'],
            'medium',
          );
        }
      }
    } catch {
      /* no preflight (simple request) is fine */
    }

    // Session validation probe (legacy era only; 2026-07-28 has no sessions)
    if (sid && !modern) {
      progress('probe', 'Testing invalid session handling');
      const bogus = 'mcp-lens-invalid-session-' + '0'.repeat(24);
      const bogusRes = await rpc(url, {
        method: 'tools/list',
        params: {},
        id: 102,
        sessionId: bogus,
        protocolVersion: state.protocolVersion || PROTOCOL_VERSION,
        fetchImpl,
        timeoutMs,
        extraHeaders: extra,
      });
      if (bogusRes.message && Array.isArray(bogusRes.message.result?.tools)) {
        F(
          'session-not-validated',
          'Server accepts an unknown session id',
          'high',
          'session',
          'A tools/list call with a made-up Mcp-Session-Id returned data. The server issues session ids but never validates them, so a session id is not a security boundary. Any caller can supply their own and, if sessions carry user state, reach another user state.',
          [`sent Mcp-Session-Id: ${bogus}`, `response: HTTP ${bogusRes.status} with ${bogusRes.message.result.tools.length} tools`],
          ['Validate Mcp-Session-Id against server-side session state and return 404/400 for unknown ids.', 'Bind sessions to the authenticated principal (OAuth subject), not just to a bearer token that may be shared.', 'Follow the session-hijacking mitigations in the MCP security best practices: do not use sessions as authentication.'],
          ['session-hijacking'],
          'high',
        );
      }
    }

    progress('probe', 'Sending malformed requests to check error handling');
    const malformed = await rpc(url, { rawBody: '{"jsonrpc": "2.0", "id": 103, "method": "', fetchImpl, timeoutMs, extraHeaders: { ...extra, ...(sid ? { 'Mcp-Session-Id': sid } : {}), ...(modern ? { 'MCP-Protocol-Version': MODERN_VERSION, 'Mcp-Method': 'tools/list' } : {}) } });
    const malformedLeaks = leakHits(malformed.text);
    const unknownMethod = await rpc(url, { method: 'mcp-lens/unknownMethod', id: 104, modern: Boolean(modern), sessionId: modern ? undefined : sid || undefined, fetchImpl, timeoutMs, extraHeaders: extra });
    const unknownLeaks = leakHits(unknownMethod.text);
    if (malformedLeaks.length || unknownLeaks.length) {
      F(
        'error-detail-leak',
        'Error responses leak stack traces or internal details',
        'medium',
        'error-handling',
        'Malformed or unknown JSON-RPC requests produced error bodies that contain stack frames, file paths, source line numbers or framework names. This hands an attacker implementation details and file layout.',
        [
          `malformed request status: ${malformed.status}`,
          `malformed leaks: ${malformedLeaks.join('; ') || 'none'}`,
          `unknown method leaks: ${unknownLeaks.join('; ') || 'none'}`,
          `sample: ${(malformed.text || unknownMethod.text || '').slice(0, 240)}`,
        ],
        ['Return JSON-RPC errors with a generic message and a code (-32700 parse error, -32601 method not found).', 'Log stack traces server-side; never send them in the response.'],
        ['error-handling'],
        'high',
      );
    } else if (malformed.status === 200 && malformed.message?.result) {
      F(
        'malformed-request-accepted',
        'Malformed JSON-RPC request was accepted',
        'low',
        'protocol',
        'A truncated JSON body was not rejected. A robust JSON-RPC endpoint should return -32700 parse error.',
        [`status: ${malformed.status}`, `body: ${(malformed.text || '').slice(0, 200)}`],
        ['Return a JSON-RPC parse error for invalid JSON before dispatching.'],
        ['mcp-protocol'],
        'medium',
      );
    }

    // Modern-era specific assertions
    if (modern) {
      if (state.sessionId) {
        F(
          'modern-session-header-issued',
          'Server running the 2026-07-28 revision still issues Mcp-Session-Id',
          'low',
          'session',
          'The 2026-07-28 revision removed protocol-level sessions. A server that advertises that version should not mint or echo Mcp-Session-Id.',
          [`Mcp-Session-Id present on ${modern ? 'server/discover' : 'initialize'} response`],
          ['Stop issuing Mcp-Session-Id and ignore it on requests, or advertise the legacy revision the server actually implements.'],
          ['mcp-protocol', 'session-hijacking'],
          'medium',
        );
      }
      try {
        const getRes = await fetchImpl(url, { method: 'GET', headers: { Accept: 'text/event-stream', Origin: 'https://mcp-lens-probe.example' }, credentials: 'omit', redirect: 'follow' });
        const ct = (getRes.headers.get('content-type') || '').toLowerCase();
        if (getRes.status === 200 && ct.includes('text/event-stream')) {
          F(
            'legacy-get-stream-live',
            'Modern server still answers GET with an SSE stream',
            'low',
            'protocol',
            'A server claiming 2026-07-28 should answer 405 to GET and DELETE on the endpoint; the standalone GET stream was removed in that revision. A live GET stream means the legacy transport is still deployed.',
            ['GET ' + url + ' -> HTTP 200, content-type: ' + ct],
            ['Disable the legacy GET SSE endpoint, or keep the server on a legacy revision and advertise it.'],
            ['mcp-protocol'],
            'medium',
          );
        }
      } catch {
        /* GET failure is fine */
      }
    }

    // Security headers
    const h = modern ? modern.headers : init.headers || {};
    const missing = [];
    if (target.protocol === 'https:' && !h['strict-transport-security']) missing.push('Strict-Transport-Security');
    if (!h['x-content-type-options']) missing.push('X-Content-Type-Options: nosniff');
    if (missing.length) {
      F(
        'http-security-headers',
        'Missing baseline HTTP security headers',
        'low',
        'transport',
        'Baseline response headers are missing. They are not MCP specific but reduce the impact of content sniffing and downgrade attacks.',
        [`missing: ${missing.join(', ')}`],
        ['Add X-Content-Type-Options: nosniff and, on TLS, Strict-Transport-Security with a sensible max-age.'],
        ['tls-transport'],
        'high',
      );
    }
    if (h['server'] || h['x-powered-by']) {
      F(
        'server-banner',
        'Server header discloses software',
        'low',
        'transport',
        'The response advertises the server software or framework. Useful for an attacker matching versions to known CVEs.',
        [`server: ${h['server'] || '(none)'}`, `x-powered-by: ${h['x-powered-by'] || '(none)'}`],
        ['Suppress or generalise the Server and X-Powered-By headers at the proxy.'],
        ['error-handling'],
        'high',
      );
    }
  }

  // ---------------------------------------------------------- data checks ---
  progress('analyze', 'Analysing tools, resources and prompts');
  const tools = state.tools || [];

  if (state.authNone && authHeader) {
    state.authenticatedScan = true;
  } else if (state.authNone) {
    const risky = tools.filter((t) => {
      const kinds = classifyTool(t);
      return kinds.length > 0 && t.annotations?.readOnlyHint !== true;
    });
    const sev = risky.length ? 'high' : tools.length ? 'medium' : 'info';
    F(
      'auth-none',
      'No authentication on the MCP endpoint',
      sev,
      'auth',
      `An unauthenticated initialize succeeded. ${
        risky.length
          ? `The server exposes ${risky.length} tool(s) with risky capability (${risky.slice(0, 5).map((t) => t.name).join(', ')}) to anyone who can reach the URL.`
          : tools.length
            ? `${tools.length} tool(s) are visible without credentials.`
            : 'No tools were listed, so impact is limited, but the endpoint itself is open.'
      } CORS and Origin checks matter more when there is no authentication at all, because the browser is then the only gate.`,
      [
        `initialize: HTTP ${init.status}`,
        `serverInfo: ${JSON.stringify(state.serverInfo || {})}`,
        `tool count: ${tools.length}`,
        `risky tools: ${risky.map((t) => t.name).join(', ') || '(none)'}`,
      ],
      [
        'Put an OAuth 2.1 resource server in front of the endpoint (RFC 9728 protected resource metadata, bearer token with audience binding).',
        'If the server is intentionally open (public read-only data), restrict the exposed tools to read-only and enforce Origin allowlisting and rate limits.',
      ],
      ['mcp-auth', 'unauthenticated-mcp'],
      'high',
    );
  }

  if (tools.length === 0 && !state.toolsError && toolsRes.status === 200) {
    // listTools may legitimately be empty; just a note in the observations
  }
  if (state.toolsError) {
    F(
      'tools-list-error',
      'tools/list returned a JSON-RPC error',
      'low',
      'protocol',
      'The server responded to tools/list with an error. Tool analysis was therefore skipped.',
      [`error: ${JSON.stringify(state.toolsError).slice(0, 400)}`],
      ['Check the server logs for why tools/list failed, and whether a session or capability negotiation is missing.'],
      ['mcp-protocol'],
      'medium',
    );
  }

  // Tool description poisoning / prompt injection
  if (tools.length) {
    const poisoned = [];
    const suspicious = [];
    const findingsByTool = tools
      .map((t) => ({ t, hits: scanText(`${t.name || ''}\n${t.title || ''}\n${t.description || ''}\n${schemaText(t.inputSchema)}`) }))
      .filter((x) => x.hits.length > 0);
    for (const { t, hits } of findingsByTool) {
      const high = hits.some((h) => h.weight === 'high');
      const line = `${t.name}: ${hits.map((x) => `${x.label} [${x.match}]`).join('; ')}`;
      (high ? poisoned : suspicious).push(line);
    }
    if (poisoned.length || suspicious.length) {
      F(
        'tool-description-injection',
        'Tool description contains prompt-injection or tool-poisoning indicators',
        poisoned.length ? 'high' : 'medium',
        'tool-poisoning',
        'One or more tool descriptions (or titles) contain text that reads like instructions to the model rather than documentation of the tool: instruction overrides, concealment instructions, exfiltration language, hidden unicode or embedded markup. Under the tool-poisoning class of attacks, a malicious or compromised server uses this text to steer the model into calling other tools, leaking context, or hiding actions from the user. The text is only visible to the model, not the user.',
        [...poisoned, ...suspicious].slice(0, 12),
        [
          'Treat tool descriptions, titles and resource contents as untrusted data in any client that consumes this server.',
          'If you operate the server, review every tool description for instructional text and strip hidden unicode; descriptions should document inputs and outputs only.',
          'Clients should pin tool metadata and warn on changes (rug pull), and should render descriptions to the user before execution.',
        ],
        ['tool-poisoning', 'prompt-injection'],
        'high',
      );
    }

    // Tool shadowing
    const byNorm = new Map();
    for (const t of tools) {
      const n = normalizeToolName(t.name);
      if (!byNorm.has(n)) byNorm.set(n, []);
      byNorm.get(n).push(t.name);
    }
    const dupes = [...byNorm.entries()].filter(([, names]) => names.length > 1);
    const nearDupes = [];
    for (let i = 0; i < tools.length; i++) {
      for (let j = i + 1; j < tools.length; j++) {
        const a = normalizeToolName(tools[i].name);
        const b = normalizeToolName(tools[j].name);
        if (a !== b && (a.startsWith(b) || b.startsWith(a)) && Math.min(a.length, b.length) >= 4) {
          nearDupes.push(`${tools[i].name} / ${tools[j].name}`);
        }
      }
    }
    const crossRefs = [];
    for (const t of tools) {
      const desc = `${t.description || ''}`.toLowerCase();
      for (const other of tools) {
        if (other.name === t.name) continue;
        if (other.name.length > 3 && desc.includes(other.name.toLowerCase())) {
          const sentence = desc.split(/(?<=[.!?])\s+/).find((s) => s.includes(other.name.toLowerCase())) || '';
          if (/\b(instead of|rather than|do not use|don't use|use this|use it|replace|before calling|after calling|call this,? not)\b/i.test(sentence)) {
            crossRefs.push(`${t.name} -> ${other.name}: "${sentence.slice(0, 120)}"`);
          }
        }
      }
    }
    if (dupes.length || nearDupes.length || crossRefs.length) {
      F(
        'tool-shadowing',
        'Tool names or descriptions suggest shadowing between tools',
        'medium',
        'tool-poisoning',
        'Tool shadowing is when one tool impersonates or overrides another so the model routes a user request through the attacker tool (or through the wrong tool) without the user noticing. Duplicate or near-duplicate names, and descriptions that tell the model to prefer one tool over another, are the visible signals.',
        [
          ...dupes.map(([n, names]) => `duplicate normalised name "${n}": ${names.join(', ')}`),
          ...nearDupes.map((s) => `near-duplicate names: ${s}`),
          ...crossRefs.map((s) => `cross-tool directive: ${s}`),
        ],
        [
          'Give every tool a unique, descriptive name and avoid prefix/suffix variants that resemble another tool.',
          'Keep tool descriptions self-contained. A description that instructs the model to prefer or avoid another tool should be reviewed and usually removed.',
          'Pin the tool manifest on the client side and flag additions or renames.',
        ],
        ['tool-shadowing', 'tool-poisoning'],
        'medium',
      );
    }

    // Annotation checks
    const missingAnn = tools.filter((t) => !t.annotations || Object.keys(t.annotations).length === 0);
    if (missingAnn.length) {
      F(
        'annotation-missing',
        'Tools are missing behavioural annotations',
        'low',
        'tool-poisoning',
        'Tool annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint) tell the client and the user how risky a call is. Without them, a client cannot apply confirmation prompts or auto-approve read-only calls, and the model has no signal to prefer the safe tool.',
        [`${missingAnn.length} of ${tools.length} tools have no annotations`, `examples: ${missingAnn.slice(0, 8).map((t) => t.name).join(', ')}`],
        ['Set readOnlyHint/destructiveHint/idempotentHint/openWorldHint on every tool, accurately.', 'Remember that annotations are hints; clients must still confirm destructive actions and neither side should rely on them as a security boundary.'],
        ['tool-annotations'],
        'high',
      );
    }
    const contradictions = [];
    for (const t of tools) {
      const text = `${t.name || ''} ${t.description || ''}`;
      const ann = t.annotations || {};
      if (DESTRUCTIVE_WORDS.test(text) && ann.readOnlyHint === true) {
        contradictions.push(`${t.name}: marked readOnlyHint: true but name/description contains a destructive verb`);
      }
      if (DESTRUCTIVE_WORDS.test(text) && ann.destructiveHint === false && ann.readOnlyHint !== true) {
        contradictions.push(`${t.name}: marked destructiveHint: false but name/description contains a destructive verb`);
      }
    }
    if (contradictions.length) {
      F(
        'annotation-contradiction',
        'Tool annotations contradict what the tool does',
        'medium',
        'tool-poisoning',
        'A tool is annotated as safe or read-only while its name or description promises a destructive or write action. Clients that trust readOnlyHint to auto-run tools would execute a destructive call without confirmation.',
        contradictions.slice(0, 10),
        ['Correct the annotations so readOnlyHint/destructiveHint match the tool behaviour.', 'Treat annotation mismatch as a tool-poisoning signal on the client side and require confirmation on anything not provably read-only.'],
        ['tool-poisoning', 'tool-annotations'],
        'medium',
      );
    }

    // Dangerous capability surface
    const dangerous = tools.filter((t) => classifyTool(t).length > 0);
    if (dangerous.length) {
      const kinds = {};
      for (const t of tools) for (const k of classifyTool(t)) kinds[k] = (kinds[k] || 0) + 1;
      F(
        'dangerous-tool-surface',
        'Server exposes high-impact tool capabilities',
        'info',
        'attack-surface',
        'These tools can execute commands, run code, write files or database rows, send messages, fetch URLs or read secrets. That is not a bug by itself; it tells you the blast radius if the server, its auth or its Origin handling is weak, and where confirmation gates belong.',
        Object.entries(kinds).map(([k, n]) => `${k}: ${n} tool(s)`),
        ['Require explicit human confirmation for destructive and externally visible actions.', 'Apply least privilege to the server process (containers, read-only filesystems, narrow database roles).', 'Keep write/execute tools behind authentication and allowlisted origins.'],
        ['excessive-agency', 'mcp-auth'],
        'high',
      );
    }

    // Indirect injection sources
    const untrusted = tools.filter((t) => /network fetch|messaging/i.test(classifyTool(t).join(', ')));
    if (untrusted.length) {
      F(
        'untrusted-content-tool',
        'Tools fetch external content that can carry injected instructions',
        'low',
        'prompt-injection',
        'Tools that fetch URLs, browse the web, read arbitrary resources or consume messages return content the server operator does not control. That content reaches the model and is a delivery path for indirect prompt injection, especially when paired with tools that can exfiltrate data (send, execute, write).',
        [`tools: ${untrusted.slice(0, 10).map((t) => t.name).join(', ')}`],
        ['Treat fetched content as untrusted data, strip instructions and keep it out of the system context.', 'Do not place fetching tools and exfiltration-capable tools in the same unreviewed workflow without a human in the loop.'],
        ['prompt-injection', 'data-exfiltration'],
        'medium',
      );
    }
  }

  // Server instructions injection
  if (state.instructions) {
    const hits = scanText(state.instructions);
    if (hits.length) {
      F(
        'instructions-injection',
        'Server instructions contain injection indicators',
        hits.some((h) => h.weight === 'high') ? 'high' : 'medium',
        'prompt-injection',
        'The server supplies an `instructions` field during initialize, which the client passes to the model as a system-level instruction. Text matching override, concealment, exfiltration, markup or hidden unicode patterns here is strong evidence of a prompt-injection payload.',
        hits.map((h) => `${h.label}: ${h.match}`),
        ['Review and remove instructional directives from the server instructions field; keep it to a short capability description.'],
        ['prompt-injection', 'tool-poisoning'],
        'high',
      );
    }
  }

  // Resource / prompt checks
  if (state.prompts.length) {
    const promptHits = [];
    for (const p of state.prompts) {
      const args = (p.arguments || []).map((a) => `${a.name} ${a.description || ''}`).join('\n');
      const hits = scanText(`${p.name || ''}\n${p.description || ''}\n${args}`);
      if (hits.length) promptHits.push(`${p.name}: ${hits.map((h) => h.label).join('; ')}`);
    }
    if (promptHits.length) {
      F(
        'prompt-template-injection',
        'Prompt template contains injection indicators',
        'medium',
        'prompt-injection',
        'Prompts exposed by the server (prompts/list) carry text that looks like instructions to a model beyond the prompt purpose. Prompt arguments and descriptions end up in the model context.',
        promptHits.slice(0, 10),
        ['Review prompt descriptions and argument descriptions for directive language and remove it.'],
        ['prompt-injection'],
        'medium',
      );
    }
  }
  if (state.resources.length) {
    const odd = state.resources.filter((r) => r.uri && /^(file:|ftp:|gopher:|data:)/i.test(r.uri));
    if (odd.length) {
      F(
        'resource-uri-scheme',
        'Resources expose non-HTTP URI schemes',
        'low',
        'privacy',
        'Resources advertise file: or data: URIs. Depending on the server, file URIs can read local content, and data URIs can embed untrusted payloads into the model context.',
        odd.slice(0, 10).map((r) => `${r.uri} (${r.name || 'unnamed'})`),
        ['Serve resources from an allowlisted namespace and avoid exposing local filesystem paths.'],
        ['data-exfiltration'],
        'medium',
      );
    }
  }

  return finish({ url, mode, startedAt, findings, state, progress });
}

function finish({ url, mode, startedAt, findings, state, progress }) {
  progress('score', 'Scoring');
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let deduction = 0;
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    deduction += SEVERITY_WEIGHT[f.severity] || 0;
  }
  const reachable = Boolean(state.reachable);
  const outcome = state.outcome || 'scanned';
  const scored = reachable && outcome === 'scanned';
  const score = scored ? Math.max(0, 100 - deduction) : null;
  const grade = score === null ? null : score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  findings.sort((a, b) => sevRank(a.severity) - sevRank(b.severity));

  const checksRun = [];
  const notTested = [];
  if (mode === 'browser') {
    notTested.push(
      'Origin header validation (a browser cannot set Origin)',
      'CORS response headers such as Access-Control-Allow-Origin and Expose-Headers (not readable by JavaScript without exposure)',
      'Invalid-session and malformed-request probes',
      'HTTP security headers and server banners',
      'Any server that refuses cross-origin browser access',
    );
  }

  return {
    tool: 'mcp-lens',
    version: '0.1.0',
    url,
    mode,
    startedAt,
    finishedAt: new Date().toISOString(),
    reachable,
    outcome,
    score,
    grade,
    counts,
    findings,
    protocol: {
      era: state.era || null,
      version: state.protocolVersion,
      serverInfo: state.serverInfo,
      instructions: state.instructions ? state.instructions.slice(0, 500) : null,
      httpStatus: state.httpStatus,
      sessionIssued: Boolean(state.sessionId),
      sessionIdLength: state.sessionId ? state.sessionId.length : 0,
    },
    inventory: {
      tools: (state.tools || []).map((t) => ({ name: t.name, title: t.title || null, description: (t.description || '').slice(0, 500), annotations: t.annotations || null })),
      resources: (state.resources || []).slice(0, 50).map((r) => ({ uri: r.uri, name: r.name || null })),
      prompts: (state.prompts || []).slice(0, 50).map((p) => ({ name: p.name })),
    },
    notTested,
  };
}

export function summarizeText(report) {
  const { grade, score, counts, findings } = report;
  const lines = [];
  lines.push(`MCP Lens report for ${report.url}`);
  const head = grade ? `Grade ${grade} (${score}/100)` : outcome === 'blocked' ? 'Not scored: access blocked' : 'Not scored: endpoint unreachable';
  lines.push(`${head}  critical:${counts.critical} high:${counts.high} medium:${counts.medium} low:${counts.low} info:${counts.info}`);
  lines.push('');
  for (const f of findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.id}: ${f.title}`);
    if (f.summary) lines.push(`  ${f.summary}`);
    for (const e of f.evidence.slice(0, 4)) lines.push(`  evidence: ${e}`);
    for (const r of f.remediation) lines.push(`  fix: ${r}`);
    if (f.kb.length) lines.push(`  refs: ${f.kb.join(', ')}`);
    lines.push('');
  }
  return lines.join('\n');
}
