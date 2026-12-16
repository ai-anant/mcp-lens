# MCP Lens

Security audit for Model Context Protocol (MCP) servers. One static web page and one Node CLI, sharing the same scan engine.

- Browser: https://ai-anant.github.io/mcp-lens/
- Source: https://github.com/ai-anant/mcp-lens

Paste an MCP Streamable HTTP endpoint URL and the scanner runs the handshake, enumerates tools, resources and prompts, and tests what comes back for the failure patterns MCP servers actually ship with. Each finding is tied to the attack class it belongs to, the defensive control that addresses it and the remediation steps.

## Front page

The landing page is a single search box, Google style. Type a term and it searches the Official MCP Registry live (public API, CORS open, no key); paste a URL and it audits that endpoint directly. Picking a result with a hosted endpoint runs the scan. The report downloads as JSON, Excel (`.xlsx`, three sheets), PDF, CSV or a self-contained HTML file, all generated in the browser with no backend. Everything else (OWASP MCP Top 10, attack and defence catalogue, marketplace directory, CLI docs) sits behind the footer links.

## CORS badges on search results

`tools/cors-survey.py` probes the registry's hosted endpoints with an `OPTIONS` preflight from `https://ai-anant.github.io` and an unauthenticated `initialize` carrying an unrelated `Origin`. A second pass (`tools/cors-recheck.py`) re-probes entries that came back unreachable under burst load, with lower concurrency and a jittered retry; the first pass marked about nine in ten of those unreachable when they were only rate-limited, so the recheck is part of the run. The pair separates a real allowlist from a reflection. The result is published as `assets/cors.<hash>.json` and the page badges each search result: `CORS wildcard` or `CORS reflects any origin` in red (any website can read the server's responses), `CORS allowlist` / `origin rejected` in green, `no CORS headers`, `unreachable at survey`, plus `credentials allowed` and `needs token`. The status line counts the flagged endpoints in the result list. Coverage is a relevance sample (the 100 latest matches for each of ~60 topics), not the whole registry, because the registry paginates at 100 per request and a full crawl takes minutes.

## What it checks

| Check | Where it runs | Finding id |
|---|---|---|
| Plain HTTP transport, credentials in URL | browser, CLI | `tls-missing`, `credentials-in-url` |
| Unauthenticated initialize and tool access | browser, CLI | `auth-none` |
| OAuth 401 challenge and RFC 9728 protected resource metadata | browser, CLI | `auth-challenge-missing`, `prm-missing`, `prm-incomplete` |
| Origin header validation (403 for invalid origin) | CLI | `origin-validation-missing` |
| CORS: wildcard, origin reflection, credentials, exposed session header, preflight headers | CLI (browser sees the blocked outcome) | `cors-wildcard`, `cors-origin-reflection`, `cors-credentials`, `session-header-not-exposed-cli`, `preflight-headers-restrictive` |
| Session id quality, unknown session id accepted, session not enforced | browser, CLI | `weak-session-id`, `session-not-validated`, `session-not-enforced` |
| Tool description poisoning and hidden unicode | browser, CLI | `tool-description-injection` |
| Tool shadowing (near-duplicate names, cross-tool directives) | browser, CLI | `tool-shadowing` |
| Missing or contradictory tool annotations | browser, CLI | `annotation-missing`, `annotation-contradiction` |
| Server instructions and prompt templates carrying injection text | browser, CLI | `instructions-injection`, `prompt-template-injection` |
| Dangerous capability surface, untrusted content tools | browser, CLI | `dangerous-tool-surface`, `untrusted-content-tool` |
| Malformed and unknown requests leaking stack traces or paths | CLI | `error-detail-leak` |
| Security headers, server banners | CLI | `http-security-headers`, `server-banner` |
| Protocol era: legacy handshake (<= 2025-11-25) vs stateless 2026-07-28 | browser, CLI | `protocol-version-old`, `modern-session-header-issued`, `legacy-get-stream-live` |

The scanner speaks both eras: legacy `initialize` handshakes and the 2026-07-28 stateless protocol (`server/discover`, per-request `_meta`, `Mcp-Method` and `Mcp-Name` headers).

## Run the browser page locally

```sh
npm install
npm run kb      # compile knowledge.json into knowledge.js and run KB gates
npm run build   # bundle into dist/ and run publish gates
python3 -m http.server 8080 --directory dist
```

## Run the CLI

No install needed beyond Node 20+.

```sh
node src/cli.js https://mcp.example.com/mcp
node src/cli.js https://mcp.example.com/mcp --token "Bearer $TOKEN"
node src/cli.js https://mcp.example.com/mcp --json > report.json
node src/cli.js https://mcp.example.com/mcp --md report.md
```

## Tests

```sh
npm test
```

The suite starts local mock MCP servers: a deliberately insecure legacy server, a hardened legacy server, an SSE variant and a 2026-07-28 stateless server. It asserts that the expected findings fire on the insecure one, do not fire on the hardened ones, and that every finding carries remediation and knowledge references.

## Knowledge base

`src/engine/knowledge.json` is the source. It is compiled into `src/engine/knowledge.js` by `tools/gen-kb.mjs`, which also validates that every id the scanner references exists and every entry carries sources. The site renders the same catalogue under Attacks and Defences.

The catalogue was compiled on 2026-12-17 against the MCP specification revisions up to 2026-07-28, the specification's security best practices pages and published security research. Every entry carries links to the documents it came from. Protocols move: re-verify normative quotes before citing them. `notes/research/` holds the raw research this was built from.

## Scope and honesty

- The scanner does not call `tools/call`. It reads what the server advertises (names, descriptions, schemas, annotations) and cannot prove a tool's runtime behaviour.
- A browser cannot set `Origin`, read unexposed response headers, or send forged session ids and malformed bodies. Those checks run in the CLI only. A `cors-blocked` result from the page means the server was unreachable from the browser, not that it is clean.
- The authorization server's token validation is not tested; only the resource server's discovery metadata is.
- Findings are heuristics with evidence attached. Read the evidence before treating a finding as confirmed.
- Run it only against servers you operate or have permission to test.

## Licence

GPL-3.0. See `LICENSE`.

## Marketplaces

The main search box queries the Official MCP Registry live: entries that publish a hosted HTTPS endpoint can be sent to the scanner in one click. Eleven other marketplaces and directories (GitHub MCP Registry, Smithery, Glama, PulseMCP, mcp.so, Docker MCP Catalog, MCP Market, Cursor Directory, Claude connectors, Awesome MCP Servers, mcpservers.org) are catalogued under the footer's Marketplaces link with notes on why each one is site-search only from a static page. A listing anywhere is not a security review.
